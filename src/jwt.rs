use crate::body::ProxyBody;
use crate::config::{JwtAuthConfig, JwtMode};
use crate::upstream::HyperClient;
use anyhow::{anyhow, bail, Context, Result};
use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request};
use http_body_util::BodyExt;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use parking_lot::RwLock;
use serde_json::Value;
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::{debug, warn};

#[derive(Debug, Clone)]
pub struct JwtVerified {
    pub claims: Value,
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub remaining_ttl: Option<Duration>,
}

#[derive(Debug)]
pub enum JwtError {
    MissingToken,
    InvalidToken(String),
    JwksUnavailable(String),
}

enum KeySource {
    Static(DecodingKey),
    Jwks(Box<JwksCache>),
}

struct JwksCache {
    url: String,
    refresh_ttl: Duration,
    client: HyperClient,
    state: RwLock<JwksState>,
    refresh_lock: tokio::sync::Mutex<()>,
}

struct JwksState {
    keys: HashMap<String, DecodingKey>,
    fallback: Option<DecodingKey>,
    fetched_at: Option<Instant>,
}

impl JwksCache {
    fn new(url: String, refresh_secs: u64) -> Self {
        let mut connector = HttpConnector::new();
        connector.enforce_http(true);
        connector.set_nodelay(true);
        connector.set_connect_timeout(Some(Duration::from_secs(2)));
        let client: HyperClient = Client::builder(TokioExecutor::new())
            .timer(TokioTimer::new())
            .pool_timer(TokioTimer::new())
            .build(connector);

        Self {
            url,
            refresh_ttl: Duration::from_secs(refresh_secs.max(10)),
            client,
            state: RwLock::new(JwksState {
                keys: HashMap::new(),
                fallback: None,
                fetched_at: None,
            }),
            refresh_lock: tokio::sync::Mutex::new(()),
        }
    }

    async fn resolve_key(&self, kid: Option<&str>) -> std::result::Result<DecodingKey, JwtError> {
        {
            let guard = self.state.read();
            let stale = guard
                .fetched_at
                .is_none_or(|t| t.elapsed() >= self.refresh_ttl);
            if !stale {
                if let Some(k) = lookup_in_state(&guard, kid) {
                    return Ok(k);
                }
            }
        }

        // Singleflight refresh: coalesce concurrent JWKS misses/rotations into 1 upstream fetch
        let _refresh_guard = self.refresh_lock.lock().await;
        {
            let guard = self.state.read();
            let stale = guard
                .fetched_at
                .is_none_or(|t| t.elapsed() >= self.refresh_ttl);
            if !stale {
                if let Some(k) = lookup_in_state(&guard, kid) {
                    return Ok(k);
                }
            }
        }

        self.refresh().await?;

        let guard = self.state.read();
        lookup_in_state(&guard, kid).ok_or_else(|| {
            JwtError::InvalidToken(format!("No matching JWK found for kid {:?}", kid))
        })
    }

    async fn refresh(&self) -> std::result::Result<(), JwtError> {
        let req = Request::builder()
            .method(Method::GET)
            .uri(&self.url)
            .body(ProxyBody::empty())
            .map_err(|e| JwtError::JwksUnavailable(format!("Invalid JWKS URI: {e}")))?;

        let resp = tokio::time::timeout(Duration::from_secs(3), self.client.request(req))
            .await
            .map_err(|_| JwtError::JwksUnavailable("JWKS fetch timed out".into()))?
            .map_err(|e| JwtError::JwksUnavailable(format!("JWKS fetch failed: {e}")))?;

        if !resp.status().is_success() {
            return Err(JwtError::JwksUnavailable(format!(
                "JWKS endpoint returned HTTP {}",
                resp.status().as_u16()
            )));
        }

        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| JwtError::JwksUnavailable(format!("Failed reading JWKS body: {e}")))?
            .to_bytes();

        let jwks: JwkSet = serde_json::from_slice(&body)
            .map_err(|e| JwtError::JwksUnavailable(format!("Invalid JWKS JSON: {e}")))?;

        let mut keys = HashMap::new();
        let mut fallback = None;

        for jwk in &jwks.keys {
            match DecodingKey::from_jwk(jwk) {
                Ok(dk) => {
                    if fallback.is_none() {
                        fallback = Some(dk.clone());
                    }
                    if let Some(kid) = &jwk.common.key_id {
                        keys.insert(kid.clone(), dk);
                    }
                }
                Err(e) => {
                    warn!(kid = ?jwk.common.key_id, error = %e, "Skipping unsupported JWK entry");
                }
            }
        }

        debug!(url = %self.url, key_count = keys.len(), "Refreshed JWKS cache");
        let mut guard = self.state.write();
        guard.keys = keys;
        guard.fallback = fallback;
        guard.fetched_at = Some(Instant::now());
        Ok(())
    }
}

fn lookup_in_state(state: &JwksState, kid: Option<&str>) -> Option<DecodingKey> {
    if let Some(k) = kid {
        if let Some(dk) = state.keys.get(k) {
            return Some(dk.clone());
        }
    }
    state.fallback.clone()
}

pub struct CompiledJwtVerifier {
    pub mode: JwtMode,
    pub header: HeaderName,
    pub scheme_prefix: Option<String>,
    pub cache_header_value: HeaderValue,
    pub claim_headers: Vec<(String, HeaderName)>,
    validation: Validation,
    key_source: KeySource,
}

impl CompiledJwtVerifier {
    pub fn compile(cfg: &JwtAuthConfig) -> Result<Arc<Self>> {
        let alg = parse_algorithm(&cfg.algorithm)?;
        let mut validation = Validation::new(alg);
        validation.leeway = cfg.leeway_secs;
        validation.validate_exp = true;
        validation.validate_nbf = true;
        if !cfg.issuers.is_empty() {
            validation.set_issuer(&cfg.issuers);
        }
        if !cfg.audiences.is_empty() {
            validation.set_audience(&cfg.audiences);
        } else {
            validation.validate_aud = false;
        }

        let key_source = if let Some(secret) = &cfg.secret {
            if !matches!(alg, Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512) {
                bail!(
                    "JWT algorithm '{}' cannot use a symmetric 'secret'; provide public_key_pem, public_key_file, or jwks_url",
                    cfg.algorithm
                );
            }
            KeySource::Static(DecodingKey::from_secret(secret.as_bytes()))
        } else if let Some(pem) = &cfg.public_key_pem {
            KeySource::Static(decoding_key_from_pem(alg, pem.as_bytes())?)
        } else if let Some(path) = &cfg.public_key_file {
            let pem = std::fs::read(path)
                .with_context(|| format!("Failed to read JWT public key file '{path}'"))?;
            KeySource::Static(decoding_key_from_pem(alg, &pem)?)
        } else if let Some(url) = &cfg.jwks_url {
            KeySource::Jwks(Box::new(JwksCache::new(url.clone(), cfg.jwks_refresh_secs)))
        } else {
            bail!("JWT config requires secret, public_key_pem, public_key_file, or jwks_url");
        };

        let header = HeaderName::from_str(&cfg.header)?;
        let scheme_prefix = if cfg.scheme.trim().is_empty() {
            None
        } else {
            Some(format!("{} ", cfg.scheme.trim()))
        };
        let cache_header_value = HeaderValue::from_str(&cfg.cache_header_value)?;

        let claim_headers = cfg
            .claim_headers
            .iter()
            .map(|(claim, hdr)| Ok((claim.clone(), HeaderName::from_str(hdr)?)))
            .collect::<Result<Vec<_>>>()?;

        Ok(Arc::new(Self {
            mode: cfg.mode,
            header,
            scheme_prefix,
            cache_header_value,
            claim_headers,
            validation,
            key_source,
        }))
    }

    pub fn extract_token<'a>(&self, req_headers: &'a HeaderMap) -> Option<&'a str> {
        let raw = req_headers.get(&self.header)?.to_str().ok()?.trim();
        if raw.is_empty() {
            return None;
        }
        match &self.scheme_prefix {
            Some(prefix) => {
                if raw.len() > prefix.len() && raw[..prefix.len()].eq_ignore_ascii_case(prefix) {
                    let token = raw[prefix.len()..].trim();
                    if token.is_empty() {
                        None
                    } else {
                        Some(token)
                    }
                } else {
                    None
                }
            }
            None => Some(raw),
        }
    }

    pub async fn verify(
        &self,
        req_headers: &HeaderMap,
    ) -> std::result::Result<JwtVerified, JwtError> {
        let token = self
            .extract_token(req_headers)
            .ok_or(JwtError::MissingToken)?;

        let token_data = match &self.key_source {
            KeySource::Static(key) => decode::<Value>(token, key, &self.validation),
            KeySource::Jwks(cache) => {
                let header = decode_header(token)
                    .map_err(|e| JwtError::InvalidToken(format!("Malformed JWT header: {e}")))?;
                let key = cache.resolve_key(header.kid.as_deref()).await?;
                decode::<Value>(token, &key, &self.validation)
            }
        }
        .map_err(|e| JwtError::InvalidToken(format!("JWT validation failed: {e}")))?;

        let claims = token_data.claims;
        let remaining_ttl = compute_remaining_exp(&claims);

        let mut headers = Vec::with_capacity(self.claim_headers.len());
        for (claim_path, dst_header) in &self.claim_headers {
            if let Some(val) = lookup_json_path(&claims, claim_path) {
                if let Some(s) = json_value_to_header_string(val) {
                    if let Ok(hv) = HeaderValue::from_str(&s) {
                        headers.push((dst_header.clone(), hv));
                    }
                }
            }
        }

        Ok(JwtVerified {
            claims,
            headers,
            remaining_ttl,
        })
    }
}

fn parse_algorithm(raw: &str) -> Result<Algorithm> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "HS256" => Ok(Algorithm::HS256),
        "HS384" => Ok(Algorithm::HS384),
        "HS512" => Ok(Algorithm::HS512),
        "RS256" => Ok(Algorithm::RS256),
        "RS384" => Ok(Algorithm::RS384),
        "RS512" => Ok(Algorithm::RS512),
        "ES256" => Ok(Algorithm::ES256),
        "ES384" => Ok(Algorithm::ES384),
        "EDDSA" => Ok(Algorithm::EdDSA),
        other => bail!("Unsupported JWT algorithm '{other}'"),
    }
}

fn decoding_key_from_pem(alg: Algorithm, pem: &[u8]) -> Result<DecodingKey> {
    match alg {
        Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512 => {
            DecodingKey::from_rsa_pem(pem).map_err(|e| anyhow!("Invalid RSA public key PEM: {e}"))
        }
        Algorithm::ES256 | Algorithm::ES384 => {
            DecodingKey::from_ec_pem(pem).map_err(|e| anyhow!("Invalid EC public key PEM: {e}"))
        }
        Algorithm::EdDSA => {
            DecodingKey::from_ed_pem(pem).map_err(|e| anyhow!("Invalid EdDSA public key PEM: {e}"))
        }
        _ => bail!("PEM public keys are only valid for asymmetric algorithms (RS*/ES*/EdDSA)"),
    }
}

fn compute_remaining_exp(claims: &Value) -> Option<Duration> {
    let exp = claims.get("exp")?.as_u64()?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    Some(Duration::from_secs(exp.saturating_sub(now)))
}

pub fn lookup_json_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = root;
    for segment in path.split('.') {
        cur = cur.get(segment)?;
    }
    Some(cur)
}

pub fn json_value_to_header_string(val: &Value) -> Option<String> {
    match val {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b { "1" } else { "0" }.to_string()),
        Value::Array(arr) => {
            let parts: Vec<String> = arr
                .iter()
                .filter_map(|item| match item {
                    Value::String(s) => Some(s.clone()),
                    Value::Number(n) => Some(n.to_string()),
                    Value::Bool(b) => Some(b.to_string()),
                    _ => None,
                })
                .collect();
            Some(parts.join(","))
        }
        Value::Object(_) => serde_json::to_string(val).ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{encode, EncodingKey, Header};

    #[tokio::test]
    async fn verifies_hs256_jwt_and_extracts_claims() {
        let cfg = JwtAuthConfig {
            mode: JwtMode::Standalone,
            algorithm: "HS256".into(),
            secret: Some("unit-test-jwt-secret".into()),
            public_key_pem: None,
            public_key_file: None,
            jwks_url: None,
            jwks_refresh_secs: 300,
            header: "authorization".into(),
            scheme: "Bearer".into(),
            issuers: vec!["oxide-auth".into()],
            audiences: vec!["oxide-api".into()],
            leeway_secs: 10,
            cache_header_value: "JWT-LOCAL".into(),
            claim_headers: [
                ("sub".into(), "X-User-Id".into()),
                ("tenant_id".into(), "X-Tenant-Id".into()),
                ("permissions".into(), "X-Permissions".into()),
            ]
            .into_iter()
            .collect(),
        };

        let verifier = CompiledJwtVerifier::compile(&cfg).unwrap();
        let exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 120;
        let token = encode(
            &Header::new(Algorithm::HS256),
            &serde_json::json!({
                "sub": "42",
                "iss": "oxide-auth",
                "aud": "oxide-api",
                "exp": exp,
                "tenant_id": 7,
                "permissions": ["orders.read", "orders.write"],
            }),
            &EncodingKey::from_secret(b"unit-test-jwt-secret"),
        )
        .unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );

        let verified = verifier.verify(&headers).await.unwrap();
        let map: HashMap<String, String> = verified
            .headers
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap().to_string()))
            .collect();
        assert_eq!(map["x-user-id"], "42");
        assert_eq!(map["x-tenant-id"], "7");
        assert_eq!(map["x-permissions"], "orders.read,orders.write");
        assert!(verified.remaining_ttl.unwrap().as_secs() > 100);
    }
}
