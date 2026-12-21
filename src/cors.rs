use crate::body::ProxyBody;
use crate::config::CorsConfig;
use crate::util::u64_to_header_value;
use anyhow::{bail, Result};
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Response, StatusCode};
use std::collections::HashSet;
use std::sync::Arc;

#[derive(Debug)]
pub struct CompiledCors {
    allow_any_origin: bool,
    allowed_origins: HashSet<String>,
    allow_methods_header: HeaderValue,
    allow_headers_header: Option<HeaderValue>,
    mirror_request_headers: bool,
    expose_headers_header: Option<HeaderValue>,
    allow_credentials: bool,
    max_age_header: HeaderValue,
}

impl CompiledCors {
    pub fn compile(cfg: &CorsConfig) -> Result<Arc<Self>> {
        if cfg.allow_origins.is_empty() {
            bail!("CORS allow_origins cannot be empty");
        }
        let allow_any_origin = cfg.allow_origins.iter().any(|o| o.trim() == "*");
        if allow_any_origin && cfg.allow_credentials {
            bail!(
                "CORS cannot combine allow_origins = [\"*\"] with allow_credentials = true (specify explicit origins per the Fetch specification)"
            );
        }

        let allowed_origins: HashSet<String> = cfg
            .allow_origins
            .iter()
            .map(|o| o.trim().trim_end_matches('/').to_string())
            .filter(|o| !o.is_empty() && o != "*")
            .collect();

        let allow_methods_str = cfg
            .allow_methods
            .iter()
            .map(|m| m.trim().to_ascii_uppercase())
            .collect::<Vec<_>>()
            .join(", ");
        let allow_methods_header = HeaderValue::from_str(&allow_methods_str)?;

        let mirror_request_headers = cfg.allow_headers.iter().any(|h| h.trim() == "*");
        let allow_headers_header = if mirror_request_headers || cfg.allow_headers.is_empty() {
            None
        } else {
            let joined = cfg
                .allow_headers
                .iter()
                .map(|h| h.trim())
                .filter(|h| !h.is_empty())
                .collect::<Vec<_>>()
                .join(", ");
            if joined.is_empty() {
                None
            } else {
                Some(HeaderValue::from_str(&joined)?)
            }
        };

        let expose_headers_header = if cfg.expose_headers.is_empty() {
            None
        } else {
            let joined = cfg
                .expose_headers
                .iter()
                .map(|h| h.trim())
                .filter(|h| !h.is_empty())
                .collect::<Vec<_>>()
                .join(", ");
            if joined.is_empty() {
                None
            } else {
                Some(HeaderValue::from_str(&joined)?)
            }
        };

        Ok(Arc::new(Self {
            allow_any_origin,
            allowed_origins,
            allow_methods_header,
            allow_headers_header,
            mirror_request_headers,
            expose_headers_header,
            allow_credentials: cfg.allow_credentials,
            max_age_header: u64_to_header_value(cfg.max_age_secs),
        }))
    }

    #[inline]
    pub fn match_origin(&self, origin: &HeaderValue) -> Option<HeaderValue> {
        let raw = origin.to_str().ok()?.trim().trim_end_matches('/');
        if self.allow_any_origin {
            return Some(HeaderValue::from_static("*"));
        }
        if self.allowed_origins.contains(raw) {
            return HeaderValue::from_str(raw).ok();
        }
        None
    }

    /// Detects and answers a CORS preflight (`OPTIONS` with `Origin` + `Access-Control-Request-Method`)
    /// directly at the Rust edge (`204 No Content`, zero auth/upstream hops).
    pub fn try_handle_preflight(
        &self,
        method: &Method,
        req_headers: &HeaderMap,
        request_id_header: &HeaderName,
        request_id: &HeaderValue,
    ) -> Option<Response<ProxyBody>> {
        if method != Method::OPTIONS {
            return None;
        }
        let origin = req_headers.get(header::ORIGIN)?;
        if !req_headers.contains_key(header::ACCESS_CONTROL_REQUEST_METHOD) {
            return None;
        }

        let mut resp = Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header(request_id_header, request_id)
            .header(
                header::VARY,
                "Origin, Access-Control-Request-Method, Access-Control-Request-Headers",
            )
            .body(ProxyBody::empty())
            .expect("valid preflight response");

        if let Some(allowed_origin) = self.match_origin(origin) {
            let hdrs = resp.headers_mut();
            hdrs.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, allowed_origin);
            hdrs.insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                self.allow_methods_header.clone(),
            );
            if self.mirror_request_headers {
                if let Some(req_hdrs) = req_headers.get(header::ACCESS_CONTROL_REQUEST_HEADERS) {
                    hdrs.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, req_hdrs.clone());
                } else {
                    hdrs.insert(
                        header::ACCESS_CONTROL_ALLOW_HEADERS,
                        HeaderValue::from_static("*"),
                    );
                }
            } else if let Some(h) = &self.allow_headers_header {
                hdrs.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, h.clone());
            }
            if self.allow_credentials {
                hdrs.insert(
                    header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
                    HeaderValue::from_static("true"),
                );
            }
            hdrs.insert(header::ACCESS_CONTROL_MAX_AGE, self.max_age_header.clone());
        }

        Some(resp)
    }

    /// Injects CORS headers onto an actual response (including 4xx/5xx gateway error responses).
    pub fn apply_response_headers(
        &self,
        req_origin: Option<&HeaderValue>,
        resp_headers: &mut HeaderMap,
    ) {
        let Some(origin) = req_origin else {
            return;
        };
        let Some(allowed_origin) = self.match_origin(origin) else {
            return;
        };

        resp_headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, allowed_origin);
        if self.allow_credentials {
            resp_headers.insert(
                header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
                HeaderValue::from_static("true"),
            );
        }
        if let Some(expose) = &self.expose_headers_header {
            resp_headers.insert(header::ACCESS_CONTROL_EXPOSE_HEADERS, expose.clone());
        }
        if !self.allow_any_origin {
            append_vary_origin(resp_headers);
        }
    }
}

fn append_vary_origin(headers: &mut HeaderMap) {
    if let Some(existing) = headers.get(header::VARY) {
        if let Ok(s) = existing.to_str() {
            if s.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("origin"))
            {
                return;
            }
            if let Ok(merged) = HeaderValue::from_str(&format!("{s}, Origin")) {
                headers.insert(header::VARY, merged);
            }
            return;
        }
    }
    headers.insert(header::VARY, HeaderValue::from_static("Origin"));
}
