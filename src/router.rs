use crate::config::{RateLimitConfig, RouteConfig};
use anyhow::Result;
use http::header::{HeaderName, HeaderValue};
use http::Method;
use std::collections::HashMap;
use std::str::FromStr;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct CompiledRoute {
    pub index: usize,
    pub name: String,
    pub matcher: RouteMatcher,
    pub methods: Vec<Method>,
    pub upstream: String,
    pub auth: Option<String>,
    pub strip_prefix: Option<String>,
    pub timeout: Option<Duration>,
    pub rate_limit: Option<RateLimitConfig>,
    pub add_request_headers: Vec<(HeaderName, HeaderValue)>,
    pub add_response_headers: Vec<(HeaderName, HeaderValue)>,
}

#[derive(Debug, Clone)]
pub enum RouteMatcher {
    Exact(String),
    Prefix(String),
}

#[derive(Debug)]
pub struct Router {
    exact_routes: HashMap<String, Vec<CompiledRoute>>,
    prefix_routes: Vec<CompiledRoute>,
}

impl Router {
    pub fn compile(routes: &[RouteConfig]) -> Result<Self> {
        let mut exact_routes: HashMap<String, Vec<CompiledRoute>> = HashMap::new();
        let mut prefix_routes: Vec<CompiledRoute> = Vec::new();

        for (index, cfg) in routes.iter().enumerate() {
            let methods: Vec<Method> = cfg
                .methods
                .iter()
                .map(|m| Method::from_str(m))
                .collect::<std::result::Result<_, _>>()?;

            let add_request_headers = cfg
                .add_request_headers
                .iter()
                .map(|(k, v)| Ok((HeaderName::from_str(k)?, HeaderValue::from_str(v)?)))
                .collect::<Result<Vec<_>>>()?;

            let add_response_headers = cfg
                .add_response_headers
                .iter()
                .map(|(k, v)| Ok((HeaderName::from_str(k)?, HeaderValue::from_str(v)?)))
                .collect::<Result<Vec<_>>>()?;

            let (matcher, default_name) = if let Some(exact) = &cfg.exact {
                (RouteMatcher::Exact(exact.clone()), format!("exact:{exact}"))
            } else if let Some(prefix) = &cfg.prefix {
                (
                    RouteMatcher::Prefix(prefix.clone()),
                    format!("prefix:{prefix}"),
                )
            } else {
                unreachable!("validated route must have exact or prefix");
            };

            let compiled = CompiledRoute {
                index,
                name: cfg.name.clone().unwrap_or(default_name),
                matcher,
                methods,
                upstream: cfg.upstream.clone(),
                auth: cfg.auth.clone(),
                strip_prefix: cfg.strip_prefix.clone(),
                timeout: cfg.timeout_ms.map(Duration::from_millis),
                rate_limit: cfg.rate_limit.clone(),
                add_request_headers,
                add_response_headers,
            };

            match &compiled.matcher {
                RouteMatcher::Exact(path) => {
                    exact_routes.entry(path.clone()).or_default().push(compiled);
                }
                RouteMatcher::Prefix(_) => {
                    prefix_routes.push(compiled);
                }
            }
        }

        // Longest prefix wins (matching Nginx `location ^~` precedence), with
        // method-specific routes ordered ahead of wildcard-method routes of equal length.
        prefix_routes.sort_by(|a, b| {
            let len_a = match &a.matcher {
                RouteMatcher::Prefix(p) => p.len(),
                _ => 0,
            };
            let len_b = match &b.matcher {
                RouteMatcher::Prefix(p) => p.len(),
                _ => 0,
            };
            len_b
                .cmp(&len_a)
                .then_with(|| b.methods.is_empty().cmp(&a.methods.is_empty()).reverse())
                .then_with(|| a.index.cmp(&b.index))
        });

        Ok(Self {
            exact_routes,
            prefix_routes,
        })
    }

    #[inline]
    pub fn match_request(&self, method: &Method, path: &str) -> Option<&CompiledRoute> {
        // 1. Exact matches always take highest precedence (Nginx `location =`)
        if let Some(candidates) = self.exact_routes.get(path) {
            for route in candidates {
                if route.methods.is_empty() || route.methods.contains(method) {
                    return Some(route);
                }
            }
        }

        // 2. Longest segment-aware prefix match
        for route in &self.prefix_routes {
            if let RouteMatcher::Prefix(prefix) = &route.matcher {
                if prefix_matches(path, prefix)
                    && (route.methods.is_empty() || route.methods.contains(method))
                {
                    return Some(route);
                }
            }
        }

        None
    }
}

#[inline]
fn prefix_matches(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    if !path.starts_with(prefix) {
        return false;
    }
    if path.len() == prefix.len() || prefix.ends_with('/') {
        return true;
    }
    // Segment boundary check: `/api/v1/vehicles` matches `/api/v1/vehicles/123`
    // without accidentally matching `/api/v1/vehicles_other`.
    path.as_bytes()[prefix.len()] == b'/'
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GatewayConfig;

    #[test]
    fn exact_beats_prefix_and_longest_prefix_wins() {
        let cfg = GatewayConfig::from_toml_str(
            r#"
            [upstreams.vehicle]
            servers = ["http://127.0.0.1:8000"]

            [upstreams.auth]
            servers = ["http://127.0.0.1:8001"]

            [[routes]]
            name = "vehicles-protected"
            prefix = "/api/v1/vehicles"
            upstream = "vehicle"

            [[routes]]
            name = "vehicles-health"
            exact = "/api/v1/vehicles/health/"
            upstream = "vehicle"

            [[routes]]
            name = "vehicles-public"
            prefix = "/api/v1/vehicles/public"
            upstream = "auth"
        "#,
        )
        .unwrap();

        let router = Router::compile(&cfg.routes).unwrap();

        assert_eq!(
            router
                .match_request(&Method::GET, "/api/v1/vehicles/health/")
                .unwrap()
                .name,
            "vehicles-health"
        );
        assert_eq!(
            router
                .match_request(&Method::GET, "/api/v1/vehicles/public/list")
                .unwrap()
                .name,
            "vehicles-public"
        );
        assert_eq!(
            router
                .match_request(&Method::GET, "/api/v1/vehicles/42")
                .unwrap()
                .name,
            "vehicles-protected"
        );
        assert_eq!(
            router
                .match_request(&Method::GET, "/api/v1/vehicles")
                .unwrap()
                .name,
            "vehicles-protected"
        );
        // Segment boundary protection
        assert!(router
            .match_request(&Method::GET, "/api/v1/vehicles_other")
            .is_none());
    }
}
