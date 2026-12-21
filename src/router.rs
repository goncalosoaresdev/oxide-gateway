use crate::auth::{AuthRegistry, CompiledAuthPolicy};
use crate::cache::{EdgeCacheRegistry, RouteEdgeCache};
use crate::config::RouteConfig;
use crate::cors::CompiledCors;
use crate::metrics::RouteLatencyMetrics;
use crate::ratelimit::{RateLimiterRegistry, RouteRateLimiter};
use crate::upstream::{UpstreamCluster, UpstreamRegistry};
use crate::util::FxBuildHasher;
use anyhow::{anyhow, Result};
use http::header::{HeaderName, HeaderValue};
use http::Method;
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

const BIT_GET: u16 = 1 << 0;
const BIT_POST: u16 = 1 << 1;
const BIT_PUT: u16 = 1 << 2;
const BIT_PATCH: u16 = 1 << 3;
const BIT_DELETE: u16 = 1 << 4;
const BIT_HEAD: u16 = 1 << 5;
const BIT_OPTIONS: u16 = 1 << 6;
const BIT_ANY: u16 = u16::MAX;

/// Single-instruction HTTP method matcher using a `u16` bitmask for standard methods.
#[derive(Debug, Clone)]
pub struct MethodMask {
    bits: u16,
    custom: Vec<Method>,
}

impl MethodMask {
    fn from_methods(methods: &[Method]) -> Self {
        if methods.is_empty() {
            return Self {
                bits: BIT_ANY,
                custom: Vec::new(),
            };
        }
        let mut bits = 0u16;
        let mut custom = Vec::new();
        for m in methods {
            match method_bit(m) {
                Some(b) => bits |= b,
                None => custom.push(m.clone()),
            }
        }
        Self { bits, custom }
    }

    #[inline]
    pub fn is_wildcard(&self) -> bool {
        self.bits == BIT_ANY
    }

    #[inline]
    pub fn matches(&self, method: &Method) -> bool {
        if self.bits == BIT_ANY {
            return true;
        }
        if let Some(b) = method_bit(method) {
            (self.bits & b) != 0
        } else {
            self.custom.contains(method)
        }
    }
}

#[inline]
fn method_bit(m: &Method) -> Option<u16> {
    match *m {
        Method::GET => Some(BIT_GET),
        Method::POST => Some(BIT_POST),
        Method::PUT => Some(BIT_PUT),
        Method::PATCH => Some(BIT_PATCH),
        Method::DELETE => Some(BIT_DELETE),
        Method::HEAD => Some(BIT_HEAD),
        Method::OPTIONS => Some(BIT_OPTIONS),
        _ => None,
    }
}

/// Pre-linked route entry holding direct `Arc` handles to its upstream cluster, auth policy,
/// GCRA rate limiter, and edge response cache — zero `HashMap` lookups on the hot path.
pub struct CompiledRoute {
    pub index: usize,
    pub name: String,
    pub methods: MethodMask,
    pub upstream: Arc<UpstreamCluster>,
    pub auth: Option<Arc<CompiledAuthPolicy>>,
    pub rate_limiter: Option<Arc<RouteRateLimiter>>,
    pub edge_cache: Option<Arc<RouteEdgeCache>>,
    pub cors: Option<Arc<CompiledCors>>,
    pub latency: Arc<RouteLatencyMetrics>,
    pub strip_prefix: Option<String>,
    pub timeout: Option<Duration>,
    pub hedge_after: Option<Duration>,
    pub buffer_response_bytes: Option<usize>,
    pub compress: bool,
    pub add_request_headers: Vec<(HeaderName, HeaderValue)>,
    pub add_response_headers: Vec<(HeaderName, HeaderValue)>,
    requires_trailing_slash: bool,
    prefix_len: usize,
}

#[derive(Default)]
struct BuildPrefixNode {
    routes: Vec<CompiledRoute>,
    children: HashMap<Box<str>, BuildPrefixNode>,
}

impl BuildPrefixNode {
    fn freeze(self) -> PrefixNode {
        let mut entries: Vec<(Box<str>, PrefixNode)> = self
            .children
            .into_iter()
            .map(|(k, v)| (k, v.freeze()))
            .collect();
        let children = if entries.len() <= 12 {
            // Sort by length then bytes for predictable cache-friendly linear scan (zero hashing)
            entries.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));
            PrefixChildren::Small(entries.into_boxed_slice())
        } else {
            let mut map = HashMap::with_capacity_and_hasher(entries.len(), FxBuildHasher);
            for (k, v) in entries {
                map.insert(k, v);
            }
            PrefixChildren::Large(map)
        };
        PrefixNode {
            routes: self.routes.into_boxed_slice(),
            children,
        }
    }
}

enum PrefixChildren {
    Small(Box<[(Box<str>, PrefixNode)]>),
    Large(HashMap<Box<str>, PrefixNode, FxBuildHasher>),
}

impl PrefixChildren {
    #[inline]
    fn get(&self, seg: &str) -> Option<&PrefixNode> {
        match self {
            PrefixChildren::Small(slice) => {
                let len = seg.len();
                for (k, node) in slice.iter() {
                    if k.len() == len && k.as_ref() == seg {
                        return Some(node);
                    }
                }
                None
            }
            PrefixChildren::Large(map) => map.get(seg),
        }
    }
}

struct PrefixNode {
    routes: Box<[CompiledRoute]>,
    children: PrefixChildren,
}

/// O(1) exact-match + O(path-depth) cache-friendly segment Radix Trie router (zero SipHash).
pub struct Router {
    exact_routes: HashMap<Box<str>, Vec<CompiledRoute>, FxBuildHasher>,
    prefix_root: PrefixNode,
    route_latencies: Vec<(String, Arc<RouteLatencyMetrics>)>,
}

impl Router {
    pub fn compile(
        routes: &[RouteConfig],
        upstreams: &UpstreamRegistry,
        auth_registry: &AuthRegistry,
        rate_limiters: &RateLimiterRegistry,
        edge_caches: &EdgeCacheRegistry,
        global_cors: Option<&Arc<CompiledCors>>,
    ) -> Result<Self> {
        let mut exact_routes: HashMap<Box<str>, Vec<CompiledRoute>, FxBuildHasher> =
            HashMap::with_hasher(FxBuildHasher);
        let mut prefix_root = BuildPrefixNode::default();
        let mut route_latencies = Vec::with_capacity(routes.len());

        for (index, cfg) in routes.iter().enumerate() {
            let parsed_methods: Vec<Method> = cfg
                .methods
                .iter()
                .map(|m| Method::from_str(m))
                .collect::<std::result::Result<_, _>>()?;
            let methods = MethodMask::from_methods(&parsed_methods);

            let upstream = upstreams.get(&cfg.upstream).cloned().ok_or_else(|| {
                anyhow!(
                    "Route #{index} references unknown upstream '{}'",
                    cfg.upstream
                )
            })?;

            let auth = match &cfg.auth {
                Some(name) => Some(auth_registry.get(name).cloned().ok_or_else(|| {
                    anyhow!("Route #{index} references unknown auth policy '{name}'")
                })?),
                None => None,
            };

            let rate_limiter = rate_limiters.get(index).cloned();
            let edge_cache = edge_caches.get(index).cloned();
            let cors = match &cfg.cors {
                Some(c) => Some(CompiledCors::compile(c)?),
                None => global_cors.cloned(),
            };
            let latency = Arc::new(RouteLatencyMetrics::new());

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

            let hedge_after = match cfg.hedge_after_ms {
                Some(0) => None,
                Some(ms) => Some(Duration::from_millis(ms)),
                None => upstream.hedge_after,
            };
            let buffer_response_bytes = cfg.buffer_response_bytes.filter(|&b| b > 0);

            if let Some(exact) = &cfg.exact {
                let route_name = cfg.name.clone().unwrap_or_else(|| format!("exact:{exact}"));
                route_latencies.push((route_name.clone(), Arc::clone(&latency)));
                let compiled = CompiledRoute {
                    index,
                    name: route_name,
                    methods,
                    upstream,
                    auth,
                    rate_limiter,
                    edge_cache,
                    cors,
                    latency,
                    strip_prefix: cfg.strip_prefix.clone(),
                    timeout: cfg.timeout_ms.map(Duration::from_millis),
                    hedge_after,
                    buffer_response_bytes,
                    compress: cfg.compress,
                    add_request_headers,
                    add_response_headers,
                    requires_trailing_slash: false,
                    prefix_len: exact.len(),
                };
                let entry = exact_routes.entry(exact.as_str().into()).or_default();
                entry.push(compiled);
                sort_route_candidates(entry);
            } else if let Some(prefix) = &cfg.prefix {
                let requires_trailing_slash = prefix.len() > 1 && prefix.ends_with('/');
                let route_name = cfg
                    .name
                    .clone()
                    .unwrap_or_else(|| format!("prefix:{prefix}"));
                route_latencies.push((route_name.clone(), Arc::clone(&latency)));
                let compiled = CompiledRoute {
                    index,
                    name: route_name,
                    methods,
                    upstream,
                    auth,
                    rate_limiter,
                    edge_cache,
                    cors,
                    latency,
                    strip_prefix: cfg.strip_prefix.clone(),
                    timeout: cfg.timeout_ms.map(Duration::from_millis),
                    hedge_after,
                    buffer_response_bytes,
                    compress: cfg.compress,
                    add_request_headers,
                    add_response_headers,
                    requires_trailing_slash,
                    prefix_len: prefix.len(),
                };

                let mut node = &mut prefix_root;
                let trimmed = prefix.trim_matches('/');
                if !trimmed.is_empty() {
                    for seg in trimmed.split('/') {
                        node = node.children.entry(seg.into()).or_default();
                    }
                }
                node.routes.push(compiled);
                sort_route_candidates(&mut node.routes);
            } else {
                unreachable!("validated route must have exact or prefix");
            }
        }

        Ok(Self {
            exact_routes,
            prefix_root: prefix_root.freeze(),
            route_latencies,
        })
    }

    pub fn route_latencies(&self) -> &[(String, Arc<RouteLatencyMetrics>)] {
        &self.route_latencies
    }

    #[inline]
    pub fn match_request(&self, method: &Method, path: &str) -> Option<&CompiledRoute> {
        // 1. O(1) exact match lookup (highest precedence, matching Nginx `location =`)
        if !self.exact_routes.is_empty() {
            if let Some(candidates) = self.exact_routes.get(path) {
                for route in candidates {
                    if route.methods.matches(method) {
                        return Some(route);
                    }
                }
            }
        }

        // 2. O(path-depth) segment Radix Trie longest-prefix match
        let mut best: Option<&CompiledRoute> = None;
        let mut node = &self.prefix_root;

        if !node.routes.is_empty() && path.starts_with('/') {
            if let Some(r) = pick_matching(&node.routes, method, path) {
                best = Some(r);
            }
        }

        let trimmed = path.strip_prefix('/').unwrap_or(path);
        if !trimmed.is_empty() {
            for seg in trimmed.split('/') {
                if seg.is_empty() {
                    break;
                }
                let Some(next) = node.children.get(seg) else {
                    break;
                };
                node = next;
                if !node.routes.is_empty() {
                    if let Some(r) = pick_matching(&node.routes, method, path) {
                        best = Some(r);
                    }
                }
            }
        }

        best
    }
}

#[inline]
fn pick_matching<'a>(
    candidates: &'a [CompiledRoute],
    method: &Method,
    path: &str,
) -> Option<&'a CompiledRoute> {
    for route in candidates {
        if route.requires_trailing_slash && path.len() < route.prefix_len {
            continue;
        }
        if route.methods.matches(method) {
            return Some(route);
        }
    }
    None
}

fn sort_route_candidates(routes: &mut [CompiledRoute]) {
    routes.sort_by(|a, b| {
        b.prefix_len
            .cmp(&a.prefix_len)
            .then_with(|| a.methods.is_wildcard().cmp(&b.methods.is_wildcard()))
            .then_with(|| a.index.cmp(&b.index))
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GatewayConfig;

    #[test]
    fn exact_beats_prefix_and_longest_prefix_wins() {
        let cfg = GatewayConfig::from_toml_str(
            r#"
            [upstreams.orders]
            servers = ["http://127.0.0.1:8000"]

            [upstreams.auth]
            servers = ["http://127.0.0.1:8001"]

            [[routes]]
            name = "orders-protected"
            prefix = "/api/v1/orders"
            upstream = "orders"

            [[routes]]
            name = "orders-health"
            exact = "/api/v1/orders/health/"
            upstream = "orders"

            [[routes]]
            name = "orders-public"
            prefix = "/api/v1/orders/public"
            upstream = "auth"

            [[routes]]
            name = "auth-trailing"
            prefix = "/api/v1/auth/"
            upstream = "auth"
        "#,
        )
        .unwrap();

        let upstreams = UpstreamRegistry::build(&cfg.upstreams).unwrap();
        let auth = AuthRegistry::build(&cfg.auth).unwrap();
        let rls = RateLimiterRegistry::build(&cfg.routes);
        let ecs = EdgeCacheRegistry::build(&cfg.routes);
        let router = Router::compile(&cfg.routes, &upstreams, &auth, &rls, &ecs, None).unwrap();

        assert_eq!(
            router
                .match_request(&Method::GET, "/api/v1/orders/health/")
                .unwrap()
                .name,
            "orders-health"
        );
        assert_eq!(
            router
                .match_request(&Method::GET, "/api/v1/orders/public/list")
                .unwrap()
                .name,
            "orders-public"
        );
        assert_eq!(
            router
                .match_request(&Method::GET, "/api/v1/orders/42")
                .unwrap()
                .name,
            "orders-protected"
        );
        assert_eq!(
            router
                .match_request(&Method::GET, "/api/v1/orders")
                .unwrap()
                .name,
            "orders-protected"
        );
        assert_eq!(
            router
                .match_request(&Method::GET, "/api/v1/auth/login")
                .unwrap()
                .name,
            "auth-trailing"
        );
        // Trailing-slash prefix `/api/v1/auth/` does not match `/api/v1/auth`
        assert!(router.match_request(&Method::GET, "/api/v1/auth").is_none());
        // Segment boundary protection
        assert!(router
            .match_request(&Method::GET, "/api/v1/orders_other")
            .is_none());
    }
}
