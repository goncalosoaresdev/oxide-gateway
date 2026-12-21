use crate::config::RateLimitConfig;
use http::header::{HeaderMap, HeaderName};
use moka::sync::Cache;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub enum RateLimitKey {
    Ip,
    Header(HeaderName),
}

struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

pub struct RateLimitDecision {
    pub allowed: bool,
    pub remaining: u32,
    pub retry_after_secs: u64,
}

pub struct RouteRateLimiter {
    key_selector: RateLimitKey,
    rate_per_sec: f64,
    burst: f64,
    buckets: Cache<String, Arc<Mutex<TokenBucket>>>,
}

impl RouteRateLimiter {
    pub fn new(cfg: &RateLimitConfig) -> Self {
        let key_selector = if let Some(h) = cfg.key.strip_prefix("header:") {
            RateLimitKey::Header(HeaderName::from_str(h).expect("validated rate limit header name"))
        } else {
            RateLimitKey::Ip
        };

        let buckets = Cache::builder()
            .max_capacity(cfg.max_keys.max(1000))
            .time_to_idle(Duration::from_secs(300))
            .build();

        Self {
            key_selector,
            rate_per_sec: cfg.requests_per_sec,
            burst: cfg.burst as f64,
            buckets,
        }
    }

    pub fn check(&self, remote_ip: &str, headers: &HeaderMap) -> RateLimitDecision {
        let key = match &self.key_selector {
            RateLimitKey::Ip => remote_ip.to_string(),
            RateLimitKey::Header(name) => headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .filter(|s| !s.is_empty())
                .unwrap_or(remote_ip)
                .to_string(),
        };

        let now = Instant::now();
        let bucket = self.buckets.get_with(key, || {
            Arc::new(Mutex::new(TokenBucket {
                tokens: self.burst,
                last_refill: now,
            }))
        });

        let mut guard = bucket.lock();
        let elapsed = now
            .saturating_duration_since(guard.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            guard.tokens = (guard.tokens + elapsed * self.rate_per_sec).min(self.burst);
            guard.last_refill = now;
        }

        if guard.tokens >= 1.0 {
            guard.tokens -= 1.0;
            RateLimitDecision {
                allowed: true,
                remaining: guard.tokens.floor() as u32,
                retry_after_secs: 0,
            }
        } else {
            let needed = 1.0 - guard.tokens;
            let wait_secs = (needed / self.rate_per_sec).ceil().max(1.0) as u64;
            RateLimitDecision {
                allowed: false,
                remaining: 0,
                retry_after_secs: wait_secs,
            }
        }
    }
}

pub struct RateLimiterRegistry {
    limiters: HashMap<usize, Arc<RouteRateLimiter>>,
}

impl RateLimiterRegistry {
    pub fn build(routes: &[crate::config::RouteConfig]) -> Self {
        let mut limiters = HashMap::new();
        for (idx, route) in routes.iter().enumerate() {
            if let Some(cfg) = &route.rate_limit {
                limiters.insert(idx, Arc::new(RouteRateLimiter::new(cfg)));
            }
        }
        Self { limiters }
    }

    #[inline]
    pub fn get(&self, route_index: usize) -> Option<&Arc<RouteRateLimiter>> {
        self.limiters.get(&route_index)
    }
}
