use crate::config::RateLimitConfig;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use moka::sync::Cache;
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

static EPOCH: OnceLock<Instant> = OnceLock::new();

#[inline]
fn instant_to_nanos(now: Instant) -> u64 {
    let epoch = *EPOCH.get_or_init(|| now);
    now.saturating_duration_since(epoch)
        .as_nanos()
        .min(u64::MAX as u128) as u64
}

#[derive(Debug, Clone)]
pub enum RateLimitKey {
    Ip,
    Header(HeaderName),
}

pub struct RateLimitDecision {
    pub allowed: bool,
    pub remaining: u32,
    pub retry_after_secs: u64,
}

/// Lock-free GCRA (Generic Cell Rate Algorithm) rate limiter backed by a bounded
/// auto-evicting Moka cache. Steady-state checks perform zero heap allocations
/// (`&str` lookup) and zero mutex locks (single atomic CAS on TAT).
pub struct RouteRateLimiter {
    key_selector: RateLimitKey,
    emission_interval_ns: u64,
    burst_offset_ns: u64,
    buckets: Cache<String, Arc<AtomicU64>>,
}

impl RouteRateLimiter {
    pub fn new(cfg: &RateLimitConfig) -> Self {
        let key_selector = if let Some(h) = cfg.key.strip_prefix("header:") {
            RateLimitKey::Header(HeaderName::from_str(h).expect("validated rate limit header name"))
        } else {
            RateLimitKey::Ip
        };

        let emission_interval_ns = ((1_000_000_000.0 / cfg.requests_per_sec).round() as u64).max(1);
        let burst_offset_ns = emission_interval_ns.saturating_mul(cfg.burst.max(1) as u64);

        let buckets = Cache::builder()
            .max_capacity(cfg.max_keys.max(1000))
            .time_to_idle(Duration::from_secs(300))
            .build();

        Self {
            key_selector,
            emission_interval_ns,
            burst_offset_ns,
            buckets,
        }
    }

    pub fn check(&self, remote_ip: &str, headers: &HeaderMap) -> RateLimitDecision {
        self.check_with_context(remote_ip, headers, None, None, Instant::now())
    }

    /// Evaluates GCRA rate limit reusing the caller's `Instant` (eliminates extra
    /// `clock_gettime` syscall) and reading injected auth/route headers without requiring
    /// prior mutation of `HeaderMap`.
    pub fn check_with_context(
        &self,
        remote_ip: &str,
        headers: &HeaderMap,
        auth_inject: Option<&[(HeaderName, HeaderValue)]>,
        route_add: Option<&[(HeaderName, HeaderValue)]>,
        now_instant: Instant,
    ) -> RateLimitDecision {
        let key_str = match &self.key_selector {
            RateLimitKey::Ip => remote_ip,
            RateLimitKey::Header(name) => route_add
                .and_then(|list| list.iter().rev().find(|(k, _)| k == name).map(|(_, v)| v))
                .or_else(|| {
                    auth_inject
                        .and_then(|list| list.iter().rev().find(|(k, _)| k == name).map(|(_, v)| v))
                })
                .or_else(|| headers.get(name))
                .and_then(|v| v.to_str().ok())
                .filter(|s| !s.is_empty())
                .unwrap_or(remote_ip),
        };

        // Zero-allocation fast path: borrow `&str` on warm keys
        let tat_cell = if let Some(existing) = self.buckets.get(key_str) {
            existing
        } else {
            self.buckets
                .get_with(key_str.to_string(), || Arc::new(AtomicU64::new(0)))
        };

        let now = instant_to_nanos(now_instant);
        let interval = self.emission_interval_ns;
        let burst_window = self.burst_offset_ns;

        loop {
            let prev_tat = tat_cell.load(Ordering::Relaxed);
            let tat = prev_tat.max(now);
            let new_tat = tat.saturating_add(interval);
            let allow_at = new_tat.saturating_sub(burst_window);

            if now < allow_at {
                let wait_ns = allow_at - now;
                let wait_secs = wait_ns.div_ceil(1_000_000_000).max(1);
                return RateLimitDecision {
                    allowed: false,
                    remaining: 0,
                    retry_after_secs: wait_secs,
                };
            }

            if tat_cell
                .compare_exchange_weak(prev_tat, new_tat, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                let used_ns = new_tat.saturating_sub(now);
                let remaining_ns = burst_window.saturating_sub(used_ns);
                let remaining = (remaining_ns / interval).min(u32::MAX as u64) as u32;
                return RateLimitDecision {
                    allowed: true,
                    remaining,
                    retry_after_secs: 0,
                };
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
