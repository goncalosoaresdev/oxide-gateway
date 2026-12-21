use http::StatusCode;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Matches OxidePHP v0.0.4's `oxide_request_duration_seconds` buckets identically so Grafana
/// can compare gateway edge latency and PHP worker latency side-by-side.
pub const LATENCY_BUCKET_LABELS: [&str; 12] = [
    "0.001", "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5", "10",
];
pub const LATENCY_BUCKET_BOUNDS_NANOS: [u64; 12] = [
    1_000_000,
    5_000_000,
    10_000_000,
    25_000_000,
    50_000_000,
    100_000_000,
    250_000_000,
    500_000_000,
    1_000_000_000,
    2_500_000_000,
    5_000_000_000,
    10_000_000_000,
];

pub const STATUS_CLASS_LABELS: [&str; 4] = ["2xx", "3xx", "4xx", "5xx"];

/// Lock-free fixed-bucket Prometheus latency histogram (zero allocations on observe).
pub struct RequestLatencyHistogram {
    buckets: [AtomicU64; 12],
    count: AtomicU64,
    sum_nanos: AtomicU64,
}

impl Default for RequestLatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl RequestLatencyHistogram {
    pub fn new() -> Self {
        Self {
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            count: AtomicU64::new(0),
            sum_nanos: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn observe(&self, duration: Duration) {
        let nanos = duration
            .as_secs()
            .saturating_mul(1_000_000_000)
            .saturating_add(duration.subsec_nanos() as u64);
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_nanos.fetch_add(nanos, Ordering::Relaxed);
        for (idx, &bound) in LATENCY_BUCKET_BOUNDS_NANOS.iter().enumerate() {
            if nanos <= bound {
                self.buckets[idx].fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
    }

    pub fn snapshot(&self) -> ([u64; 12], u64, f64) {
        let mut cumulative = [0u64; 12];
        let mut running = 0u64;
        for (i, bucket) in self.buckets.iter().enumerate() {
            running = running.saturating_add(bucket.load(Ordering::Relaxed));
            cumulative[i] = running;
        }
        let total = self.count.load(Ordering::Relaxed).max(running);
        let sum_secs = (self.sum_nanos.load(Ordering::Relaxed) as f64) / 1_000_000_000.0;
        (cumulative, total, sum_secs)
    }

    #[inline]
    pub fn total_count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }
}

/// Per-route latency histograms partitioned by HTTP status class (`2xx`, `3xx`, `4xx`, `5xx`).
pub struct RouteLatencyMetrics {
    by_class: [RequestLatencyHistogram; 4],
}

impl Default for RouteLatencyMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl RouteLatencyMetrics {
    pub fn new() -> Self {
        Self {
            by_class: std::array::from_fn(|_| RequestLatencyHistogram::new()),
        }
    }

    #[inline]
    pub fn observe(&self, status: StatusCode, duration: Duration) {
        let idx = match status.as_u16() {
            200..=299 => 0,
            300..=399 => 1,
            400..=499 => 2,
            _ => 3,
        };
        self.by_class[idx].observe(duration);
    }

    pub fn write_prometheus(&self, out: &mut String, route_name: &str) {
        for (idx, hist) in self.by_class.iter().enumerate() {
            if hist.total_count() == 0 {
                continue;
            }
            let status_class = STATUS_CLASS_LABELS[idx];
            let (cumulative, total, sum_secs) = hist.snapshot();
            for (b_idx, label) in LATENCY_BUCKET_LABELS.iter().enumerate() {
                let _ = writeln!(
                    out,
                    "oxide_gateway_request_duration_seconds_bucket{{route=\"{route_name}\",status_class=\"{status_class}\",le=\"{label}\"}} {}",
                    cumulative[b_idx]
                );
            }
            let _ = writeln!(
                out,
                "oxide_gateway_request_duration_seconds_bucket{{route=\"{route_name}\",status_class=\"{status_class}\",le=\"+Inf\"}} {total}"
            );
            let _ = writeln!(
                out,
                "oxide_gateway_request_duration_seconds_sum{{route=\"{route_name}\",status_class=\"{status_class}\"}} {sum_secs:.6}"
            );
            let _ = writeln!(
                out,
                "oxide_gateway_request_duration_seconds_count{{route=\"{route_name}\",status_class=\"{status_class}\"}} {total}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_histogram_matches_oxidephp_cumulative_buckets() {
        let h = RequestLatencyHistogram::new();
        h.observe(Duration::from_micros(500)); // <= 0.001s (idx 0)
        h.observe(Duration::from_millis(8)); // <= 0.01s (idx 2)
        h.observe(Duration::from_millis(300)); // <= 0.5s (idx 7)
        h.observe(Duration::from_secs(15)); // > 10s (+Inf only)

        let (buckets, total, sum_secs) = h.snapshot();
        assert_eq!(total, 4);
        assert_eq!(buckets[0], 1);
        assert_eq!(buckets[1], 1);
        assert_eq!(buckets[2], 2);
        assert_eq!(buckets[7], 3);
        assert_eq!(buckets[11], 3);
        assert!(sum_secs > 15.3 && sum_secs < 15.4);
    }
}
