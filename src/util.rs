use http::header::{HeaderName, HeaderValue};
use std::cell::Cell;
use std::hash::{BuildHasher, Hasher};
use std::ops::Deref;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

pub const X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");
pub const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
pub const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
pub const X_RATELIMIT_REMAINING: HeaderName = HeaderName::from_static("x-ratelimit-remaining");
pub const X_GATEWAY_CACHE: HeaderName = HeaderName::from_static("x-gateway-cache");
pub const X_AUTH_CACHE: HeaderName = HeaderName::from_static("x-auth-cache");
pub const X_POWERED_BY: HeaderName = HeaderName::from_static("x-powered-by");
pub const X_OXIDE_DRAINING: HeaderName = HeaderName::from_static("x-oxide-draining");
pub const X_OXIDE_LOAD: HeaderName = HeaderName::from_static("x-oxide-load");
pub const X_OXIDE_DEADLINE_MS: HeaderName = HeaderName::from_static("x-oxide-deadline-ms");
pub const X_OXIDE_CACHE_TAGS: HeaderName = HeaderName::from_static("x-oxide-cache-tags");
pub const X_OXIDE_PURGE_TAGS: HeaderName = HeaderName::from_static("x-oxide-purge-tags");
pub const KEEP_ALIVE: HeaderName = HeaderName::from_static("keep-alive");
pub const TRAILERS: HeaderName = HeaderName::from_static("trailers");

/// 128-byte cache-line-padded wrapper to prevent false sharing between hot atomic
/// counters across cores on both x86-64 (64B + adjacent prefetch) and ARM64 (128B).
#[repr(align(128))]
#[derive(Debug, Default)]
pub struct CachePadded<T>(T);

impl<T> CachePadded<T> {
    #[inline]
    pub const fn new(value: T) -> Self {
        Self(value)
    }
}

impl<T> Deref for CachePadded<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

static NEXT_WORKER_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static TPC_WORKER_SLOT: Cell<Option<usize>> = const { Cell::new(None) };
    static WORKER_STRIPE: usize = TPC_WORKER_SLOT.with(|c| c.get()).unwrap_or_else(|| {
        NEXT_WORKER_STRIPE.fetch_add(1, Ordering::Relaxed)
    });
    static FAST_RNG: Cell<[u64; 2]> = Cell::new({
        let mut seed = [0u8; 16];
        rand::fill(&mut seed);
        let s0 = u64::from_ne_bytes(seed[0..8].try_into().unwrap()) | 1;
        let s1 = u64::from_ne_bytes(seed[8..16].try_into().unwrap()) | 1;
        [s0, s1]
    });
}

/// Binds the current OS thread to a dedicated Thread-Per-Core worker slot (`0..N`).
/// Must be called once on worker startup before handling requests.
#[inline]
pub fn set_tpc_worker_slot(slot: usize) {
    TPC_WORKER_SLOT.with(|c| c.set(Some(slot)));
}

/// Returns the Thread-Per-Core worker slot ID if running on a dedicated `current_thread`
/// data-plane worker, or `None` on multi-thread Tokio / control-plane threads.
#[inline]
pub fn tpc_worker_slot() -> Option<usize> {
    TPC_WORKER_SLOT.with(|c| c.get())
}

/// Returns a stable, zero-contention thread-local stripe index for sharded counters,
/// latency histograms, and worker-pinned upstream client channels.
#[inline]
pub fn worker_stripe_id() -> usize {
    TPC_WORKER_SLOT
        .with(|c| c.get())
        .unwrap_or_else(|| WORKER_STRIPE.with(|id| *id))
}

pub const COUNTER_SHARDS: usize = 8;

/// 8-way cache-line-padded sharded atomic counter to eliminate cross-core cache-line
/// bouncing on ultra-hot monotonic counters (summed only on `/_oxide/stats` & `/metrics`).
pub struct ShardedCounter {
    shards: [CachePadded<AtomicU64>; COUNTER_SHARDS],
}

impl Default for ShardedCounter {
    fn default() -> Self {
        Self::new()
    }
}

impl ShardedCounter {
    pub fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| CachePadded::new(AtomicU64::new(0))),
        }
    }

    #[inline]
    pub fn inc(&self) {
        self.shards[worker_stripe_id() & (COUNTER_SHARDS - 1)].fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn load(&self) -> u64 {
        let mut sum = 0u64;
        for s in &self.shards {
            sum = sum.wrapping_add(s.load(Ordering::Relaxed));
        }
        sum
    }
}

/// Fast non-cryptographic 128-bit hex `X-Request-Id` generator using a thread-local
/// Xoroshiro128++ state seeded from OS CSPRNG once per worker thread.
#[inline]
pub fn fast_request_id() -> HeaderValue {
    let (a, b) = FAST_RNG.with(|cell| {
        let mut s = cell.get();
        let r1 = xoroshiro_next(&mut s);
        let r2 = xoroshiro_next(&mut s);
        cell.set(s);
        (r1, r2)
    });
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hex = [0u8; 32];
    let bytes_a = a.to_ne_bytes();
    let bytes_b = b.to_ne_bytes();
    for i in 0..8 {
        hex[i * 2] = HEX[(bytes_a[i] >> 4) as usize];
        hex[i * 2 + 1] = HEX[(bytes_a[i] & 0x0f) as usize];
        hex[(i + 8) * 2] = HEX[(bytes_b[i] >> 4) as usize];
        hex[(i + 8) * 2 + 1] = HEX[(bytes_b[i] & 0x0f) as usize];
    }
    HeaderValue::from_bytes(&hex).expect("hex bytes are valid ASCII header")
}

#[inline]
fn xoroshiro_next(s: &mut [u64; 2]) -> u64 {
    let s0 = s[0];
    let mut s1 = s[1];
    let result = s0.wrapping_add(s1).rotate_left(17).wrapping_add(s0);
    s1 ^= s0;
    s[0] = s0.rotate_left(49) ^ s1 ^ (s1 << 21);
    s[1] = s1.rotate_left(28);
    result
}

/// Zero-overhead identity hasher for keys that are already uniformly distributed digests
/// (e.g., BLAKE3 `[u8; 32]` or XXH3-128 `[u8; 16]`), eliminating redundant SipHash-1-3 in Moka.
#[derive(Clone, Default)]
pub struct IdentityBuildHasher;

pub struct IdentityHasher(u64);

impl BuildHasher for IdentityBuildHasher {
    type Hasher = IdentityHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        IdentityHasher(0)
    }
}

impl Hasher for IdentityHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        if bytes.len() >= 8 {
            self.0 = u64::from_ne_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
        } else {
            let mut acc = self.0;
            for &b in bytes {
                acc = acc.rotate_left(8) ^ (b as u64);
            }
            self.0 = acc;
        }
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = i;
    }

    #[inline]
    fn write_u128(&mut self, i: u128) {
        self.0 = i as u64;
    }
}

/// Fast non-cryptographic Fx-style hasher for read-only compiled tables (e.g., `Router`).
#[derive(Clone, Default)]
pub struct FxBuildHasher;

pub struct FxHasher(u64);

const FX_K: u64 = 0x517cc1b727220a95;

impl BuildHasher for FxBuildHasher {
    type Hasher = FxHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FxHasher(0)
    }
}

impl FxHasher {
    #[inline]
    fn add_word(&mut self, word: u64) {
        self.0 = (self.0.rotate_left(5) ^ word).wrapping_mul(FX_K);
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            let w = u64::from_ne_bytes(bytes[..8].try_into().unwrap());
            self.add_word(w);
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let w = u32::from_ne_bytes(bytes[..4].try_into().unwrap()) as u64;
            self.add_word(w);
            bytes = &bytes[4..];
        }
        if bytes.len() >= 2 {
            let w = u16::from_ne_bytes(bytes[..2].try_into().unwrap()) as u64;
            self.add_word(w);
            bytes = &bytes[2..];
        }
        if let Some(&b) = bytes.first() {
            self.add_word(b as u64);
        }
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add_word(i as u64);
    }
}

/// Zero-allocation stack formatter converting `u64` directly into an HTTP `HeaderValue`
/// (avoids `String` heap allocation for `Content-Length`, `X-RateLimit-Remaining`, `Retry-After`).
#[inline]
pub fn u64_to_header_value(mut n: u64) -> HeaderValue {
    if n == 0 {
        return HeaderValue::from_static("0");
    }
    let mut buf = [0u8; 20];
    let mut idx = 20;
    while n > 0 {
        idx -= 1;
        buf[idx] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    HeaderValue::from_bytes(&buf[idx..]).expect("ASCII digits are always valid HeaderValue")
}
