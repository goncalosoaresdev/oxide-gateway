use http::header::HeaderValue;
use std::ops::Deref;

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
