use bytes::Bytes;
use http_body_util::{Full, Limited};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use std::error::Error as StdError;
use std::pin::Pin;
use std::task::{Context, Poll};

pub type BoxError = Box<dyn StdError + Send + Sync + 'static>;

/// Zero-boxing concrete HTTP body enum supporting empty bodies, buffered responses,
/// zero-copy streaming `Incoming` bodies, and size-limited streaming uploads without
/// heap-allocating `BoxBody` trait objects on every request/response.
pub enum ProxyBody {
    Empty,
    Full(Full<Bytes>),
    Incoming(Incoming),
    Limited(Limited<Incoming>),
    /// Used when probing frame 1 of an unknown-length response exceeds the buffer shield
    /// and seamlessly falls back to zero-copy streaming. Boxed to keep `ProxyBody` compact.
    Prefixed(Box<(Option<Frame<Bytes>>, Incoming)>),
}

impl ProxyBody {
    #[inline]
    pub fn empty() -> Self {
        Self::Empty
    }

    #[inline]
    pub fn full(bytes: Bytes) -> Self {
        if bytes.is_empty() {
            Self::Empty
        } else {
            Self::Full(Full::new(bytes))
        }
    }

    #[inline]
    pub fn incoming(body: Incoming) -> Self {
        Self::Incoming(body)
    }

    #[inline]
    pub fn limited(body: Incoming, max_bytes: usize) -> Self {
        Self::Limited(Limited::new(body, max_bytes))
    }

    #[inline]
    pub fn prefixed(first: Frame<Bytes>, rest: Incoming) -> Self {
        Self::Prefixed(Box::new((Some(first), rest)))
    }
}

impl Body for ProxyBody {
    type Data = Bytes;
    type Error = BoxError;

    #[inline]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            ProxyBody::Empty => Poll::Ready(None),
            ProxyBody::Full(inner) => match Pin::new(inner).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
                Poll::Ready(Some(Err(never))) => match never {},
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
            ProxyBody::Incoming(inner) => match Pin::new(inner).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
                Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(Box::new(err)))),
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
            ProxyBody::Limited(inner) => Pin::new(inner).poll_frame(cx),
            ProxyBody::Prefixed(boxed) => {
                let (first, rest) = &mut **boxed;
                if let Some(frame) = first.take() {
                    return Poll::Ready(Some(Ok(frame)));
                }
                match Pin::new(rest).poll_frame(cx) {
                    Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
                    Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(Box::new(err)))),
                    Poll::Ready(None) => Poll::Ready(None),
                    Poll::Pending => Poll::Pending,
                }
            }
        }
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        match self {
            ProxyBody::Empty => true,
            ProxyBody::Full(inner) => inner.is_end_stream(),
            ProxyBody::Incoming(inner) => inner.is_end_stream(),
            ProxyBody::Limited(inner) => inner.is_end_stream(),
            ProxyBody::Prefixed(boxed) => boxed.0.is_none() && boxed.1.is_end_stream(),
        }
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        match self {
            ProxyBody::Empty => SizeHint::with_exact(0),
            ProxyBody::Full(inner) => inner.size_hint(),
            ProxyBody::Incoming(inner) => inner.size_hint(),
            ProxyBody::Limited(inner) => inner.size_hint(),
            ProxyBody::Prefixed(boxed) => boxed.1.size_hint(),
        }
    }
}
