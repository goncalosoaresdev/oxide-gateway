use crate::config::GatewayConfig;
use crate::server::{bind_listener, serve_with_listeners, GatewayState};
use anyhow::Result;
use bytes::Bytes;
use http::{header, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http2::Builder as Http2Builder;
use hyper::service::service_fn;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::convert::Infallible;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;

/// Self-contained synthetic workload exercising every hot path (HTTP/1.1 & HTTP/2 h2c proxy,
/// Radix Trie routing, Moka auth cache + BLAKE3, GCRA rate limiter, edge cache + zstd/gzip/304,
/// and `/healthz`) to generate accurate LLVM Profile-Guided Optimization (PGO) profiles during
/// release builds with zero external tooling.
pub async fn run_pgo_training() -> Result<()> {
    let up_listener = TcpListener::bind("127.0.0.1:0").await?;
    let up_addr = up_listener.local_addr()?;
    let (up_stop_tx, mut up_stop_rx) = watch::channel(false);

    let sample_json = Bytes::from(
        serde_json::to_vec(&serde_json::json!({
            "items": (0..32).map(|i| format!("oxide-pgo-catalog-item-{i}")).collect::<Vec<_>>(),
            "status": "ok"
        }))
        .unwrap(),
    );
    let sample_clone = sample_json.clone();

    tokio::spawn(async move {
        let builder = Arc::new(Http2Builder::new(TokioExecutor::new()));
        loop {
            tokio::select! {
                _ = up_stop_rx.changed() => break,
                accepted = up_listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let b = Arc::clone(&builder);
                    let body = sample_clone.clone();
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let body = body.clone();
                            async move {
                                let resp = if req.uri().path() == "/api/internal/verify" {
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("x-user-id", "42")
                                        .header("x-tenant-id", "tenant-1")
                                        .header("x-permissions", "catalog.read,orders.write")
                                        .header("x-auth-cache", "HIT")
                                        .body(Full::new(Bytes::new()))
                                        .unwrap()
                                } else {
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(header::CONTENT_TYPE, "application/json")
                                        .header(header::CACHE_CONTROL, "public, max-age=30")
                                        .body(Full::new(body))
                                        .unwrap()
                                };
                                Ok::<_, Infallible>(resp)
                            }
                        });
                        let _ = b.serve_connection(io, svc).await;
                    });
                }
            }
        }
    });

    let cfg = GatewayConfig::from_toml_str(&format!(
        r#"
        [server]
        service_name = "oxide-gateway"

        [upstreams.oxide_app]
        servers = ["http://{up_addr}"]
        protocol = "h2c"
        h2c_connections = 2

        [auth.internal_verify]
        upstream = "oxide_app"
        path = "/api/internal/verify"
        forward_headers = ["Authorization", "X-Tenant-Id"]
        cache_key_headers = ["Authorization", "X-Tenant-Id"]
        cache_ttl_secs = 60
        [auth.internal_verify.copy_response_headers]
        x-user-id = "X-User-Id"
        x-tenant-id = "X-Tenant-Id"
        x-permissions = "X-Permissions"
        [auth.internal_verify.expose_response_headers]
        x-auth-cache = "X-Auth-Cache"
        [auth.internal_verify.static_inject_headers]
        X-Gateway-Secret = "pgo-secret"

        [[routes]]
        prefix = "/api/v1/catalog"
        upstream = "oxide_app"
        auth = "internal_verify"
        [routes.rate_limit]
        requests_per_sec = 100000.0
        burst = 100000
        key = "header:X-Tenant-Id"
        [routes.cache]
        ttl_secs = 30
        cache_authenticated = true
        vary_headers = ["X-Tenant-Id"]
        compress = true

        [[routes]]
        prefix = "/api/v1/orders"
        upstream = "oxide_app"
        auth = "internal_verify"
        [routes.rate_limit]
        requests_per_sec = 100000.0
        burst = 100000
        key = "header:X-Tenant-Id"
        "#
    ))?;

    let pub_listener = bind_listener("127.0.0.1:0".parse()?, 512)?;
    let pub_addr = pub_listener.local_addr()?;
    let state = GatewayState::new(cfg, None)?;
    let (gw_stop_tx, gw_stop_rx) = watch::channel(false);

    let gw_task = tokio::spawn(async move {
        let _ = serve_with_listeners(state, pub_listener, None, gw_stop_rx).await;
    });

    let mut connector = HttpConnector::new();
    connector.set_nodelay(true);
    let h1_client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(connector.clone());
    let h2_client: Client<HttpConnector, Full<Bytes>> = Client::builder(TokioExecutor::new())
        .http2_only(true)
        .build(connector);

    let post_payload = Bytes::from_static(br#"{"sku":"oxide-1","qty":3,"tenant":"t-1"}"#);

    // Concurrent training burst (~12,000 requests across 8 workers) weighted toward real
    // production hot paths: proxied GET/POST over inbound HTTP/1.1 & HTTP/2, auth cache hits,
    // auto X-Request-Id generation, edge cache HIT (zstd/gzip), and /healthz.
    let mut workers = Vec::new();
    for worker_id in 0..8usize {
        let c1 = h1_client.clone();
        let c2 = h2_client.clone();
        let post_body = post_payload.clone();
        workers.push(tokio::spawn(async move {
            for i in 0..1500usize {
                let use_h2 = (i & 3) == 3;
                let client = if use_h2 { &c2 } else { &c1 };
                let req = match i % 10 {
                    0 => Request::builder()
                        .method(Method::GET)
                        .uri(format!("http://{pub_addr}/healthz"))
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                    1 => Request::builder()
                        .method(Method::GET)
                        .uri(format!("http://{pub_addr}/api/v1/catalog/list"))
                        .header(
                            header::AUTHORIZATION,
                            format!("Bearer tok-{}", worker_id % 3),
                        )
                        .header("x-tenant-id", format!("t-{}", worker_id % 3))
                        .header(header::ACCEPT_ENCODING, "zstd, gzip")
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                    2 => Request::builder()
                        .method(Method::GET)
                        .uri(format!("http://{pub_addr}/api/v1/catalog/list"))
                        .header(
                            header::AUTHORIZATION,
                            format!("Bearer tok-{}", worker_id % 3),
                        )
                        .header("x-tenant-id", format!("t-{}", worker_id % 3))
                        .header(header::ACCEPT_ENCODING, "gzip")
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                    3 | 4 => Request::builder()
                        .method(Method::POST)
                        .uri(format!("http://{pub_addr}/api/v1/orders/{i}"))
                        .header(
                            header::AUTHORIZATION,
                            format!("Bearer tok-{}", worker_id % 4),
                        )
                        .header("x-tenant-id", format!("t-{}", worker_id % 4))
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Full::new(post_body.clone()))
                        .unwrap(),
                    5 => Request::builder()
                        .method(Method::GET)
                        .uri(format!("http://{pub_addr}/api/v1/orders/{i}"))
                        .header(
                            header::AUTHORIZATION,
                            format!("Bearer tok-{}", worker_id % 4),
                        )
                        .header("x-tenant-id", format!("t-{}", worker_id % 4))
                        .header("x-request-id", "pgo-req-id-0001")
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                    _ => Request::builder()
                        .method(Method::GET)
                        .uri(format!("http://{pub_addr}/api/v1/orders/{i}"))
                        .header(
                            header::AUTHORIZATION,
                            format!("Bearer tok-{}", worker_id % 4),
                        )
                        .header("x-tenant-id", format!("t-{}", worker_id % 4))
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                };
                if let Ok(resp) = client.request(req).await {
                    let _ = resp.into_body().collect().await;
                }
            }
        }));
    }

    for w in workers {
        let _ = w.await;
    }

    let _ = gw_stop_tx.send(true);
    let _ = up_stop_tx.send(true);
    let _ = gw_task.await;
    Ok(())
}
