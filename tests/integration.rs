use bytes::Bytes;
use http::{header, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http2::Builder as Http2Builder;
use hyper::service::service_fn;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use oxide_gateway::config::GatewayConfig;
use oxide_gateway::server::{bind_listener, serve_with_listeners, GatewayState};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;

type TestClient = Client<HttpConnector, Full<Bytes>>;

fn test_client() -> TestClient {
    let mut connector = HttpConnector::new();
    connector.set_nodelay(true);
    Client::builder(TokioExecutor::new()).build(connector)
}

async fn spawn_http_mock<F, Fut>(handler: F) -> (SocketAddr, watch::Sender<bool>)
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    let (tx, mut rx) = watch::channel(false);

    tokio::spawn(async move {
        let builder = Arc::new(AutoBuilder::new(TokioExecutor::new()));
        loop {
            tokio::select! {
                _ = rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let h = Arc::clone(&handler);
                    let b = Arc::clone(&builder);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req| {
                            let h_inner = Arc::clone(&h);
                            async move { Ok::<_, Infallible>(h_inner(req).await) }
                        });
                        let _ = b.serve_connection(io, svc).await;
                    });
                }
            }
        }
    });

    (addr, tx)
}

async fn spawn_h2c_only_mock<F, Fut>(handler: F) -> (SocketAddr, watch::Sender<bool>)
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    let (tx, mut rx) = watch::channel(false);

    tokio::spawn(async move {
        let builder = Arc::new(Http2Builder::new(TokioExecutor::new()));
        loop {
            tokio::select! {
                _ = rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let h = Arc::clone(&handler);
                    let b = Arc::clone(&builder);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req| {
                            let h_inner = Arc::clone(&h);
                            async move { Ok::<_, Infallible>(h_inner(req).await) }
                        });
                        let _ = b.serve_connection(io, svc).await;
                    });
                }
            }
        }
    });

    (addr, tx)
}

async fn start_gateway(
    toml_cfg: &str,
) -> (
    SocketAddr,
    SocketAddr,
    watch::Sender<bool>,
    Arc<GatewayState>,
) {
    let cfg = GatewayConfig::from_toml_str(toml_cfg).unwrap();
    let pub_listener = bind_listener("127.0.0.1:0".parse().unwrap(), 128).unwrap();
    let admin_listener = bind_listener("127.0.0.1:0".parse().unwrap(), 64).unwrap();
    let pub_addr = pub_listener.local_addr().unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();

    let state = GatewayState::new(cfg, None).unwrap();
    let state_ret = Arc::clone(&state);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    tokio::spawn(async move {
        let _ = serve_with_listeners(state, pub_listener, Some(admin_listener), shutdown_rx).await;
    });

    (pub_addr, admin_addr, shutdown_tx, state_ret)
}

#[tokio::test]
async fn fcm_auth_cache_singleflight_and_anti_spoofing() {
    let auth_calls = Arc::new(AtomicUsize::new(0));
    let auth_calls_clone = Arc::clone(&auth_calls);

    let (auth_addr, _auth_stop) = spawn_http_mock(move |req| {
        let calls = Arc::clone(&auth_calls_clone);
        async move {
            if req.uri().path() == "/api/internal/verify" {
                calls.fetch_add(1, Ordering::SeqCst);
                // Small delay to guarantee concurrent requests coalesce via singleflight
                tokio::time::sleep(Duration::from_millis(40)).await;
                let auth_hdr = req
                    .headers()
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");

                if auth_hdr == "Bearer valid-token" {
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header("x-user-id", "42")
                        .header("x-partner-id", "partner-7")
                        .header("x-section-id", "sec-1")
                        .header("x-permissions", "vehicles.read,vehicles.write")
                        .header("x-features", "telemetry")
                        .header("x-auth-cache", "AUTH-REDIS-HIT")
                        .body(Full::new(Bytes::new()))
                        .unwrap();
                }

                if auth_hdr == "Bearer no-store-token" {
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CACHE_CONTROL, "no-store")
                        .header("x-user-id", "99")
                        .header("x-auth-cache", "MISS")
                        .body(Full::new(Bytes::new()))
                        .unwrap();
                }

                return Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(
                        br#"{"error":"invalid_token"}"#,
                    )))
                    .unwrap();
            }

            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from_static(br#"{"route":"auth-public"}"#)))
                .unwrap()
        }
    })
    .await;

    let (vehicle_addr, _veh_stop) = spawn_http_mock(|req| async move {
        if req.uri().path() == "/api/v1/vehicles/health/" {
            return Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from_static(br#"{"vehicle_health":"ok"}"#)))
                .unwrap();
        }
        let payload = serde_json::json!({
            "path": req.uri().path(),
            "gateway_secret": req.headers().get("x-gateway-secret").and_then(|v| v.to_str().ok()),
            "user_id": req.headers().get("x-user-id").and_then(|v| v.to_str().ok()),
            "partner_id": req.headers().get("x-partner-id").and_then(|v| v.to_str().ok()),
            "permissions": req.headers().get("x-permissions").and_then(|v| v.to_str().ok()),
            "enforced": req.headers().get("x-permissions-enforced").and_then(|v| v.to_str().ok()),
            "request_id": req.headers().get("x-request-id").and_then(|v| v.to_str().ok()),
        });
        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(
                serde_json::to_vec(&payload).unwrap(),
            )))
            .unwrap()
    })
    .await;

    let cfg = format!(
        r#"
        [server]
        service_name = "fcm-gateway"
        max_body_bytes = 1024

        [upstreams.auth_service]
        servers = ["http://{auth_addr}"]

        [upstreams.vehicle_service]
        servers = ["http://{vehicle_addr}"]

        [auth.fcm_verify]
        upstream = "auth_service"
        path = "/api/internal/verify"
        forward_headers = ["Authorization", "X-Partner-Id", "X-Section-Id"]
        cache_key_headers = ["Authorization", "X-Partner-Id", "X-Section-Id"]
        cache_ttl_secs = 30
        [auth.fcm_verify.copy_response_headers]
        x-user-id = "X-User-Id"
        x-partner-id = "X-Partner-Id"
        x-section-id = "X-Section-Id"
        x-permissions = "X-Permissions"
        x-features = "X-Features"
        [auth.fcm_verify.expose_response_headers]
        x-auth-cache = "X-Auth-Cache"
        [auth.fcm_verify.static_inject_headers]
        X-Gateway-Secret = "super-secret-xyz"
        X-Permissions-Enforced = "0"

        [[routes]]
        exact = "/api/v1/vehicles/health/"
        upstream = "vehicle_service"

        [[routes]]
        prefix = "/api/v1/auth/"
        upstream = "auth_service"

        [[routes]]
        prefix = "/api/v1/vehicles"
        upstream = "vehicle_service"
        auth = "fcm_verify"
        "#
    );

    let (pub_addr, admin_addr, shutdown_tx, _state) = start_gateway(&cfg).await;
    let client = test_client();

    // 1. Gateway /healthz matches fcm-gateway JSON contract
    let resp = client
        .get(format!("http://{pub_addr}/healthz").parse().unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().contains_key("x-request-id"));
    let body: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["service"], "fcm-gateway");
    assert_eq!(body["status"], "ok");

    // 2. Exact route `/api/v1/vehicles/health/` bypasses auth even though `/api/v1/vehicles` requires it
    let resp = client
        .get(
            format!("http://{pub_addr}/api/v1/vehicles/health/")
                .parse()
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(auth_calls.load(Ordering::SeqCst), 0);

    // 3. Singleflight: 15 concurrent requests with the same token trigger ONLY 1 auth upstream call!
    let mut handles = Vec::new();
    for _ in 0..15 {
        let c = client.clone();
        let uri = format!("http://{pub_addr}/api/v1/vehicles/123");
        handles.push(tokio::spawn(async move {
            // Also try spoofing X-Gateway-Secret & X-User-Id — must be stripped and overwritten!
            let req = Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header(header::AUTHORIZATION, "Bearer valid-token")
                .header("x-gateway-secret", "FORGED-SECRET")
                .header("x-user-id", "99999")
                .header("x-request-id", "req-custom-123")
                .body(Full::new(Bytes::new()))
                .unwrap();
            let resp = c.request(req).await.unwrap();
            let status = resp.status();
            let auth_cache = resp
                .headers()
                .get("x-auth-cache")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            let req_id = resp
                .headers()
                .get("x-request-id")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            (status, auth_cache, req_id, json)
        }));
    }

    for h in handles {
        let (status, auth_cache, req_id, json) = h.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(req_id.as_deref(), Some("req-custom-123"));
        assert!(matches!(
            auth_cache.as_deref(),
            Some("AUTH-REDIS-HIT") | Some("GATEWAY-HIT")
        ));
        assert_eq!(json["gateway_secret"], "super-secret-xyz");
        assert_eq!(json["user_id"], "42");
        assert_eq!(json["partner_id"], "partner-7");
        assert_eq!(json["permissions"], "vehicles.read,vehicles.write");
        assert_eq!(json["enforced"], "0");
    }
    assert_eq!(
        auth_calls.load(Ordering::SeqCst),
        1,
        "Singleflight must coalesce 15 concurrent verify calls into exactly 1"
    );

    // 4. Subsequent request hits gateway RAM cache and emits `X-Auth-Cache: GATEWAY-HIT`
    let req = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/vehicles/456"))
        .header(header::AUTHORIZATION, "Bearer valid-token")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("x-auth-cache")
            .and_then(|v| v.to_str().ok()),
        Some("GATEWAY-HIT")
    );
    assert_eq!(auth_calls.load(Ordering::SeqCst), 1);

    // 5. Purge cache via admin endpoint -> next request calls auth upstream again
    let purge_req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{admin_addr}/_oxide/cache/purge"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let purge_resp = client.request(purge_req).await.unwrap();
    assert_eq!(purge_resp.status(), StatusCode::OK);

    let req = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/vehicles/789"))
        .header(header::AUTHORIZATION, "Bearer valid-token")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(auth_calls.load(Ordering::SeqCst), 2);

    // 6. `Cache-Control: no-store` from auth upstream is never cached
    for _ in 0..2 {
        let req = Request::builder()
            .uri(format!("http://{pub_addr}/api/v1/vehicles/nostore"))
            .header(header::AUTHORIZATION, "Bearer no-store-token")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
    assert_eq!(auth_calls.load(Ordering::SeqCst), 4);

    // 7. Invalid token returns 401 with auth-service JSON body passed through
    let req = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/vehicles/123"))
        .header(header::AUTHORIZATION, "Bearer bad-token")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let err_json: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(err_json["error"], "invalid_token");

    // 8. Oversized body (> 1024 bytes) rejected with 413 before hitting upstreams
    let big_req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{pub_addr}/api/v1/auth/login"))
        .body(Full::new(Bytes::from(vec![b'a'; 2048])))
        .unwrap();
    let big_resp = client.request(big_req).await.unwrap();
    assert_eq!(big_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 9. Admin `/_oxide/stats` and `/metrics` report accurate telemetry
    let stats_resp = client
        .get(format!("http://{admin_addr}/_oxide/stats").parse().unwrap())
        .await
        .unwrap();
    assert_eq!(stats_resp.status(), StatusCode::OK);
    let stats: serde_json::Value =
        serde_json::from_slice(&stats_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(stats["auth"]["fcm_verify"]["cache_hits"], 1);
    assert!(
        stats["auth"]["fcm_verify"]["coalesced_hits"]
            .as_u64()
            .unwrap()
            >= 1
    );

    let metrics_resp = client
        .get(format!("http://{admin_addr}/metrics").parse().unwrap())
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let metrics_text = String::from_utf8(
        metrics_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(metrics_text.contains("oxide_gateway_auth_cache_hits_total{policy=\"fcm_verify\"}"));

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn h2c_upstream_multiplexing_and_oxidephp_drain_failover() {
    let node1_draining = Arc::new(AtomicBool::new(false));
    let node1_draining_clone = Arc::clone(&node1_draining);

    let (node1_addr, _stop1) = spawn_h2c_only_mock(move |req| {
        let draining = Arc::clone(&node1_draining_clone);
        async move {
            if req.uri().path() == "/healthz" {
                if draining.load(Ordering::SeqCst) {
                    return Response::builder()
                        .status(StatusCode::SERVICE_UNAVAILABLE)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Full::new(Bytes::from_static(br#"{"status":"draining"}"#)))
                        .unwrap();
                }
                return Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(br#"{"status":"ok"}"#)))
                    .unwrap();
            }
            assert_eq!(req.version(), http::Version::HTTP_2);
            Response::builder()
                .status(StatusCode::OK)
                .header("x-served-by", "node-1-h2c")
                .body(Full::new(Bytes::from_static(b"ok-1")))
                .unwrap()
        }
    })
    .await;

    let (node2_addr, _stop2) = spawn_h2c_only_mock(|req| async move {
        if req.uri().path() == "/healthz" {
            return Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from_static(br#"{"status":"ok"}"#)))
                .unwrap();
        }
        assert_eq!(req.version(), http::Version::HTTP_2);
        Response::builder()
            .status(StatusCode::OK)
            .header("x-served-by", "node-2-h2c")
            .body(Full::new(Bytes::from_static(b"ok-2")))
            .unwrap()
    })
    .await;

    let cfg = format!(
        r#"
        [upstreams.oxide_service]
        servers = ["http://{node1_addr}", "http://{node2_addr}"]
        protocol = "h2c"
        retries = 1
        [upstreams.oxide_service.health_check]
        path = "/healthz"
        interval_secs = 1
        timeout_ms = 500

        [[routes]]
        prefix = "/api/v1/items"
        upstream = "oxide_service"
        [routes.rate_limit]
        requests_per_sec = 2.0
        burst = 3
        key = "header:X-Partner-Id"
        "#
    );

    let (pub_addr, _admin_addr, shutdown_tx, _state) = start_gateway(&cfg).await;
    let client = test_client();

    // Flip node-1 into OxidePHP draining mode (`503 {"status":"draining"}`)
    node1_draining.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1300)).await;

    // Next 3 requests for partner-A must all route over h2c exclusively to node-2!
    for i in 0..3 {
        let req = Request::builder()
            .uri(format!("http://{pub_addr}/api/v1/items/{i}"))
            .header("x-partner-id", "partner-A")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("x-served-by")
                .and_then(|v| v.to_str().ok()),
            Some("node-2-h2c")
        );
    }

    // 4th immediate request for partner-A triggers token-bucket rate limiter (burst = 3) -> 429
    let req = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/items/burst-exceeded"))
        .header("x-partner-id", "partner-A")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(resp.headers().contains_key(header::RETRY_AFTER));

    // Different partner-B still gets 200 immediately (isolated per-partner bucket!)
    let req = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/items/partner-b"))
        .header("x-partner-id", "partner-B")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let _ = shutdown_tx.send(true);
}
