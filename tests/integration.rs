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
use oxide_gateway::server::{
    bind_listener, serve_tpc_with_dispatched_listener, serve_with_listeners, GatewayState,
};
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
async fn auth_cache_singleflight_and_anti_spoofing() {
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
                        .header("x-tenant-id", "tenant-7")
                        .header("x-workspace-id", "ws-1")
                        .header("x-permissions", "catalog.read,catalog.write")
                        .header("x-features", "analytics")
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
        if req.uri().path() == "/api/v1/catalog/health/" {
            return Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from_static(br#"{"catalog_health":"ok"}"#)))
                .unwrap();
        }
        let payload = serde_json::json!({
            "path": req.uri().path(),
            "gateway_secret": req.headers().get("x-gateway-secret").and_then(|v| v.to_str().ok()),
            "user_id": req.headers().get("x-user-id").and_then(|v| v.to_str().ok()),
            "tenant_id": req.headers().get("x-tenant-id").and_then(|v| v.to_str().ok()),
            "permissions": req.headers().get("x-permissions").and_then(|v| v.to_str().ok()),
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
        service_name = "oxide-gateway"
        max_body_bytes = 1024

        [upstreams.auth_service]
        servers = ["http://{auth_addr}"]

        [upstreams.catalog_service]
        servers = ["http://{vehicle_addr}"]

        [auth.internal_verify]
        upstream = "auth_service"
        path = "/api/internal/verify"
        forward_headers = ["Authorization", "X-Tenant-Id", "X-Workspace-Id"]
        cache_key_headers = ["Authorization", "X-Tenant-Id", "X-Workspace-Id"]
        cache_ttl_secs = 30
        [auth.internal_verify.copy_response_headers]
        x-user-id = "X-User-Id"
        x-tenant-id = "X-Tenant-Id"
        x-workspace-id = "X-Workspace-Id"
        x-permissions = "X-Permissions"
        x-features = "X-Features"
        [auth.internal_verify.expose_response_headers]
        x-auth-cache = "X-Auth-Cache"
        [auth.internal_verify.static_inject_headers]
        X-Gateway-Secret = "super-secret-xyz"

        [[routes]]
        exact = "/api/v1/catalog/health/"
        upstream = "catalog_service"

        [[routes]]
        prefix = "/api/v1/auth/"
        upstream = "auth_service"

        [[routes]]
        prefix = "/api/v1/catalog"
        upstream = "catalog_service"
        auth = "internal_verify"
        "#
    );

    let (pub_addr, admin_addr, shutdown_tx, _state) = start_gateway(&cfg).await;
    let client = test_client();

    // 1. Gateway /healthz matches oxide-gateway JSON contract
    let resp = client
        .get(format!("http://{pub_addr}/healthz").parse().unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().contains_key("x-request-id"));
    let body: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["service"], "oxide-gateway");
    assert_eq!(body["status"], "ok");

    // 2. Exact route `/api/v1/catalog/health/` bypasses auth even though `/api/v1/catalog` requires it
    let resp = client
        .get(
            format!("http://{pub_addr}/api/v1/catalog/health/")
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
        let uri = format!("http://{pub_addr}/api/v1/catalog/123");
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
        assert_eq!(json["tenant_id"], "tenant-7");
        assert_eq!(json["permissions"], "catalog.read,catalog.write");
    }
    assert_eq!(
        auth_calls.load(Ordering::SeqCst),
        1,
        "Singleflight must coalesce 15 concurrent verify calls into exactly 1"
    );

    // 4. Subsequent request hits gateway RAM cache and emits `X-Auth-Cache: GATEWAY-HIT`
    let req = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/catalog/456"))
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
        .uri(format!("http://{pub_addr}/api/v1/catalog/789"))
        .header(header::AUTHORIZATION, "Bearer valid-token")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(auth_calls.load(Ordering::SeqCst), 2);

    // 6. `Cache-Control: no-store` from auth upstream is never cached
    for _ in 0..2 {
        let req = Request::builder()
            .uri(format!("http://{pub_addr}/api/v1/catalog/nostore"))
            .header(header::AUTHORIZATION, "Bearer no-store-token")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
    assert_eq!(auth_calls.load(Ordering::SeqCst), 4);

    // 7. Invalid token returns 401 with auth-service JSON body passed through
    let req = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/catalog/123"))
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
    assert_eq!(stats["auth"]["internal_verify"]["cache_hits"], 1);
    assert!(
        stats["auth"]["internal_verify"]["coalesced_hits"]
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
    assert!(
        metrics_text.contains("oxide_gateway_auth_cache_hits_total{policy=\"internal_verify\"}")
    );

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

/// Minimal in-process RESP2 Redis mock server supporting PING, HELLO, CLIENT, GET, SET/SETEX,
/// and SUBSCRIBE (for real TCP testing of `redis::aio::ConnectionManager` & Pub/Sub).
async fn spawn_mock_redis(
    initial_data: Vec<(String, String)>,
) -> (
    SocketAddr,
    Arc<parking_lot::Mutex<std::collections::HashMap<String, String>>>,
    tokio::sync::broadcast::Sender<(String, String)>,
    watch::Sender<bool>,
) {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let store = Arc::new(parking_lot::Mutex::new(
        initial_data
            .into_iter()
            .collect::<std::collections::HashMap<_, _>>(),
    ));
    let (pubsub_tx, _) = tokio::sync::broadcast::channel::<(String, String)>(32);
    let (stop_tx, mut stop_rx) = watch::channel(false);

    let store_bg = Arc::clone(&store);
    let pubsub_bg = pubsub_tx.clone();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let store_c = Arc::clone(&store_bg);
                    let pubsub_c = pubsub_bg.clone();
                    tokio::spawn(async move {
                        let (rd, mut wr) = stream.into_split();
                        let mut reader = BufReader::new(rd);

                        async fn read_resp_array<R: tokio::io::AsyncBufRead + Unpin>(
                            r: &mut R,
                        ) -> Option<Vec<String>> {
                            let mut line = String::new();
                            if r.read_line(&mut line).await.ok()? == 0 {
                                return None;
                            }
                            let trimmed = line.trim();
                            let count: usize = trimmed.strip_prefix('*')?.parse().ok()?;
                            let mut args = Vec::with_capacity(count);
                            for _ in 0..count {
                                line.clear();
                                r.read_line(&mut line).await.ok()?;
                                let len: usize = line.trim().strip_prefix('$')?.parse().ok()?;
                                let mut buf = vec![0u8; len + 2];
                                r.read_exact(&mut buf).await.ok()?;
                                args.push(String::from_utf8_lossy(&buf[..len]).to_string());
                            }
                            Some(args)
                        }

                        while let Some(args) = read_resp_array(&mut reader).await {
                            if args.is_empty() {
                                continue;
                            }
                            let cmd = args[0].to_ascii_uppercase();
                            match cmd.as_str() {
                                "PING" => {
                                    let _ = wr.write_all(b"+PONG\r\n").await;
                                }
                                "CLIENT" => {
                                    let _ = wr.write_all(b"+OK\r\n").await;
                                }
                                "HELLO" => {
                                    let _ = wr
                                        .write_all(b"-ERR unknown command 'HELLO'\r\n")
                                        .await;
                                }
                                "GET" if args.len() >= 2 => {
                                    let val = store_c.lock().get(&args[1]).cloned();
                                    match val {
                                        Some(v) => {
                                            let resp = format!("${}\r\n{}\r\n", v.len(), v);
                                            let _ = wr.write_all(resp.as_bytes()).await;
                                        }
                                        None => {
                                            let _ = wr.write_all(b"$-1\r\n").await;
                                        }
                                    }
                                }
                                "SET" if args.len() >= 3 => {
                                    store_c.lock().insert(args[1].clone(), args[2].clone());
                                    let _ = wr.write_all(b"+OK\r\n").await;
                                }
                                "SETEX" if args.len() >= 4 => {
                                    store_c.lock().insert(args[1].clone(), args[3].clone());
                                    let _ = wr.write_all(b"+OK\r\n").await;
                                }
                                "SUBSCRIBE" if args.len() >= 2 => {
                                    let ch = args[1].clone();
                                    let ack = format!(
                                        "*3\r\n$9\r\nsubscribe\r\n${}\r\n{}\r\n:1\r\n",
                                        ch.len(),
                                        ch
                                    );
                                    if wr.write_all(ack.as_bytes()).await.is_err() {
                                        break;
                                    }
                                    let mut sub_rx = pubsub_c.subscribe();
                                    while let Ok((msg_ch, payload)) = sub_rx.recv().await {
                                        if msg_ch == ch {
                                            let frame = format!(
                                                "*3\r\n$7\r\nmessage\r\n${}\r\n{}\r\n${}\r\n{}\r\n",
                                                msg_ch.len(),
                                                msg_ch,
                                                payload.len(),
                                                payload
                                            );
                                            if wr.write_all(frame.as_bytes()).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                    break;
                                }
                                _ => {
                                    let _ = wr.write_all(b"+OK\r\n").await;
                                }
                            }
                        }
                    });
                }
            }
        }
    });

    (addr, store, pubsub_tx, stop_tx)
}

#[tokio::test]
async fn phase2_standalone_jwt_auth_and_anti_spoofing() {
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use std::time::{SystemTime, UNIX_EPOCH};

    let (svc_addr, _stop) = spawn_http_mock(|req| async move {
        let payload = serde_json::json!({
            "user_id": req.headers().get("x-user-id").and_then(|v| v.to_str().ok()),
            "tenant_id": req.headers().get("x-tenant-id").and_then(|v| v.to_str().ok()),
            "permissions": req.headers().get("x-permissions").and_then(|v| v.to_str().ok()),
            "secret": req.headers().get("x-gateway-secret").and_then(|v| v.to_str().ok()),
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
        [upstreams.catalog_service]
        servers = ["http://{svc_addr}"]

        [auth.jwt_local]
        cache_ttl_secs = 30
        [auth.jwt_local.static_inject_headers]
        X-Gateway-Secret = "gw-secret-jwt"
        [auth.jwt_local.jwt]
        mode = "standalone"
        algorithm = "HS256"
        secret = "my-jwt-signing-secret"
        issuers = ["oxide-auth"]
        [auth.jwt_local.jwt.claim_headers]
        sub = "X-User-Id"
        tenant_id = "X-Tenant-Id"
        permissions = "X-Permissions"

        [[routes]]
        prefix = "/api/v1/catalog"
        upstream = "catalog_service"
        auth = "jwt_local"
        "#
    );

    let (pub_addr, admin_addr, shutdown_tx, _state) = start_gateway(&cfg).await;
    let client = test_client();

    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300;
    let valid_jwt = encode(
        &Header::new(Algorithm::HS256),
        &serde_json::json!({
            "sub": "101",
            "iss": "oxide-auth",
            "exp": exp,
            "tenant_id": "t-55",
            "permissions": ["catalog.read", "catalog.export"],
        }),
        &EncodingKey::from_secret(b"my-jwt-signing-secret"),
    )
    .unwrap();

    // 1. Valid JWT succeeds with zero auth-service upstream + strips spoofed headers
    let req = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/catalog/1"))
        .header(header::AUTHORIZATION, format!("Bearer {valid_jwt}"))
        .header("x-user-id", "SPOOFED")
        .header("x-gateway-secret", "SPOOFED")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("x-auth-cache")
            .and_then(|v| v.to_str().ok()),
        Some("JWT-LOCAL")
    );
    let json: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(json["user_id"], "101");
    assert_eq!(json["tenant_id"], "t-55");
    assert_eq!(json["permissions"], "catalog.read,catalog.export");
    assert_eq!(json["secret"], "gw-secret-jwt");

    // 2. Second request hits Moka RAM cache (`GATEWAY-HIT`)
    let req = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/catalog/2"))
        .header(header::AUTHORIZATION, format!("Bearer {valid_jwt}"))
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

    // 3. Invalid signature rejected locally with 401
    let bad_jwt = encode(
        &Header::new(Algorithm::HS256),
        &serde_json::json!({ "sub": "101", "iss": "oxide-auth", "exp": exp }),
        &EncodingKey::from_secret(b"wrong-secret"),
    )
    .unwrap();
    let req = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/catalog/3"))
        .header(header::AUTHORIZATION, format!("Bearer {bad_jwt}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 4. Stats report `jwt_local_hits == 1` and `jwt_rejected == 1`
    let stats_resp = client
        .get(format!("http://{admin_addr}/_oxide/stats").parse().unwrap())
        .await
        .unwrap();
    let stats: serde_json::Value =
        serde_json::from_slice(&stats_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(stats["auth"]["jwt_local"]["jwt_local_hits"], 1);
    assert_eq!(stats["auth"]["jwt_local"]["jwt_rejected"], 1);

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn phase2_jwt_prefilter_redis_direct_hit_write_through_and_pubsub_invalidation() {
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use sha2::{Digest, Sha256};
    use std::time::{SystemTime, UNIX_EPOCH};

    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300;
    let warm_jwt = encode(
        &Header::new(Algorithm::HS256),
        &serde_json::json!({ "sub": "77", "exp": exp }),
        &EncodingKey::from_secret(b"shared-jwt-secret"),
    )
    .unwrap();
    let cold_jwt = encode(
        &Header::new(Algorithm::HS256),
        &serde_json::json!({ "sub": "88", "exp": exp }),
        &EncodingKey::from_secret(b"shared-jwt-secret"),
    )
    .unwrap();

    let warm_sha = {
        let d = Sha256::digest(warm_jwt.as_bytes());
        d.iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    let warm_redis_key = format!("oxide:auth:{warm_sha}:tenant-9");
    let warm_redis_json = serde_json::json!({
        "user_id": "77",
        "tenant_id": "tenant-9",
        "permissions": ["orders.read", "orders.create"],
        "features": ["billing_v2"]
    })
    .to_string();

    let (redis_addr, redis_store, pubsub_tx, _redis_stop) =
        spawn_mock_redis(vec![(warm_redis_key, warm_redis_json)]).await;

    let auth_calls = Arc::new(AtomicUsize::new(0));
    let auth_calls_c = Arc::clone(&auth_calls);
    let (auth_addr, _auth_stop) = spawn_http_mock(move |_req| {
        let calls = Arc::clone(&auth_calls_c);
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            Response::builder()
                .status(StatusCode::OK)
                .header("x-user-id", "88")
                .header("x-tenant-id", "tenant-9")
                .header("x-permissions", "orders.admin")
                .header("x-features", "billing_v2")
                .header("x-auth-cache", "AUTH-MISS")
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
    })
    .await;

    let (inv_addr, _inv_stop) = spawn_http_mock(|req| async move {
        let payload = serde_json::json!({
            "user_id": req.headers().get("x-user-id").and_then(|v| v.to_str().ok()),
            "permissions": req.headers().get("x-permissions").and_then(|v| v.to_str().ok()),
            "features": req.headers().get("x-features").and_then(|v| v.to_str().ok()),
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
        [upstreams.auth_service]
        servers = ["http://{auth_addr}"]

        [upstreams.orders_service]
        servers = ["http://{inv_addr}"]

        [auth.tiered_verify]
        upstream = "auth_service"
        path = "/api/internal/verify"
        forward_headers = ["Authorization", "X-Tenant-Id"]
        cache_key_headers = ["Authorization", "X-Tenant-Id"]
        cache_ttl_secs = 60
        [auth.tiered_verify.copy_response_headers]
        x-user-id = "X-User-Id"
        x-tenant-id = "X-Tenant-Id"
        x-permissions = "X-Permissions"
        x-features = "X-Features"
        [auth.tiered_verify.expose_response_headers]
        x-auth-cache = "X-Auth-Cache"
        [auth.tiered_verify.jwt]
        mode = "prefilter"
        algorithm = "HS256"
        secret = "shared-jwt-secret"
        [auth.tiered_verify.jwt.claim_headers]
        sub = "X-User-Id"
        [auth.tiered_verify.redis]
        url = "redis://{redis_addr}/0"
        key_template = "oxide:auth:{{token_sha256}}:{{header:x-tenant-id}}"
        timeout_ms = 500
        write_through = true
        write_ttl_secs = 60
        invalidation_channel = "oxide:auth:invalidate"
        [auth.tiered_verify.redis.json_headers]
        user_id = "X-User-Id"
        tenant_id = "X-Tenant-Id"
        permissions = "X-Permissions"
        features = "X-Features"

        [[routes]]
        prefix = "/api/v1/orders"
        upstream = "orders_service"
        auth = "tiered_verify"
        "#
    );

    let (pub_addr, admin_addr, shutdown_tx, _state) = start_gateway(&cfg).await;
    let client = test_client();

    // Wait briefly for Redis Pub/Sub subscriber to connect & SUBSCRIBE
    tokio::time::sleep(Duration::from_millis(150)).await;

    // 1. Invalid JWT fails fast at Tier 2a (0 Redis lookups, 0 auth-service calls)
    let req = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/orders/1"))
        .header(header::AUTHORIZATION, "Bearer not-a-real-jwt")
        .header("x-tenant-id", "tenant-9")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(auth_calls.load(Ordering::SeqCst), 0);

    // 2. Warm token hits Redis directly (Tier 2b) -> ZERO auth-service calls!
    let req = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/orders/2"))
        .header(header::AUTHORIZATION, format!("Bearer {warm_jwt}"))
        .header("x-tenant-id", "tenant-9")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("x-auth-cache")
            .and_then(|v| v.to_str().ok()),
        Some("REDIS-HIT")
    );
    let json: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(json["user_id"], "77");
    assert_eq!(json["permissions"], "orders.read,orders.create");
    assert_eq!(auth_calls.load(Ordering::SeqCst), 0);

    // 3. Cold token misses Redis -> falls back to auth-service -> writes through to Redis!
    let req = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/orders/3"))
        .header(header::AUTHORIZATION, format!("Bearer {cold_jwt}"))
        .header("x-tenant-id", "tenant-9")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(auth_calls.load(Ordering::SeqCst), 1);

    // Give fire-and-forget write-through task a moment to complete SETEX
    tokio::time::sleep(Duration::from_millis(100)).await;
    let cold_sha = {
        let d = Sha256::digest(cold_jwt.as_bytes());
        d.iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    let cold_key = format!("oxide:auth:{cold_sha}:tenant-9");
    assert!(
        redis_store.lock().contains_key(&cold_key),
        "Write-through must populate Redis key for other gateway replicas"
    );

    // 4. Broadcast invalidation over Redis Pub/Sub -> evicts local Moka RAM cache!
    let _ = pubsub_tx.send(("oxide:auth:invalidate".to_string(), "*".to_string()));
    tokio::time::sleep(Duration::from_millis(150)).await;

    // 5. Next request for `cold_jwt` now gets `REDIS-HIT` directly without hitting auth-service!
    let req = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/orders/4"))
        .header(header::AUTHORIZATION, format!("Bearer {cold_jwt}"))
        .header("x-tenant-id", "tenant-9")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("x-auth-cache")
            .and_then(|v| v.to_str().ok()),
        Some("REDIS-HIT")
    );
    assert_eq!(
        auth_calls.load(Ordering::SeqCst),
        1,
        "After Pub/Sub invalidation, cold token must be served from Redis write-through with 0 new auth-service calls"
    );

    // Verify stats expose Redis + Pub/Sub telemetry
    let stats_resp = client
        .get(format!("http://{admin_addr}/_oxide/stats").parse().unwrap())
        .await
        .unwrap();
    let stats: serde_json::Value =
        serde_json::from_slice(&stats_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(stats["auth"]["tiered_verify"]["redis_hits"], 2);
    assert_eq!(stats["auth"]["tiered_verify"]["redis_misses"], 1);
    assert_eq!(stats["auth"]["tiered_verify"]["pubsub_invalidations"], 1);

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn oxidephp_saturation_aware_lb_and_proactive_load_shedding() {
    let node2_overloaded = Arc::new(AtomicBool::new(false));
    let node2_overloaded_c = Arc::clone(&node2_overloaded);

    // Node 1: heavily saturated OxidePHP node (20 in-flight across 2 workers = 10.0 > threshold 8.0)
    let (node1_addr, _stop1) = spawn_h2c_only_mock(|req| async move {
        if req.uri().path() == "/healthz" {
            return Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from_static(br#"{"status":"ok"}"#)))
                .unwrap();
        }
        if req.uri().path() == "/_oxide/stats" {
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(
                    br#"{"status":"ok","active_workers":2,"in_flight":20,"peak_php_memory_mb":95.2,"worker_recycles":3}"#,
                )))
                .unwrap();
        }
        Response::builder()
            .status(StatusCode::OK)
            .header("x-served-by", "oxide-saturated-1")
            .body(Full::new(Bytes::from_static(b"from-1")))
            .unwrap()
    })
    .await;

    // Node 2: healthy OxidePHP node with plenty of worker headroom (1 in-flight across 8 workers)
    let (node2_addr, _stop2) = spawn_h2c_only_mock(move |req| {
        let overloaded = Arc::clone(&node2_overloaded_c);
        async move {
            if req.uri().path() == "/healthz" {
                return Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(br#"{"status":"ok"}"#)))
                    .unwrap();
            }
            if req.uri().path() == "/_oxide/stats" {
                let in_flight = if overloaded.load(Ordering::SeqCst) {
                    80
                } else {
                    1
                };
                let body = format!(
                    r#"{{"status":"ok","active_workers":8,"in_flight":{in_flight},"peak_php_memory_mb":32.5,"worker_recycles":0}}"#
                );
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(body)))
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::OK)
                .header("x-served-by", "oxide-healthy-2")
                .body(Full::new(Bytes::from_static(b"from-2")))
                .unwrap()
        }
    })
    .await;

    let cfg = format!(
        r#"
        [upstreams.oxide_app]
        servers = ["http://{node1_addr}", "http://{node2_addr}"]
        protocol = "h2c"
        h2c_connections = 2
        h2c_stream_window_kb = 1024
        h2c_conn_window_kb = 4096
        overload_in_flight_per_worker = 8.0
        [upstreams.oxide_app.health_check]
        path = "/healthz"
        oxide_stats_path = "/_oxide/stats"
        interval_secs = 1
        timeout_ms = 500

        [[routes]]
        prefix = "/api/v1/work"
        upstream = "oxide_app"
        "#
    );

    let (pub_addr, admin_addr, shutdown_tx, _state) = start_gateway(&cfg).await;
    let client = test_client();

    // Wait for initial OxidePHP telemetry scrape
    tokio::time::sleep(Duration::from_millis(250)).await;

    // 1. Saturated node-1 is skipped; all traffic goes to healthy node-2 over striped h2c
    for i in 0..4 {
        let resp = client
            .get(
                format!("http://{pub_addr}/api/v1/work/{i}")
                    .parse()
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("x-served-by")
                .and_then(|v| v.to_str().ok()),
            Some("oxide-healthy-2")
        );
    }

    // 2. Admin `/_oxide/stats` & `/metrics` expose scraped OxidePHP runtime telemetry
    let stats_resp = client
        .get(format!("http://{admin_addr}/_oxide/stats").parse().unwrap())
        .await
        .unwrap();
    let stats: serde_json::Value =
        serde_json::from_slice(&stats_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(stats["upstreams"]["oxide_app"]["h2c_connections"], 2);
    assert_eq!(
        stats["upstreams"]["oxide_app"]["nodes"][1]["oxide_active_workers"],
        8
    );

    let metrics_resp = client
        .get(format!("http://{admin_addr}/metrics").parse().unwrap())
        .await
        .unwrap();
    let metrics = String::from_utf8(
        metrics_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(metrics.contains("oxide_gateway_upstream_oxide_active_workers"));

    // 3. Once node-2 ALSO saturates (80 in-flight / 8 workers = 10.0 >= 8.0), gateway sheds with 503 Retry-After
    node2_overloaded.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1200)).await;

    let resp = client
        .get(
            format!("http://{pub_addr}/api/v1/work/shed")
                .parse()
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        resp.headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );
    let err: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(err["error"], "upstream_overloaded");

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn edge_response_cache_zstd_etag_and_tenant_isolation() {
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&upstream_hits);

    let (cat_addr, _stop) = spawn_http_mock(move |req| {
        let hits = Arc::clone(&hits_c);
        async move {
            let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
            let tenant = req
                .headers()
                .get("x-tenant-id")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("none");
            // Repetitive payload > 256 bytes so zstd compression engages cleanly
            let items: Vec<String> = (0..25)
                .map(|i| format!("catalog-item-{tenant}-{i}-hit-{n}"))
                .collect();
            let body = serde_json::to_vec(&serde_json::json!({
                "tenant": tenant,
                "hit": n,
                "items": items
            }))
            .unwrap();
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "public, max-age=30")
                .body(Full::new(Bytes::from(body)))
                .unwrap()
        }
    })
    .await;

    let cfg = format!(
        r#"
        [upstreams.catalog_service]
        servers = ["http://{cat_addr}"]

        [[routes]]
        prefix = "/api/v1/catalog"
        upstream = "catalog_service"
        [routes.cache]
        ttl_secs = 30
        cache_authenticated = true
        vary_headers = ["X-Tenant-Id"]
        compress = true
        "#
    );

    let (pub_addr, admin_addr, shutdown_tx, _state) = start_gateway(&cfg).await;
    let client = test_client();

    // 1. First GET for tenant-A -> MISS, returns ETag
    let req = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/catalog/list"))
        .header("x-tenant-id", "tenant-A")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("x-gateway-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    let etag = resp
        .headers()
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let plain_body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // 2. Second GET for tenant-A with `Accept-Encoding: zstd` -> HIT + zstd compressed!
    let req = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/catalog/list"))
        .header("x-tenant-id", "tenant-A")
        .header(header::ACCEPT_ENCODING, "zstd, gzip")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("x-gateway-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("zstd")
    );
    let compressed = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(compressed.len() < plain_body.len());
    let decoded = zstd::bulk::decompress(&compressed, 64 * 1024).unwrap();
    assert_eq!(decoded, plain_body.as_ref());
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // 3. Conditional GET with `If-None-Match` -> 304 Not Modified
    let req = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/catalog/list"))
        .header("x-tenant-id", "tenant-A")
        .header(header::IF_NONE_MATCH, &etag)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // 4. Different tenant-B is partitioned cleanly -> MISS (no cross-tenant cache leak!)
    let req = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/catalog/list"))
        .header("x-tenant-id", "tenant-B")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("x-gateway-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    let json: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(json["tenant"], "tenant-B");
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 2);

    // 5. Admin cache purge invalidates edge response cache too
    let purge_req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{admin_addr}/_oxide/cache/purge"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(
        client.request(purge_req).await.unwrap().status(),
        StatusCode::OK
    );

    let req = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/catalog/list"))
        .header("x-tenant-id", "tenant-A")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(
        resp.headers()
            .get("x-gateway-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 3);

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn edge_response_cache_singleflight_coalesces_stampede() {
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&upstream_hits);

    let (cat_addr, _stop) = spawn_http_mock(move |_req| {
        let hits = Arc::clone(&hits_c);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(50)).await;
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "public, max-age=30")
                .body(Full::new(Bytes::from_static(br#"{"popular":true}"#)))
                .unwrap()
        }
    })
    .await;

    let cfg = format!(
        r#"
        [upstreams.catalog_service]
        servers = ["http://{cat_addr}"]

        [[routes]]
        prefix = "/api/v1/popular"
        upstream = "catalog_service"
        [routes.cache]
        ttl_secs = 30
        "#
    );

    let (pub_addr, admin_addr, shutdown_tx, _state) = start_gateway(&cfg).await;
    let client = test_client();

    let mut handles = Vec::new();
    for _ in 0..20 {
        let c = client.clone();
        let uri: http::Uri = format!("http://{pub_addr}/api/v1/popular/top")
            .parse()
            .unwrap();
        handles.push(tokio::spawn(async move {
            let resp = c.get(uri).await.unwrap();
            let status = resp.status();
            let cache_hdr = resp
                .headers()
                .get("x-gateway-cache")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            (status, cache_hdr, body)
        }));
    }

    for h in handles {
        let (status, cache_hdr, body) = h.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert!(matches!(
            cache_hdr.as_deref(),
            Some("MISS") | Some("COALESCED") | Some("HIT")
        ));
        assert_eq!(body.as_ref(), br#"{"popular":true}"#);
    }

    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        1,
        "Edge cache singleflight must coalesce 20 concurrent cold misses into 1 upstream call"
    );

    let stats_resp = client
        .get(format!("http://{admin_addr}/_oxide/stats").parse().unwrap())
        .await
        .unwrap();
    let stats: serde_json::Value =
        serde_json::from_slice(&stats_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert!(stats["edge_cache_coalesced"].as_u64().unwrap() >= 1);

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn auth_cache_skip_diagnostics_cors_and_latency_histograms() {
    let auth_calls = Arc::new(AtomicUsize::new(0));
    let auth_calls_c = Arc::clone(&auth_calls);

    let (auth_addr, _auth_stop) = spawn_http_mock(move |req| {
        let calls = Arc::clone(&auth_calls_c);
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            let auth = req
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if auth == "Bearer laravel-default" {
                // Mirrors Laravel/Symfony's default response header
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CACHE_CONTROL, "no-cache, private")
                    .header("x-user-id", "55")
                    .header("x-auth-cache", "HIT")
                    .body(Full::new(Bytes::new()))
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(
                    br#"{"message":"Unauthenticated."}"#,
                )))
                .unwrap()
        }
    })
    .await;

    let (orders_addr, _orders_stop) = spawn_http_mock(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
            .unwrap()
    })
    .await;

    let cfg = format!(
        r#"
        [cors]
        allow_origins = ["https://app.example.com"]
        allow_credentials = true
        max_age_secs = 3600

        [upstreams.auth_service]
        servers = ["http://{auth_addr}"]

        [upstreams.orders_service]
        servers = ["http://{orders_addr}"]

        [auth.laravel_verify]
        upstream = "auth_service"
        path = "/api/internal/verify"
        forward_headers = ["Authorization"]
        cache_key_headers = ["Authorization"]
        cache_ttl_secs = 30
        respect_cache_control = true
        [auth.laravel_verify.copy_response_headers]
        x-user-id = "X-User-Id"

        [[routes]]
        name = "orders-api"
        prefix = "/api/v1/orders"
        upstream = "orders_service"
        auth = "laravel_verify"
        "#
    );

    let (pub_addr, admin_addr, shutdown_tx, _state) = start_gateway(&cfg).await;
    let client = test_client();

    // 1. CORS Preflight (`OPTIONS`) answered directly at edge (204, zero auth/upstream calls)
    let preflight = Request::builder()
        .method(Method::OPTIONS)
        .uri(format!("http://{pub_addr}/api/v1/orders"))
        .header(header::ORIGIN, "https://app.example.com")
        .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(preflight).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        resp.headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("https://app.example.com")
    );
    assert_eq!(
        resp.headers()
            .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(
        resp.headers()
            .get(header::ACCESS_CONTROL_MAX_AGE)
            .and_then(|v| v.to_str().ok()),
        Some("3600")
    );
    assert_eq!(auth_calls.load(Ordering::SeqCst), 0);

    // 2. Two requests hitting Laravel default `Cache-Control: no-cache, private` increment
    //    `cache_skipped_cache_control` and preserve CORS headers on allowed origin
    for _ in 0..2 {
        let req = Request::builder()
            .uri(format!("http://{pub_addr}/api/v1/orders/1"))
            .header(header::AUTHORIZATION, "Bearer laravel-default")
            .header(header::ORIGIN, "https://app.example.com")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("https://app.example.com")
        );
    }

    // 3. Unauthorized 401 STILL gets CORS headers for allowed origin (not for evil origin)
    let unauth = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/orders/2"))
        .header(header::ORIGIN, "https://app.example.com")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(unauth).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp.headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("https://app.example.com")
    );

    let evil = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/orders/2"))
        .header(header::ORIGIN, "https://evil.example.com")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(evil).await.unwrap();
    assert!(resp
        .headers()
        .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        .is_none());

    // 4. Verify `/_oxide/stats` surfaces `cache_skipped_cache_control == 2`
    let stats_resp = client
        .get(format!("http://{admin_addr}/_oxide/stats").parse().unwrap())
        .await
        .unwrap();
    let stats: serde_json::Value =
        serde_json::from_slice(&stats_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(
        stats["auth"]["laravel_verify"]["cache_skipped_cache_control"],
        2
    );

    // 5. Verify `/metrics` exposes both cache_skipped counter and OxidePHP-compatible latency histogram
    let metrics_resp = client
        .get(format!("http://{admin_addr}/metrics").parse().unwrap())
        .await
        .unwrap();
    let metrics = String::from_utf8(
        metrics_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(metrics.contains(
        "oxide_gateway_auth_cache_skipped_cache_control_total{policy=\"laravel_verify\"} 2"
    ));
    assert!(metrics.contains(
        "oxide_gateway_request_duration_seconds_count{route=\"orders-api\",status_class=\"2xx\"} 3"
    ));
    assert!(metrics.contains(
        "oxide_gateway_request_duration_seconds_count{route=\"orders-api\",status_class=\"4xx\"} 2"
    ));
    assert!(metrics.contains(
        "oxide_gateway_request_duration_seconds_bucket{route=\"orders-api\",status_class=\"2xx\",le=\"0.001\"}"
    ));

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn tls_termination_sets_https_forwarded_proto() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::rustls::{ClientConfig, RootCertStore};
    use tokio_rustls::TlsConnector;

    #[allow(deprecated)]
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();

    let tmp_dir = std::env::temp_dir().join(format!("oxide-gw-tls-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let cert_path = tmp_dir.join("cert.pem");
    let key_path = tmp_dir.join("key.pem");
    std::fs::write(&cert_path, &cert_pem).unwrap();
    std::fs::write(&key_path, &key_pem).unwrap();

    let (up_addr, _up_stop) = spawn_http_mock(|req| async move {
        let proto = req
            .headers()
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("missing");
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from(format!("proto={proto}"))))
            .unwrap()
    })
    .await;

    let cfg = format!(
        r#"
        [server.tls]
        cert_file = "{}"
        key_file = "{}"

        [upstreams.backend]
        servers = ["http://{up_addr}"]

        [[routes]]
        prefix = "/api/v1/tls-check"
        upstream = "backend"
        "#,
        cert_path.display(),
        key_path.display()
    );

    let (pub_addr, _admin_addr, shutdown_tx, _state) = start_gateway(&cfg).await;

    let mut root_store = RootCertStore::empty();
    root_store.add(cert.cert.der().clone()).unwrap();
    let client_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_cfg));

    let tcp = tokio::net::TcpStream::connect(pub_addr).await.unwrap();
    let server_name = "localhost".try_into().unwrap();
    let mut tls_stream = connector.connect(server_name, tcp).await.unwrap();

    tls_stream
        .write_all(
            b"GET /api/v1/tls-check HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut resp_buf = Vec::new();
    tls_stream.read_to_end(&mut resp_buf).await.unwrap();
    let resp_text = String::from_utf8_lossy(&resp_buf);
    assert!(resp_text.starts_with("HTTP/1.1 200 OK"), "got: {resp_text}");
    assert!(
        resp_text.contains("proto=https"),
        "expected X-Forwarded-Proto: https, got: {resp_text}"
    );

    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn thread_per_core_h2c_http1_auth_and_live_reload() {
    let (h2_addr, _h2_stop) = spawn_h2c_only_mock(|req| async move {
        if req.uri().path() == "/api/internal/verify" {
            return Response::builder()
                .status(StatusCode::OK)
                .header("x-user-id", "77")
                .header("x-tenant-id", "tpc-tenant")
                .header("x-auth-cache", "HIT")
                .header(header::CONTENT_LENGTH, "0")
                .body(Full::new(Bytes::new()))
                .unwrap();
        }
        let user = req
            .headers()
            .get("x-user-id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("none");
        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(format!(
                r#"{{"proto":"h2c","user":"{user}","path":"{}"}}"#,
                req.uri().path()
            ))))
            .unwrap()
    })
    .await;

    let (h1_addr, _h1_stop) = spawn_http_mock(|req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(format!(
                r#"{{"proto":"http1","path":"{}"}}"#,
                req.uri().path()
            ))))
            .unwrap()
    })
    .await;

    let cfg_toml = format!(
        r#"
        [server]
        service_name = "oxide-tpc-test"
        thread_per_core = true

        [upstreams.h2_svc]
        servers = ["http://{h2_addr}"]
        protocol = "h2c"

        [upstreams.h1_svc]
        servers = ["http://{h1_addr}"]
        protocol = "http1"

        [auth.tpc_auth]
        upstream = "h2_svc"
        path = "/api/internal/verify"
        forward_headers = ["Authorization"]
        cache_key_headers = ["Authorization"]
        cache_ttl_secs = 30
        respect_cache_control = false
        [auth.tpc_auth.copy_response_headers]
        x-user-id = "X-User-Id"
        x-tenant-id = "X-Tenant-Id"
        [auth.tpc_auth.expose_response_headers]
        x-auth-cache = "X-Auth-Cache"

        [[routes]]
        prefix = "/api/v1/h2/"
        upstream = "h2_svc"
        auth = "tpc_auth"

        [[routes]]
        prefix = "/api/v1/h1/"
        upstream = "h1_svc"
        "#
    );

    let cfg = GatewayConfig::from_toml_str(&cfg_toml).unwrap();
    let pub_listener = bind_listener("127.0.0.1:0".parse().unwrap(), 256).unwrap();
    let admin_listener = bind_listener("127.0.0.1:0".parse().unwrap(), 64).unwrap();
    let pub_addr = pub_listener.local_addr().unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();

    let state = GatewayState::new(cfg, None).unwrap();
    let state_for_reload = Arc::clone(&state);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let gw_task = tokio::spawn(async move {
        serve_tpc_with_dispatched_listener(
            state,
            pub_listener,
            Some(admin_listener),
            shutdown_rx,
            4,
        )
        .await
        .unwrap();
    });

    // Fan out concurrent requests across all 4 thread-per-core workers on both h2c and http1
    let mut handles = Vec::new();
    for i in 0..32usize {
        handles.push(tokio::spawn(async move {
            let client = test_client();
            let req = if i % 2 == 0 {
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("http://{pub_addr}/api/v1/h2/item-{i}"))
                    .header(header::AUTHORIZATION, "Bearer tpc-token")
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            } else {
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("http://{pub_addr}/api/v1/h1/item-{i}"))
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            };
            let resp = client.request(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            let text = String::from_utf8_lossy(&body).to_string();
            if i % 2 == 0 {
                assert!(text.contains(r#""proto":"h2c""#), "unexpected: {text}");
                assert!(text.contains(r#""user":"77""#), "unexpected: {text}");
            } else {
                assert!(text.contains(r#""proto":"http1""#), "unexpected: {text}");
            }
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    // Verify live reload swaps snapshot cleanly across all TPC workers
    let reloaded_cfg = GatewayConfig::from_toml_str(&cfg_toml).unwrap();
    state_for_reload.reload_config(reloaded_cfg).unwrap();

    let client = test_client();
    let resp = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{pub_addr}/api/v1/h2/after-reload"))
                .header(header::AUTHORIZATION, "Bearer tpc-token")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Verify admin stats reflects requests across all TPC workers
    let stats_resp = client
        .get(format!("http://{admin_addr}/_oxide/stats").parse().unwrap())
        .await
        .unwrap();
    assert_eq!(stats_resp.status(), StatusCode::OK);
    let stats_json: serde_json::Value =
        serde_json::from_slice(&stats_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert!(stats_json["proxied_requests"].as_u64().unwrap() >= 33);

    let _ = shutdown_tx.send(true);
    gw_task.await.unwrap();
}

#[tokio::test]
async fn edge_cache_swr_and_stale_if_error() {
    let version = Arc::new(AtomicUsize::new(1));
    let fail_upstream = Arc::new(AtomicBool::new(false));
    let v_clone = Arc::clone(&version);
    let f_clone = Arc::clone(&fail_upstream);

    let (up_addr, _up_stop) = spawn_http_mock(move |req| {
        let v = Arc::clone(&v_clone);
        let fail = Arc::clone(&f_clone);
        async move {
            if fail.load(Ordering::SeqCst) {
                return Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .body(Full::new(Bytes::from_static(br#"{"error":"boom"}"#)))
                    .unwrap();
            }
            let cur = v.load(Ordering::SeqCst);
            let cc = if req.uri().path().contains("/sie") {
                "public, max-age=1, stale-if-error=30"
            } else {
                "public, max-age=1, stale-while-revalidate=30"
            };
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, cc)
                .body(Full::new(Bytes::from(format!(r#"{{"v":{cur}}}"#))))
                .unwrap()
        }
    })
    .await;

    let cfg = format!(
        r#"
        [upstreams.app]
        servers = ["http://{up_addr}"]

        [[routes]]
        prefix = "/api/v1/swr"
        upstream = "app"
        [routes.cache]
        ttl_secs = 1
        stale_while_revalidate_secs = 30
        stale_if_error_secs = 30
        compress = false

        [[routes]]
        prefix = "/api/v1/sie"
        upstream = "app"
        [routes.cache]
        ttl_secs = 1
        stale_while_revalidate_secs = 0
        stale_if_error_secs = 30
        compress = false
        "#
    );

    let (pub_addr, admin_addr, shutdown_tx, _state) = start_gateway(&cfg).await;
    let client = test_client();

    // 1. SWR: MISS -> v1, wait > 1s, bump upstream to v2, get instant STALE (v1) + bg refresh -> v2!
    let r1 = client
        .get(format!("http://{pub_addr}/api/v1/swr").parse().unwrap())
        .await
        .unwrap();
    assert_eq!(r1.headers().get("x-gateway-cache").unwrap(), "MISS");
    let b1 = r1.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&b1[..], br#"{"v":1}"#);

    tokio::time::sleep(Duration::from_millis(1100)).await;
    version.store(2, Ordering::SeqCst);

    let r2 = client
        .get(format!("http://{pub_addr}/api/v1/swr").parse().unwrap())
        .await
        .unwrap();
    assert_eq!(r2.headers().get("x-gateway-cache").unwrap(), "STALE");
    let b2 = r2.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&b2[..], br#"{"v":1}"#);

    // Wait briefly for the background SWR refresh to populate v2
    tokio::time::sleep(Duration::from_millis(150)).await;
    let r3 = client
        .get(format!("http://{pub_addr}/api/v1/swr").parse().unwrap())
        .await
        .unwrap();
    assert_eq!(r3.headers().get("x-gateway-cache").unwrap(), "HIT");
    let b3 = r3.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&b3[..], br#"{"v":2}"#);

    // 2. SIE: populate /sie with v2, wait > 1s, break upstream with 500 -> served STALE-IF-ERROR!
    let s1 = client
        .get(format!("http://{pub_addr}/api/v1/sie").parse().unwrap())
        .await
        .unwrap();
    assert_eq!(s1.headers().get("x-gateway-cache").unwrap(), "MISS");
    let _ = s1.into_body().collect().await.unwrap();

    tokio::time::sleep(Duration::from_millis(1100)).await;
    fail_upstream.store(true, Ordering::SeqCst);

    let s2 = client
        .get(format!("http://{pub_addr}/api/v1/sie").parse().unwrap())
        .await
        .unwrap();
    assert_eq!(s2.status(), StatusCode::OK);
    assert_eq!(
        s2.headers().get("x-gateway-cache").unwrap(),
        "STALE-IF-ERROR"
    );
    let sb2 = s2.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&sb2[..], br#"{"v":2}"#);

    // Verify stale hits counter is reported in /_oxide/stats
    let stats_resp = client
        .get(format!("http://{admin_addr}/_oxide/stats").parse().unwrap())
        .await
        .unwrap();
    let stats: serde_json::Value =
        serde_json::from_slice(&stats_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert!(stats["edge_cache_stale_hits"].as_u64().unwrap() >= 2);

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn slow_client_buffer_shield_and_proxied_compression() {
    let big_json = serde_json::to_vec(&serde_json::json!({
        "items": (0..64).map(|i| format!("oxide-buffered-payload-item-{i:04}")).collect::<Vec<_>>()
    }))
    .unwrap();
    let big_bytes = Bytes::from(big_json.clone());

    let (up_addr, _up_stop) = spawn_http_mock(move |req| {
        let body = big_bytes.clone();
        async move {
            if req.uri().path().ends_with("/sse") {
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "text/event-stream")
                    .body(Full::new(Bytes::from_static(b"data: hello\n\n")))
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CONTENT_LENGTH, body.len().to_string())
                .body(Full::new(body))
                .unwrap()
        }
    })
    .await;

    let cfg = format!(
        r#"
        [upstreams.app]
        servers = ["http://{up_addr}"]

        [[routes]]
        prefix = "/api/v1/buffered"
        upstream = "app"
        buffer_response_bytes = 524288
        compress = true
        "#
    );

    let (pub_addr, _admin_addr, shutdown_tx, _state) = start_gateway(&cfg).await;
    let client = test_client();

    // 1. Proxied non-cached JSON compressed with zstd at the Rust edge
    let resp = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{pub_addr}/api/v1/buffered/list"))
                .header(header::ACCEPT_ENCODING, "zstd, gzip")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CONTENT_ENCODING).unwrap(),
        "zstd"
    );
    assert!(resp.headers().contains_key(header::VARY));
    let compressed = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(compressed.len() < big_json.len());
    let decoded = zstd::bulk::decompress(&compressed, 1024 * 1024).unwrap();
    assert_eq!(decoded, big_json);

    // 2. SSE bypasses buffering & compression cleanly
    let sse_resp = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{pub_addr}/api/v1/buffered/sse"))
                .header(header::ACCEPT_ENCODING, "zstd, gzip")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    assert!(sse_resp.headers().get(header::CONTENT_ENCODING).is_none());
    let sse_body = sse_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&sse_body[..], b"data: hello\n\n");

    let _ = shutdown_tx.send(true);
}

#[cfg(unix)]
#[tokio::test]
async fn unix_domain_socket_h2c_and_http1_upstreams() {
    let tmp_dir = std::env::temp_dir().join(format!("oxide-gw-uds-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let h2_sock = tmp_dir.join("h2c.sock");
    let h1_sock = tmp_dir.join("h1.sock");
    let _ = std::fs::remove_file(&h2_sock);
    let _ = std::fs::remove_file(&h1_sock);

    let (stop_tx, stop_rx) = watch::channel(false);

    // Spawn UDS h2c mock upstream
    let h2_listener = tokio::net::UnixListener::bind(&h2_sock).unwrap();
    let mut h2_stop = stop_rx.clone();
    tokio::spawn(async move {
        let builder = Arc::new(Http2Builder::new(TokioExecutor::new()));
        loop {
            tokio::select! {
                _ = h2_stop.changed() => break,
                accepted = h2_listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let b = Arc::clone(&builder);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(|req: Request<Incoming>| async move {
                            let body = format!(r#"{{"transport":"uds-h2c","path":"{}"}}"#, req.uri().path());
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "application/json")
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            )
                        });
                        let _ = b.serve_connection(io, svc).await;
                    });
                }
            }
        }
    });

    // Spawn UDS HTTP/1.1 mock upstream
    let h1_listener = tokio::net::UnixListener::bind(&h1_sock).unwrap();
    let mut h1_stop = stop_rx.clone();
    tokio::spawn(async move {
        let builder = Arc::new(AutoBuilder::new(TokioExecutor::new()));
        loop {
            tokio::select! {
                _ = h1_stop.changed() => break,
                accepted = h1_listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let b = Arc::clone(&builder);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(|req: Request<Incoming>| async move {
                            let body = format!(r#"{{"transport":"uds-h1","path":"{}"}}"#, req.uri().path());
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "application/json")
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            )
                        });
                        let _ = b.serve_connection(io, svc).await;
                    });
                }
            }
        }
    });

    let cfg = format!(
        r#"
        [upstreams.uds_h2]
        servers = ["unix://{}"]
        protocol = "h2c"

        [upstreams.uds_h1]
        servers = ["unix://{}"]
        protocol = "http1"

        [[routes]]
        prefix = "/api/v1/uds-h2/"
        upstream = "uds_h2"

        [[routes]]
        prefix = "/api/v1/uds-h1/"
        upstream = "uds_h1"
        "#,
        h2_sock.display(),
        h1_sock.display()
    );

    let (pub_addr, _admin_addr, shutdown_tx, _state) = start_gateway(&cfg).await;
    let client = test_client();

    for i in 0..4 {
        let r_h2 = client
            .get(
                format!("http://{pub_addr}/api/v1/uds-h2/ping/{i}")
                    .parse()
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_h2.status(), StatusCode::OK);
        let b_h2 = r_h2.into_body().collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&b_h2).contains("uds-h2c"));

        let r_h1 = client
            .get(
                format!("http://{pub_addr}/api/v1/uds-h1/ping/{i}")
                    .parse()
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_h1.status(), StatusCode::OK);
        let b_h1 = r_h1.into_body().collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&b_h1).contains("uds-h1"));
    }

    let _ = shutdown_tx.send(true);
    let _ = stop_tx.send(true);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn speculative_request_hedging_cuts_tail_latency() {
    let (slow_addr, _slow_stop) = spawn_h2c_only_mock(|_req| async move {
        tokio::time::sleep(Duration::from_millis(350)).await;
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(br#"{"node":"slow"}"#)))
            .unwrap()
    })
    .await;

    let (fast_addr, _fast_stop) = spawn_h2c_only_mock(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(br#"{"node":"fast"}"#)))
            .unwrap()
    })
    .await;

    let cfg = format!(
        r#"
        [upstreams.hedged_pool]
        servers = ["http://{slow_addr}", "http://{fast_addr}"]
        protocol = "h2c"
        hedge_after_ms = 25

        [[routes]]
        prefix = "/api/v1/hedged"
        upstream = "hedged_pool"
        "#
    );

    let (pub_addr, admin_addr, shutdown_tx, _state) = start_gateway(&cfg).await;
    let client = test_client();

    // Send 4 requests so at least one starts on `slow_addr`, triggers hedging at 25ms, and wins via `fast_addr`
    for _ in 0..4 {
        let started = std::time::Instant::now();
        let resp = client
            .get(format!("http://{pub_addr}/api/v1/hedged").parse().unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], br#"{"node":"fast"}"#);
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "hedged request should never wait 350ms for slow node (took {:?})",
            started.elapsed()
        );
    }

    let stats_resp = client
        .get(format!("http://{admin_addr}/_oxide/stats").parse().unwrap())
        .await
        .unwrap();
    let stats: serde_json::Value =
        serde_json::from_slice(&stats_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert!(
        stats["hedged_requests"].as_u64().unwrap() >= 1,
        "expected >= 1 hedged request, stats={stats}"
    );

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn oxidephp_runtime_contract_load_tags_and_deadline() {
    let seen_deadline = Arc::new(AtomicUsize::new(0));
    let seen_deadline_clone = Arc::clone(&seen_deadline);
    let version = Arc::new(AtomicUsize::new(1));
    let version_clone = Arc::clone(&version);

    let (up_a, _stop_a) = spawn_http_mock(move |req| {
        let dl = Arc::clone(&seen_deadline_clone);
        let ver = Arc::clone(&version_clone);
        async move {
            if let Some(ms) = req
                .headers()
                .get("x-oxide-deadline-ms")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<usize>().ok())
            {
                dl.store(ms, Ordering::SeqCst);
            }
            if req.method() == Method::POST && req.uri().path() == "/api/v1/orders/991" {
                ver.fetch_add(1, Ordering::SeqCst);
                return Response::builder()
                    .status(StatusCode::OK)
                    .header("x-oxide-purge-tags", "order:991")
                    .header(
                        "x-oxide-load",
                        "in_flight=15;workers=4;queued=5;mem_mb=210.5",
                    )
                    .body(Full::new(Bytes::from_static(br#"{"updated":true}"#)))
                    .unwrap();
            }
            let cur = ver.load(Ordering::SeqCst);
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "public, max-age=300")
                .header("x-oxide-cache-tags", "order:991,tenant:42")
                .header("x-oxide-load", "in_flight=2;workers=8;mem_mb=96.0")
                .body(Full::new(Bytes::from(format!(
                    r#"{{"order":991,"v":{cur}}}"#
                ))))
                .unwrap()
        }
    })
    .await;

    let cfg = format!(
        r#"
        [server]
        propagate_deadline = true

        [upstreams.orders]
        servers = ["http://{up_a}"]
        overload_in_flight_per_worker = 4.0

        [[routes]]
        prefix = "/api/v1/orders"
        upstream = "orders"
        timeout_ms = 4500
        [routes.cache]
        ttl_secs = 300
        compress = false
        "#
    );

    let (pub_addr, admin_addr, shutdown_tx, _state) = start_gateway(&cfg).await;
    let client = test_client();

    // 1. GET caches response with `X-Oxide-Cache-Tags`, propagates `X-Oxide-Deadline-Ms`
    //    (stripping spoofed client deadline), and strips internal `X-Oxide-*` response headers.
    let g1 = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{pub_addr}/api/v1/orders/991"))
                .header("x-oxide-deadline-ms", "999999999") // spoof attempt must be stripped!
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(g1.status(), StatusCode::OK);
    assert_eq!(g1.headers().get("x-gateway-cache").unwrap(), "MISS");
    assert!(g1.headers().get("x-oxide-load").is_none());
    assert!(g1.headers().get("x-oxide-cache-tags").is_none());
    assert!(g1.headers().get("x-oxide-purge-tags").is_none());
    let b1 = g1.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&b1[..], br#"{"order":991,"v":1}"#);

    let propagated = seen_deadline.load(Ordering::SeqCst);
    assert!(
        (1..=4500).contains(&propagated),
        "expected propagated deadline in 1..=4500ms, got {propagated}"
    );

    // Confirm warm HIT
    let g2 = client
        .get(
            format!("http://{pub_addr}/api/v1/orders/991")
                .parse()
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(g2.headers().get("x-gateway-cache").unwrap(), "HIT");
    let _ = g2.into_body().collect().await.unwrap();

    // 2. POST mutation returns `X-Oxide-Purge-Tags: order:991` AND saturated `X-Oxide-Load`
    //    (in_flight=15 + queued=5 = 20 / 4 workers = 5.0 >= 4.0 overload threshold!)
    let p1 = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{pub_addr}/api/v1/orders/991"))
                .body(Full::new(Bytes::from_static(br#"{"qty":2}"#)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(p1.status(), StatusCode::OK);
    assert!(p1.headers().get("x-oxide-load").is_none());
    assert!(p1.headers().get("x-oxide-purge-tags").is_none());
    let _ = p1.into_body().collect().await.unwrap();

    // 3. Immediately after POST, cache tag was evicted AND in-band X-Oxide-Load pushed node
    //    over overload_in_flight_per_worker (5.0 >= 4.0) -> instant 503 overload shed (<1ms)!
    let g3 = client
        .get(
            format!("http://{pub_addr}/api/v1/orders/991")
                .parse()
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        g3.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "expected instant overload shed driven by in-band X-Oxide-Load + cache tag eviction"
    );
    let _ = g3.into_body().collect().await.unwrap();

    // Verify stats reflect both in-band telemetry and surgical tag purge
    let stats_resp = client
        .get(format!("http://{admin_addr}/_oxide/stats").parse().unwrap())
        .await
        .unwrap();
    let stats: serde_json::Value =
        serde_json::from_slice(&stats_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert!(stats["edge_cache_tag_purges"].as_u64().unwrap() >= 1);
    assert!(stats["overload_sheds"].as_u64().unwrap() >= 1);
    let node = &stats["upstreams"]["orders"]["nodes"][0];
    assert_eq!(node["oxide_active_workers"].as_u64().unwrap(), 4);
    assert_eq!(node["oxide_in_flight"].as_u64().unwrap(), 20);
    assert!((node["oxide_peak_memory_mb"].as_f64().unwrap() - 210.5).abs() < 0.2);

    // 4. Verify admin surgical tag purge endpoint `POST /_oxide/cache/purge?tag=tenant:42`
    let purge_resp = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "http://{admin_addr}/_oxide/cache/purge?tag=tenant:42"
                ))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(purge_resp.status(), StatusCode::OK);
    let purge_body = purge_resp.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&purge_body).contains(r#""status":"purged""#));

    let _ = shutdown_tx.send(true);
}
