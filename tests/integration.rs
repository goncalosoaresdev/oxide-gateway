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
            "partner_id": req.headers().get("x-partner-id").and_then(|v| v.to_str().ok()),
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
        [upstreams.vehicle_service]
        servers = ["http://{svc_addr}"]

        [auth.jwt_local]
        cache_ttl_secs = 30
        [auth.jwt_local.static_inject_headers]
        X-Gateway-Secret = "gw-secret-jwt"
        [auth.jwt_local.jwt]
        mode = "standalone"
        algorithm = "HS256"
        secret = "my-jwt-signing-secret"
        issuers = ["fcm-auth"]
        [auth.jwt_local.jwt.claim_headers]
        sub = "X-User-Id"
        partner_id = "X-Partner-Id"
        permissions = "X-Permissions"

        [[routes]]
        prefix = "/api/v1/vehicles"
        upstream = "vehicle_service"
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
            "iss": "fcm-auth",
            "exp": exp,
            "partner_id": "p-55",
            "permissions": ["vehicles.read", "vehicles.export"],
        }),
        &EncodingKey::from_secret(b"my-jwt-signing-secret"),
    )
    .unwrap();

    // 1. Valid JWT succeeds with zero auth-service upstream + strips spoofed headers
    let req = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/vehicles/1"))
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
    assert_eq!(json["partner_id"], "p-55");
    assert_eq!(json["permissions"], "vehicles.read,vehicles.export");
    assert_eq!(json["secret"], "gw-secret-jwt");

    // 2. Second request hits Moka RAM cache (`GATEWAY-HIT`)
    let req = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/vehicles/2"))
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
        &serde_json::json!({ "sub": "101", "iss": "fcm-auth", "exp": exp }),
        &EncodingKey::from_secret(b"wrong-secret"),
    )
    .unwrap();
    let req = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/vehicles/3"))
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
    let warm_redis_key = format!("fcm:auth:{warm_sha}:partner-9");
    let warm_redis_json = serde_json::json!({
        "user_id": "77",
        "partner_id": "partner-9",
        "permissions": ["invoices.read", "invoices.create"],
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
                .header("x-partner-id", "partner-9")
                .header("x-permissions", "invoices.admin")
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

        [upstreams.invoice_service]
        servers = ["http://{inv_addr}"]

        [auth.fcm_tiered]
        upstream = "auth_service"
        path = "/api/internal/verify"
        forward_headers = ["Authorization", "X-Partner-Id"]
        cache_key_headers = ["Authorization", "X-Partner-Id"]
        cache_ttl_secs = 60
        [auth.fcm_tiered.copy_response_headers]
        x-user-id = "X-User-Id"
        x-partner-id = "X-Partner-Id"
        x-permissions = "X-Permissions"
        x-features = "X-Features"
        [auth.fcm_tiered.expose_response_headers]
        x-auth-cache = "X-Auth-Cache"
        [auth.fcm_tiered.jwt]
        mode = "prefilter"
        algorithm = "HS256"
        secret = "shared-jwt-secret"
        [auth.fcm_tiered.jwt.claim_headers]
        sub = "X-User-Id"
        [auth.fcm_tiered.redis]
        url = "redis://{redis_addr}/0"
        key_template = "fcm:auth:{{token_sha256}}:{{header:x-partner-id}}"
        timeout_ms = 500
        write_through = true
        write_ttl_secs = 60
        invalidation_channel = "oxide:auth:invalidate"
        [auth.fcm_tiered.redis.json_headers]
        user_id = "X-User-Id"
        partner_id = "X-Partner-Id"
        permissions = "X-Permissions"
        features = "X-Features"

        [[routes]]
        prefix = "/api/v1/invoices"
        upstream = "invoice_service"
        auth = "fcm_tiered"
        "#
    );

    let (pub_addr, admin_addr, shutdown_tx, _state) = start_gateway(&cfg).await;
    let client = test_client();

    // Wait briefly for Redis Pub/Sub subscriber to connect & SUBSCRIBE
    tokio::time::sleep(Duration::from_millis(150)).await;

    // 1. Invalid JWT fails fast at Tier 2a (0 Redis lookups, 0 auth-service calls)
    let req = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/invoices/1"))
        .header(header::AUTHORIZATION, "Bearer not-a-real-jwt")
        .header("x-partner-id", "partner-9")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(auth_calls.load(Ordering::SeqCst), 0);

    // 2. Warm token hits Redis directly (Tier 2b) -> ZERO auth-service calls!
    let req = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/invoices/2"))
        .header(header::AUTHORIZATION, format!("Bearer {warm_jwt}"))
        .header("x-partner-id", "partner-9")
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
    assert_eq!(json["permissions"], "invoices.read,invoices.create");
    assert_eq!(auth_calls.load(Ordering::SeqCst), 0);

    // 3. Cold token misses Redis -> falls back to auth-service -> writes through to Redis!
    let req = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/invoices/3"))
        .header(header::AUTHORIZATION, format!("Bearer {cold_jwt}"))
        .header("x-partner-id", "partner-9")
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
    let cold_key = format!("fcm:auth:{cold_sha}:partner-9");
    assert!(
        redis_store.lock().contains_key(&cold_key),
        "Write-through must populate Redis key for other gateway replicas"
    );

    // 4. Broadcast invalidation over Redis Pub/Sub -> evicts local Moka RAM cache!
    let _ = pubsub_tx.send(("oxide:auth:invalidate".to_string(), "*".to_string()));
    tokio::time::sleep(Duration::from_millis(150)).await;

    // 5. Next request for `cold_jwt` now gets `REDIS-HIT` directly without hitting auth-service!
    let req = Request::builder()
        .uri(format!("http://{pub_addr}/api/v1/invoices/4"))
        .header(header::AUTHORIZATION, format!("Bearer {cold_jwt}"))
        .header("x-partner-id", "partner-9")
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
    assert_eq!(stats["auth"]["fcm_tiered"]["redis_hits"], 2);
    assert_eq!(stats["auth"]["fcm_tiered"]["redis_misses"], 1);
    assert_eq!(stats["auth"]["fcm_tiered"]["pubsub_invalidations"], 1);

    let _ = shutdown_tx.send(true);
}
