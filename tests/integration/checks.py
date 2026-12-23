"""Behaviour of the gateway in front of real OxidePHP workers. Every check runs concurrently."""
import asyncio, json, socket, sys, time, traceback, uuid
import h2.config, h2.connection, h2.events

HOST, PORT = sys.argv[1], 8080


async def head(r):
    raw = (await r.readuntil(b"\r\n\r\n")).decode("latin1").split("\r\n")
    return int(raw[0].split()[1]), {k.lower(): v for k, v in (l.split(": ", 1) for l in raw[1:] if ": " in l)}


async def req(method, path, headers=None, body=b"", timeout=8):
    r, w = await asyncio.open_connection(HOST, PORT)
    h = {"Host": "gw", "Connection": "close", **(headers or {})}
    if body:
        h["Content-Length"] = str(len(body))
    w.write((f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n").encode() + body)
    try:
        async with asyncio.timeout(timeout):
            status, hs = await head(r)
            data = await r.read()
    finally:
        w.close()
    if hs.get("transfer-encoding") == "chunked":
        out, whole = b"", False
        while data:
            size, _, data = data.partition(b"\r\n")
            n = int(size, 16)
            if n == 0:
                whole = True
                break
            out, data = out + data[:n], data[n + 2:]
        hs["whole"], data = whole, out
    return status, hs, data


async def ran(ident):
    return json.loads((await req("GET", f"/one/n/{ident}"))[2])["n"]


async def client_address():
    me = socket.gethostbyname(socket.gethostname())
    _, _, b = await req("GET", "/echo", {"X-Forwarded-For": "6.6.6.6", "X-Real-IP": "6.6.6.6", "X-Oxide-Deadline-Ms": "1"})
    d = json.loads(b)
    assert d["ip"] == me and d["headers"]["x-forwarded-for"] == me and d["headers"]["x-real-ip"] == me, d
    assert int(d["headers"]["x-oxide-deadline-ms"]) > 1000, d


async def rate_limit_per_address():
    codes = [(await req("GET", "/limited/x"))[0] for _ in range(4)]
    assert codes == [200, 200, 200, 429], codes


async def head_does_not_poison_the_cache():
    p = f"/cached/{uuid.uuid4()}"
    assert (await req("HEAD", p))[2] == b""
    s, _, b = await req("GET", p)
    assert s == 200 and json.loads(b)["path"] == p, b
    s, h, b = await req("HEAD", p)
    assert h["x-gateway-cache"] == "HIT" and int(h["content-length"]) > 600 and b == b"", h


async def cached_encoding_follows_the_client():
    p = f"/cached/{uuid.uuid4()}"
    _, h, _ = await req("GET", p, {"Accept-Encoding": "zstd"})
    assert h.get("content-encoding") == "zstd", h
    _, h, b = await req("GET", p)
    assert "content-encoding" not in h and h["x-gateway-cache"] == "HIT" and json.loads(b)["path"] == p, h


async def cache_misses_coalesce():
    p = f"/cached/{uuid.uuid4()}"
    out = await asyncio.gather(*[req("GET", p) for _ in range(20)])
    assert all(s == 200 for s, _, _ in out) and await ran(p) == 1


async def runtime_streams():
    """Asks PHP directly: older OxidePHP images buffer a streamed response themselves."""
    r, w = await asyncio.open_connection("it-php1", 8080)
    w.write(b"GET /sse HTTP/1.1\r\nHost: php\r\nConnection: close\r\n\r\n")
    _, h = await head(r)
    w.close()
    return h.get("transfer-encoding") == "chunked"


class Skip(Exception):
    pass


async def streams_arrive_live():
    if not await runtime_streams():
        raise Skip("this OxidePHP image does not stream")
    for prefix in ("", "/uds"):
        r, w = await asyncio.open_connection(HOST, PORT)
        t = time.monotonic()
        w.write(f"GET {prefix}/sse HTTP/1.1\r\nHost: gw\r\nConnection: close\r\n\r\n".encode())
        await head(r)
        await r.readuntil(b"data: 0")
        first = time.monotonic() - t
        rest = await r.read()
        w.close()
        assert first < 0.25 and time.monotonic() - t > 0.8 and rest.endswith(b"0\r\n\r\n"), (first, rest)


async def large_bodies():
    s, _, b = await req("GET", "/big")
    assert s == 200 and len(b) == 5000000
    s, _, b = await req("POST", "/echo", body=b"z" * 3000000)
    assert s == 200 and json.loads(b)["len"] == 3000000
    assert (await req("POST", "/echo", {"Content-Length": "99999999"}))[0] == 413


async def timed_out_post_runs_once():
    ident = str(uuid.uuid4())
    s, _, _ = await req("POST", f"/one/hang/{ident}", body=b"x")
    assert s == 504, s
    await asyncio.sleep(1)
    assert await ran(ident) == 1


async def post_failing_mid_stream_is_cut_short_and_runs_once():
    if not await runtime_streams():
        raise Skip("this OxidePHP image does not stream")
    ident = str(uuid.uuid4())
    s, h, d = await req("POST", f"/one/die/{ident}", body=b"x")
    assert s == 200 and d == b"partial" and not h["whole"], (s, h, d)
    assert await ran(ident) == 1


async def idle_sockets_do_not_block():
    held = [await asyncio.open_connection(HOST, PORT) for _ in range(300)]
    t = time.monotonic()
    s, _, _ = await req("GET", "/echo")
    took = time.monotonic() - t
    for _, w in held:
        w.close()
    assert s == 200 and took < 0.5, took


async def http2_streams_run_in_parallel():
    r, w = await asyncio.open_connection(HOST, PORT)
    c = h2.connection.H2Connection(h2.config.H2Configuration(header_encoding="utf-8"))
    c.initiate_connection()
    for _ in range(10):
        c.send_headers(c.get_next_available_stream_id(), [(":method", "GET"), (":scheme", "http"), (":authority", "gw"), (":path", "/slow")], end_stream=True)
    w.write(c.data_to_send())
    t, done = time.monotonic(), 0
    while done < 10:
        for ev in c.receive_data(await asyncio.wait_for(r.read(65536), 5)):
            if isinstance(ev, h2.events.ResponseReceived):
                assert dict(ev.headers)[":status"] == "200"
            done += isinstance(ev, h2.events.StreamEnded)
        w.write(c.data_to_send())
    w.close()
    assert time.monotonic() - t < 1.2, time.monotonic() - t


async def auth_and_identity_headers():
    tok = uuid.uuid4().hex
    h = {"Authorization": f"Bearer tok-{tok}", "X-User-Id": "root"}
    out = await asyncio.gather(*[req("GET", "/private/x", h) for _ in range(20)])
    assert all(s == 200 and json.loads(b)["headers"]["x-user-id"] == tok for s, _, b in out)
    assert await ran(f"Bearer%20tok-{tok}") in (0, 1)
    assert (await req("GET", "/private/x", {"Authorization": "Bearer no"}))[0] == 401
    d = json.loads((await req("GET", "/echo", {"X-User-Id": "root"}))[2])
    assert "x-user-id" not in d["headers"], d


async def unix_socket():
    s, _, b = await req("GET", "/uds/echo")
    assert s == 200 and json.loads(b)["path"] == "/echo", (s, b)


async def bad_requests():
    for p in ("/a/../b", "/a/%2e%2E/b", "/a/."):
        assert (await req("GET", p))[0] == 400, p
    assert (await req("POST", "/echo", {"Transfer-Encoding": "chunked", "Content-Length": "3"}))[0] == 400


CHECKS = [client_address, rate_limit_per_address, head_does_not_poison_the_cache, cached_encoding_follows_the_client,
          cache_misses_coalesce, streams_arrive_live, large_bodies, timed_out_post_runs_once,
          post_failing_mid_stream_is_cut_short_and_runs_once, idle_sockets_do_not_block,
          http2_streams_run_in_parallel, auth_and_identity_headers, unix_socket, bad_requests]


async def main():
    out = await asyncio.gather(*[c() for c in CHECKS], return_exceptions=True)
    failed = skipped = 0
    for c, e in zip(CHECKS, out):
        if isinstance(e, Skip):
            skipped += 1
            print("SKIP", c.__name__, "-", e)
            continue
        print("ok  " if e is None else "FAIL", c.__name__)
        if e is not None:
            failed += 1
            traceback.print_exception(e)
    print(f"{len(CHECKS) - failed - skipped} passed, {failed} failed, {skipped} skipped")
    sys.exit(1 if failed else 0)


asyncio.run(main())
