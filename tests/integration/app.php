<?php
// Persistent OxidePHP worker the integration tests talk to through the gateway.
$handler = function (array $r): ?array {
    $path = $r['path'];
    $headers = $r['headers'] ?? [];
    $json = fn (array $d, array $h = [], int $s = 200) => ['status' => $s, 'headers' => $h + ['content-type' => 'application/json'], 'body' => json_encode($d)];
    $mark = fn (string $id) => file_put_contents('/tmp/n_' . md5($id), "x\n", FILE_APPEND | LOCK_EX);
    [$verb, $id] = array_pad(explode('/', ltrim($path, '/'), 2), 2, '');
    switch ($verb) {
        case 'n':        // how often PHP ran the request with this id
            return $json(['n' => substr_count(@file_get_contents('/tmp/n_' . md5($id)) ?: '', "\n")]);
        case 'slow':
            usleep(200000);
            return $json(['ok' => 1]);
        case 'hang':
            $mark($id);
            usleep(1500000);
            return $json(['ok' => 1]);
        case 'die':      // fails after the response has started
            $mark($id);
            oxide_stream_start(200, ['content-type' => 'text/plain']);
            oxide_stream_chunk('partial');
            throw new Exception('mid-stream');
        case 'sse':
            oxide_stream_start(200, ['content-type' => 'text/event-stream']);
            for ($i = 0; $i < 4; $i++) {
                if (!oxide_stream_chunk("data: $i\n\n")) break;
                usleep(300000);
            }
            return null;
        case 'big':
            return ['status' => 200, 'headers' => ['content-type' => 'application/octet-stream'], 'body' => str_repeat('a', 5000000)];
        case 'cached':
            $mark($path);
            return $json(['path' => $path, 'pad' => str_repeat('x', 600)], ['cache-control' => 'public, max-age=30']);
        case 'verify':
            $token = $headers['authorization'] ?? '';
            $mark($token);
            usleep(100000);
            return preg_match('/tok-(\w+)/', $token, $m) ? $json([], ['x-user-id' => $m[1]]) : $json(['error' => 'nope'], [], 401);
    }
    return $json(['path' => $path, 'headers' => $headers, 'ip' => $r['remote_addr'] ?? ($r['server']['REMOTE_ADDR'] ?? null), 'len' => strlen($r['body'] ?? '')]);
};
while (oxide_handle_request($handler)) {
}
