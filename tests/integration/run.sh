#!/usr/bin/env bash
# Runs the gateway image in front of real OxidePHP containers.
#   GATEWAY_IMAGE  image under test          (default oxide-gateway:ci)
#   RUNTIME_IMAGE  OxidePHP image            (default ghcr.io/goncalosoaresdev/oxidephp:latest)
#   CHAOS_SECS     length of the chaos run   (default 20)
set -euo pipefail
cd "$(dirname "$0")"
GATEWAY_IMAGE="${GATEWAY_IMAGE:-oxide-gateway:ci}"
RUNTIME_IMAGE="${RUNTIME_IMAGE:-ghcr.io/goncalosoaresdev/oxidephp:latest}"
CHAOS_SECS="${CHAOS_SECS:-20}"
NET=it-net SOCK=it-sock

clean() {
  docker rm -f it-php1 it-php2 it-uds it-gw it-client >/dev/null 2>&1 || true
  docker volume rm "$SOCK" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
finish() {
  code=$?
  if [ "$code" != 0 ]; then docker logs it-gw 2>&1 | tail -40 || true; fi
  clean
  exit "$code"
}
clean
trap finish EXIT

docker network create "$NET" >/dev/null
docker volume create "$SOCK" >/dev/null
docker run --rm -v "$SOCK:/run/ox" --user 0 --entrypoint chmod python:3.13-alpine 0777 /run/ox

php() { # name, extra docker args...
  local name=$1; shift
  docker run -d --name "$name" --network "$NET" -v "$PWD/app.php:/app/worker.php:ro" \
    -e OXIDE_SCRIPT=/app/worker.php -e OXIDE_WORKERS=16 -e OXIDE_GATEWAY_MODE=true -e OXIDE_TRUSTED_PROXIES=private \
    "$@" "$RUNTIME_IMAGE" >/dev/null
}
php it-php1
php it-php2
php it-uds -v "$SOCK:/run/ox" -e OXIDE_UNIX_SOCKET=/run/ox/app.sock

docker run -d --name it-gw --network "$NET" -v "$SOCK:/run/ox" \
  -v "$PWD/gateway.toml:/etc/oxide-gateway/gateway.toml:ro" "$GATEWAY_IMAGE" >/dev/null
docker run -d --name it-client --network "$NET" -v "$PWD:/t:ro" python:3.13-alpine sleep 3600 >/dev/null
docker exec it-client pip install -q --root-user-action=ignore --disable-pip-version-check h2==4.2.0

wait_ready() {
  for _ in $(seq 60); do
    docker exec it-client wget -q -T 2 -O /dev/null "http://it-gw:8080$1" 2>/dev/null && return 0
    sleep 0.5
  done
  echo "gateway not ready on $1"; return 1
}
wait_ready /echo; wait_ready /uds/echo

echo "== behaviour"
docker exec it-client python /t/checks.py it-gw

echo "== chaos while both PHP nodes restart"
( sleep 2; docker restart -t 10 it-php1 >/dev/null; sleep 3; docker restart -t 10 it-php2 >/dev/null ) &
docker exec it-client python /t/chaos.py it-gw 8080 "$CHAOS_SECS" 16
wait

echo "== graceful stop"
docker exec it-client wget -q -O /tmp/sse http://it-gw:8080/sse &
sse=$!
sleep 0.3
docker kill -s TERM it-gw >/dev/null
wait "$sse"
test "$(docker exec it-client grep -c '^data:' /tmp/sse)" = 4
for _ in $(seq 60); do
  [ "$(docker inspect -f '{{.State.Running}}' it-gw)" = false ] && break
  sleep 0.5
done
test "$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' it-gw)" = "exited 0"
echo "all integration checks passed"
