#!/usr/bin/env bash
# Build the image and exercise it end to end: read-only rootfs, no caps, non-root.
set -euo pipefail

cd "$(dirname "$0")/.."

TAG="athena-smoke:$(date +%s)-$$"
NAME="athena-smoke-$$"
TMP="$(mktemp -d)"
FAILED=0
CID=""

cleanup() {
  [ -n "$CID" ] && docker rm -f "$CID" >/dev/null 2>&1 || true
  # Files are owned by 65532, so remove them from inside a throwaway container.
  docker run --rm -v "$TMP:/work" alpine:3 sh -c 'rm -rf /work/* /work/.[!.]* 2>/dev/null' >/dev/null 2>&1 || true
  rm -rf "$TMP" 2>/dev/null || true
  docker rmi -f "$TAG" >/dev/null 2>&1 || true
}
trap cleanup EXIT

pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; FAILED=1; }

echo "== building $TAG"
docker build --build-arg VERSION=smoke -t "$TAG" .

mkdir -p "$TMP/data" "$TMP/keys"
if command -v openssl >/dev/null 2>&1; then
  openssl rand -base64 32 >"$TMP/keys/master.keys"
else
  docker run --rm "$TAG" athena keygen >"$TMP/keys/master.keys"
fi
chmod 0644 "$TMP/keys/master.keys"
docker run --rm -v "$TMP:/work" alpine:3 sh -c \
  'chown -R 65532:65532 /work/data /work/keys && chmod 0700 /work/data /work/keys && chmod 0600 /work/keys/master.keys'

echo "== starting container"
CID="$(docker run -d --name "$NAME" \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1::8080 \
  -e ATHENA_BASE_URL=http://localhost \
  -e ATHENA_INSECURE_COOKIES=true \
  -v "$TMP/data:/data" -v "$TMP/keys:/run/secrets/athena:ro" \
  "$TAG")"
PORT="$(docker port "$CID" 8080/tcp | head -n1 | sed 's/.*://')"
BASE="http://127.0.0.1:$PORT"

ready=0
for _ in $(seq 1 30); do
  if [ "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/up" || true)" = "200" ]; then ready=1; break; fi
  sleep 1
done
if [ "$ready" = 1 ]; then pass "server became ready"; else
  fail "server became ready"; docker logs "$CID" 2>&1 | tail -n 30; exit 1
fi

if printf 'smoke-test-password-123\n' | docker exec -i "$CID" athena set-password; then
  pass "set-password"; else fail "set-password"; fi

if [ "$(curl -fsS "$BASE/up")" = "ok" ]; then pass "/up returns ok"; else fail "/up returns ok"; fi

hdrs="$(curl -s -D - -o /dev/null "$BASE/login" || true)"
if echo "$hdrs" | head -n1 | grep -q ' 200'; then pass "/login 200"; else fail "/login 200"; fi
if echo "$hdrs" | grep -qi '^content-security-policy:'; then pass "/login has CSP header"; else fail "/login has CSP header"; fi

code="$(curl -s -o /dev/null -w '%{http_code}' "$BASE/api/secrets" || true)"
if [ "$code" = "401" ]; then pass "/api/secrets unauthenticated 401"; else fail "/api/secrets unauthenticated 401 (got $code)"; fi

# Write paths inside the read-only container: log in, create a project, back up.
JAR="$TMP/cookies.txt"
code="$(curl -s -o /dev/null -w '%{http_code}' -c "$JAR" -b "$JAR" \
  -H 'Origin: http://localhost' --data-urlencode 'password=smoke-test-password-123' "$BASE/login" || true)"
if [ "$code" = "303" ] && grep -q athena_session "$JAR"; then pass "login"; else fail "login (got $code)"; fi

csrf="$(curl -fsS -b "$JAR" "$BASE/" | sed -n 's/.*<meta name="csrf-token" content="\([^"]*\)">.*/\1/p' | head -n1 || true)"
code="$(curl -s -o /dev/null -w '%{http_code}' -b "$JAR" -H 'Origin: http://localhost' \
  --data-urlencode "csrf_token=$csrf" --data-urlencode 'name=smoke' --data-urlencode 'environments=dev' \
  "$BASE/projects" || true)"
if [ -n "$csrf" ] && [ "$code" = "303" ] && curl -fsSL -b "$JAR" "$BASE/projects/smoke" | grep -q 'smoke'; then
  pass "create project"; else fail "create project (got $code)"; fi

if docker exec "$CID" athena backup /data/smoke-backup.db &&
  docker run --rm -v "$TMP/data:/d:ro" alpine:3 test -s /d/smoke-backup.db; then
  pass "backup"; else fail "backup"; fi

if ver="$(docker exec "$CID" athena version)" && echo "$ver" | grep -q smoke; then
  pass "version ($ver)"; else fail "version (${ver:-none})"; fi

if [ "$FAILED" = 0 ]; then echo "ALL CHECKS PASSED"; else echo "SMOKE TEST FAILED"; exit 1; fi
