#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION="${VERSION:-0.1.2}"
SO_SRC="${ROOT_DIR}/dist/cpa-codex-reauth-v${VERSION}.so"
PLUGIN_DIR="/opt/cpa/plugins"
SO_DST_DIR="${PLUGIN_DIR}/linux/arm64"
TOKEN_FILE="${PLUGIN_DIR}/cpa-codex-reauth.token"

if [[ ! -f "${SO_SRC}" ]]; then
  echo "Missing ${SO_SRC}. Run ./build.sh first." >&2
  exit 1
fi

echo "==> Ensuring shared worker token at ${TOKEN_FILE}..."
if ! sudo -n test -s "${TOKEN_FILE}"; then
  python3 -c 'import secrets; print(secrets.token_hex(32))' | sudo -n tee "${TOKEN_FILE}" >/dev/null
fi
sudo -n chown 10001:10001 "${TOKEN_FILE}"
sudo -n chmod 600 "${TOKEN_FILE}"

echo "==> Installing plugin binary to ${SO_DST_DIR}/..."
sudo -n mkdir -p "${SO_DST_DIR}"
sudo -n install -m 0755 -o root -g root "${SO_SRC}" "${SO_DST_DIR}/cpa-codex-reauth-v${VERSION}.so"

echo "==> Starting / recreating cpa-reauth-worker container..."
docker rm -f cpa-reauth-worker >/dev/null 2>&1 || true
docker run -d \
  --name cpa-reauth-worker \
  --restart unless-stopped \
  --network host \
  --log-driver json-file \
  --log-opt max-size=20m \
  --log-opt max-file=3 \
  -e TZ=Asia/Shanghai \
  -e WORKER_HOST=127.0.0.1 \
  -e WORKER_PORT=18319 \
  -e WORKER_TOKEN_FILE=/run/secrets/worker.token \
  -e REAUTH_PROXY=http://127.0.0.1:17890 \
  -v "${TOKEN_FILE}:/run/secrets/worker.token:ro" \
  "cpa-reauth-worker:${VERSION}"

echo "==> Waiting for worker health on 127.0.0.1:18319..."
TOKEN="$(sudo -n cat "${TOKEN_FILE}")"
for i in $(seq 1 20); do
  if curl -fsS -H "X-Worker-Token: ${TOKEN}" http://127.0.0.1:18319/health >/dev/null 2>&1; then
    echo "Worker healthy."
    break
  fi
  sleep 0.5
done
curl -fsS -H "X-Worker-Token: ${TOKEN}" http://127.0.0.1:18319/health
echo
