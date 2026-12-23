#!/usr/bin/env bash
# Start the local stack and one desktop. Reuse an already running server.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
if [[ ! -x desktop/node_modules/.bin/vite || ! -d desktop/node_modules/lucide-react || desktop/package-lock.json -nt desktop/node_modules/.package-lock.json ]]; then
  npm --prefix desktop ci
fi
npm --prefix desktop run build
cargo build --locked -p desktop --features tauri/custom-protocol
bin="${CARGO_TARGET_DIR:-target}/debug"
if [[ "${1:-}" != --client-only ]]; then
  ./scripts/dev.sh deps
  cargo build --locked -p server
  export TLS_DIR="$PWD/secrets/dev"
  healthy() { "$bin/server" health >/dev/null 2>&1; }
  if ! healthy; then
    ./scripts/dev.sh run &
    pid=$!
    cleanup() {
      kill -TERM "$pid" 2>/dev/null || true
      wait "$pid" || true
    }
    trap cleanup EXIT
    for _ in {1..100}; do
      if healthy; then break; fi
      kill -0 "$pid" || exit 1
      sleep 0.3
    done
    healthy || { echo "SECMES server unavailable" >&2; exit 1; }
  fi
fi
"$bin/desktop"
