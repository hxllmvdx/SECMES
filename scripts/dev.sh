#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
dir="$PWD/secrets/dev"
if [[ "${1:-}" == status ]]; then
  export TLS_DIR="$dir"
  exec cargo run --quiet --locked -p server -- health
fi
mkdir -p "$dir"
if [[ ! -s "$dir/services.env" ]]; then
  db=$(openssl rand -hex 24)
  mq=$(openssl rand -hex 24)
  printf 'DB_PASSWORD=%s\nMQ_PASSWORD=%s\n' "$db" "$mq" > "$dir/services.env"
fi
unset DB_PASSWORD MQ_PASSWORD
compose=(docker compose --env-file "$dir/services.env" -f compose.yaml)
case "${1:-run}" in
  down) exec "${compose[@]}" down ;;
  run|test|deps) ;;
  *) echo "Usage: $0 [run|test|deps|status|down]" >&2; exit 2 ;;
esac
if ! docker info >/dev/null 2>&1; then
  echo "Docker is unavailable. Start the Docker engine for the current context." >&2
  exit 1
fi
"${compose[@]}" up -d --wait --wait-timeout 120
if [[ ! -s "$dir/server.key" || ! -s "$dir/ca.pem" ]] || ! openssl x509 -in "$dir/server.pem" -checkend 86400 -noout >/dev/null 2>&1; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 -subj '/CN=SECMES dev CA' -addext 'basicConstraints=critical,CA:TRUE' -keyout "$dir/ca.key" -out "$dir/ca.pem"
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj '/CN=localhost' -keyout "$dir/server.key" -out "$dir/server.csr"
  printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n' > "$dir/ext"
  openssl x509 -req -in "$dir/server.csr" -CA "$dir/ca.pem" -CAkey "$dir/ca.key" -CAcreateserial -out "$dir/server.pem" -days 360 -extfile "$dir/ext"
fi
# Only read the two generated hexadecimal passwords, never evaluate the file.
db=$(sed -n 's/^DB_PASSWORD=//p' "$dir/services.env")
mq=$(sed -n 's/^MQ_PASSWORD=//p' "$dir/services.env")
export DATABASE_URL="postgres://secmes:$db@127.0.0.1:${PG_PORT:-55432}/secmes"
export AMQP_URL="amqp://secmes:$mq@127.0.0.1:${MQ_PORT:-55672}/%2f"
export TLS_DIR="$dir"
case "${1:-run}" in
  deps) exit 0 ;;
  test)
    test_db="secmes_test_$(openssl rand -hex 8)"
    "${compose[@]}" exec -T postgres createdb -U secmes "$test_db"
    trap '"${compose[@]}" exec -T postgres dropdb --force -U secmes "$test_db"' EXIT
    export DATABASE_URL="${DATABASE_URL%/*}/$test_db"
    cargo test --locked -p server -- --include-ignored
    cargo test --locked -p desktop --lib -- --include-ignored
    ;;
  run) exec cargo run --locked -p server ;;
esac
