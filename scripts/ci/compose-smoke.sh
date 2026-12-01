#!/usr/bin/env bash
# Builds the images, starts the whole Compose stack and checks it end to end.
# Needs Docker with Compose v2, openssl and python3. Destroys the stack's volumes on exit,
# so it refuses to run where a deploy/env/.env already exists.
set -euo pipefail

cd "$(dirname "$0")/../../deploy"
env_file=env/.env
if [ -e "$env_file" ]; then
  echo "refusing to run: deploy/$env_file exists (this script deletes volumes)" >&2
  exit 1
fi

compose() { docker compose --env-file "$env_file" "$@"; }
cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    compose ps -a || true
    compose logs --no-color --tail 200 || true
  fi
  compose down --volumes --remove-orphans || true
  rm -f "$env_file"
  exit "$status"
}
trap cleanup EXIT

app_password=$(openssl rand -hex 24)
cat > "$env_file" <<EOF
HARBOR_DOMAIN=localhost
HARBOR_RELAY_DOMAIN=relay.localhost
HARBOR_PUBLIC_URL=https://localhost
POSTGRES_PASSWORD=$(openssl rand -hex 24)
HARBOR_DB_OWNER_PASSWORD=$(openssl rand -hex 24)
HARBOR_DB_APP_PASSWORD=$app_password
EOF

compose config --quiet
compose build

relay_key=$(compose run --rm -T --no-deps control gen-keys \
  | sed -n 's/^relay  *kid=\([^ ]*\) public=\([0-9a-f]*\).*/\1:\2/p')
[ -n "$relay_key" ] || { echo "gen-keys printed no relay key" >&2; exit 1; }
echo "HARBOR_RELAY_TOKEN_PUBKEYS=$relay_key" >> "$env_file"

compose up --detach --wait

migrate_exit=$(docker inspect --format '{{.State.ExitCode}}' "$(compose ps -a -q migrate)")
[ "$migrate_exit" = 0 ] || { echo "migrate exited with $migrate_exit" >&2; exit 1; }
echo "ok   migrations applied"

invite=$(compose run --rm -T --no-deps control bootstrap-admin --email admin@smoke.test \
  | grep -A1 '^one-time invite token' | tail -n1 | tr -d '\r')
HARBOR_SMOKE_INVITE=$invite python3 ../scripts/ci/smoke_checks.py \
  --base https://localhost --stun 127.0.0.1:3478 --insecure

app_psql() {
  compose exec -T -e PGPASSWORD="$app_password" postgres \
    psql -h 127.0.0.1 -U harbor_app -d harbor -v ON_ERROR_STOP=1 -tAc "$1"
}
rows=$(app_psql "SELECT count(*) FROM audit_log")
[ "$rows" -gt 0 ] || { echo "no audit rows were written" >&2; exit 1; }
for statement in \
  "UPDATE audit_log SET action = 'x'" \
  "DELETE FROM audit_log" \
  "TRUNCATE audit_log" \
  "DELETE FROM security_events" \
  "ALTER TABLE audit_log DISABLE TRIGGER ALL"; do
  if output=$(app_psql "$statement" 2>&1); then
    echo "FAIL the application role was allowed to run: $statement" >&2
    exit 1
  fi
  echo "$output" | grep -qE 'permission denied|must be owner' \
    || { echo "FAIL unexpected error for '$statement': $output" >&2; exit 1; }
done
echo "ok   application role cannot alter history"

# Migrations must be repeatable against an existing database, and the server restartable.
compose run --rm -T --no-deps migrate
compose restart control
python3 - <<'EOF'
import sys
sys.path.insert(0, "../scripts/ci")
from smoke_checks import wait_healthy
wait_healthy("https://localhost", True)
print("ok   healthy after re-running migrations")
EOF

running=$(compose ps --status running --services | sort | tr '\n' ' ')
[ "$running" = "caddy control postgres relay " ] || { echo "unexpected running services: $running" >&2; exit 1; }
echo "ok   all services running"
