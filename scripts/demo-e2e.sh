#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Сквозной прогон контура: enrollment -> инвентаризация -> PostgreSQL ->
# подписанное задание -> исполнение агентом -> результаты в БД.
#
# Требования: собранный проект (build/), доступная БД PostgreSQL.
#   createdb contour                      # один раз
#   DSN=postgresql://contour@127.0.0.1:5432/contour scripts/demo-e2e.sh
#
# Переменные: DSN, WORK, BUILD, PGBIN, PSQL_BIN, OSCAP_FIXTURE.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="${BUILD:-$ROOT/build}"
WORK="${WORK:-/tmp/contour-demo}"
DSN="${DSN:-postgresql://contour@127.0.0.1:55432/contour}"
OSCAP_FIXTURE="${OSCAP_FIXTURE:-$ROOT/tests/fixtures/arf_sample.xml}"

AGENT="$BUILD/contour-agent"
SERVER="$BUILD/contour-server"
KEYGEN="$BUILD/contour-keygen"
for bin in "$AGENT" "$SERVER" "$KEYGEN"; do
    [ -x "$bin" ] || { echo "нет $bin — соберите проект: cmake --build build -j"; exit 1; }
done

SPOOL="$WORK/spool"
STATE="$WORK/state"
HOST_ID="${HOST_ID:-demo-host-1}"
step() { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }

rm -rf "$WORK"
mkdir -p "$SPOOL" "$STATE"

step "1. Схема БД"
"$SERVER" migrate --dsn "$DSN" --schema "$ROOT/sql/001_init.sql"

step "2. Ключ подписи заданий (в продукте — HSM/Vault)"
"$KEYGEN" --private "$WORK/signing.key" --public "$WORK/signing.pub" | head -2
PUB="$(head -1 "$WORK/signing.pub")"

step "3. Enrollment по одноразовому токену"
"$SERVER" enroll --spool "$SPOOL" --host "$HOST_ID" --token enroll-1 \
    --pubkey "$PUB" --key-id demo-key
"$AGENT" enroll --spool "$SPOOL" --state "$STATE" --token enroll-1

step "4. Инвентаризация (аналог GLPI) -> спул -> PostgreSQL"
"$AGENT" inventory --state "$STATE" --spool "$SPOOL" --push
"$SERVER" ingest --dsn "$DSN" --spool "$SPOOL"

step "5. Задание collect_inventory, подписанное сервером (seq 1)"
"$SERVER" issue-job --dsn "$DSN" --spool "$SPOOL" --host "$HOST_ID" \
    --action collect_inventory --seq 1 --key-file "$WORK/signing.key" \
    --key-id demo-key --plan CHG-0001 | tail -4
"$AGENT" run-once --state "$STATE" --spool "$SPOOL"
"$SERVER" ingest --dsn "$DSN" --spool "$SPOOL"

step "6. Задание run_oscap (seq 2)"
"$SERVER" issue-job --dsn "$DSN" --spool "$SPOOL" --host "$HOST_ID" \
    --action run_oscap --seq 2 --key-file "$WORK/signing.key" \
    --key-id demo-key --plan CHG-0002 >/dev/null
"$AGENT" run-once --state "$STATE" --spool "$SPOOL" \
    --stub-oscap "$OSCAP_FIXTURE" --profile xccdf_org.ssgproject.content_profile_standard
"$SERVER" ingest --dsn "$DSN" --spool "$SPOOL"

step "7. Сводка по парку"
"$SERVER" summary --dsn "$DSN"
"$SERVER" hosts --dsn "$DSN"

step "8. Негативные проверки модели доверия"
"$SERVER" issue-job --dsn "$DSN" --spool "$SPOOL" --host "$HOST_ID" \
    --action collect_inventory --seq 3 --key-file "$WORK/signing.key" \
    --key-id demo-key --plan CHG-0003 >/dev/null
JOB="$(ls "$SPOOL"/jobs/"$HOST_ID"/*.json 2>/dev/null | head -1 || true)"
if [ -n "$JOB" ]; then
    "$AGENT" verify-job --state "$STATE" --job "$JOB"
    python3 - "$JOB" "$WORK/tampered.json" <<'PY'
import json, sys
job = json.load(open(sys.argv[1]))
job["params"]["packages"] = [{"name": "evil"}]
json.dump(job, open(sys.argv[2], "w"))
PY
    if "$AGENT" verify-job --state "$STATE" --job "$WORK/tampered.json"; then
        echo "ОШИБКА: подделанное задание принято"; exit 1
    else
        echo "  подделанное задание отклонено (ожидаемо)"
    fi
fi

step "9. Целостность журнала агента"
"$AGENT" status --state "$STATE"

printf '\n\033[1mГотово.\033[0m Данные: %s\n' "$WORK"
