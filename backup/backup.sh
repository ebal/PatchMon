#!/bin/bash
# backup.sh - daily PatchMon database backup, run by the compose "backup" service.
#
#   backup.sh run     one backup now
#   backup.sh loop    back up now if the newest good backup is stale, then
#                     every day at BACKUP_TIME (the container command)
#   backup.sh check   exit 0 if the newest good backup is younger than MAX_AGE
#                     (the container healthcheck)
#
# Layout under /backups:
#   patchmon_db-YYYYmmdd-HHMMSS.dump   pg_dump -Fc of the database
#   globals-YYYYmmdd-HHMMSS.sql        roles (pg_dumpall --globals-only)
#   state                              epoch, tables and bytes of the newest good backup
#
# Connection settings come from the standard libpq variables PGHOST, PGUSER,
# PGPASSWORD and PGDATABASE.

set -euo pipefail

readonly BACKUPS=/backups
readonly STATE=$BACKUPS/state
readonly BACKUP_TIME=${BACKUP_TIME:-03:30}
readonly KEEP_DAYS=${KEEP_DAYS:-14}
readonly MAX_AGE=${MAX_AGE:-93600}   # 26 hours: one missed day turns unhealthy

readonly E_USAGE=64
readonly E_CONFIG=78
readonly E_DUMP=70
readonly E_VERIFY=65
readonly E_STALE=75

log() {
  printf '%s %s\n' "$(date +%FT%T%z)" "$*"
}

fail() {  # fail exit_code message
  log "FAILED: $2"
  exit "$1"
}

check_config() {
  local var
  for var in PGHOST PGUSER PGPASSWORD PGDATABASE; do
    [ -n "${!var:-}" ] || fail "$E_CONFIG" "$var is not set"
  done
  if [ ! -d "$BACKUPS" ] || [ ! -w "$BACKUPS" ]; then
    fail "$E_CONFIG" "$BACKUPS is not a writable directory"
  fi
  [[ $BACKUP_TIME =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] || fail "$E_CONFIG" "BACKUP_TIME must be HH:MM, got '$BACKUP_TIME'"
  [[ $KEEP_DAYS =~ ^[1-9][0-9]*$ ]] || fail "$E_CONFIG" "KEEP_DAYS must be a positive number, got '$KEEP_DAYS'"
}

# Runs in a subshell: a failure (exit) ends this backup, not the loop,
# and the EXIT trap always removes the partial files.
run_backup() (
  local stamp dump globals live_tables dump_tables bytes
  stamp=$(date +%Y%m%d-%H%M%S)
  dump=$BACKUPS/patchmon_db-$stamp.dump
  globals=$BACKUPS/globals-$stamp.sql
  # shellcheck disable=SC2064  # expand the names now, on purpose
  trap "rm -f -- '$dump.tmp' '$globals.tmp'" EXIT

  log "dumping $PGDATABASE from $PGHOST"
  pg_dump -Fc >"$dump.tmp" || fail "$E_DUMP" "pg_dump failed"
  pg_dumpall --globals-only >"$globals.tmp" || fail "$E_DUMP" "pg_dumpall --globals-only failed"

  # The dump must be readable and hold data for every table in the live database.
  live_tables=$(psql -XAtc "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'") || \
    fail "$E_VERIFY" "cannot count tables in the live database"
  dump_tables=$(pg_restore -l "$dump.tmp" | grep -c ' TABLE DATA public ' || true)
  [ "$live_tables" -gt 0 ] || fail "$E_VERIFY" "the live database has no tables"
  [ "$dump_tables" -eq "$live_tables" ] || \
    fail "$E_VERIFY" "dump has data for $dump_tables tables, the database has $live_tables"
  grep -q '^CREATE ROLE' "$globals.tmp" || fail "$E_VERIFY" "globals dump has no roles"

  chmod 0600 "$dump.tmp" "$globals.tmp"
  mv -- "$dump.tmp" "$dump"
  mv -- "$globals.tmp" "$globals"
  bytes=$(wc -c <"$dump")
  printf '%s %s %s\n' "$(date +%s)" "$dump_tables" "$bytes" >"$STATE.tmp"
  mv -- "$STATE.tmp" "$STATE"

  find "$BACKUPS" -maxdepth 1 -type f \
    \( -name 'patchmon_db-*.dump' -o -name 'globals-*.sql' \) \
    -mtime "+$KEEP_DAYS" -delete
  log "ok: ${dump##*/}, $dump_tables tables, $bytes bytes"
)

backup_age() {  # prints seconds since the newest good backup (large if none)
  local last
  last=$(awk '{print $1}' "$STATE" 2>/dev/null || true)
  echo $(($(date +%s) - ${last:-0}))
}

check_fresh() {
  local age
  age=$(backup_age)
  if [ "$age" -gt "$MAX_AGE" ]; then
    echo "newest good backup is older than ${MAX_AGE}s"
    exit "$E_STALE"
  fi
  echo "newest good backup is ${age}s old"
}

seconds_until_backup_time() {
  local now target
  now=$(date +%s)
  target=$(date -d "$BACKUP_TIME" +%s)
  [ "$target" -gt "$now" ] || target=$((target + 86400))
  echo $((target - now))
}

# A separate process keeps set -e in force; "run_backup || true" would turn it
# off inside the function. A failed backup is logged and the loop goes on; the
# healthcheck turns unhealthy once no good backup is younger than MAX_AGE.
run_once() {
  "$0" run || log "backup failed with exit code $?"
}

loop() {
  local wait_s
  # docker stop sends SIGTERM; leave at once instead of waiting out the sleep.
  trap 'log "stopping"; exit 0' TERM INT
  log "scheduled daily at $BACKUP_TIME ($(date +%Z)), keeping $KEEP_DAYS days"
  if [ "$(backup_age)" -gt 86400 ]; then
    run_once
  fi
  while true; do
    wait_s=$(seconds_until_backup_time)
    log "next backup in ${wait_s}s"
    sleep "$wait_s" &
    wait $!
    run_once
  done
}

main() {
  umask 077
  case "${1:-}" in
    run) check_config; run_backup ;;
    loop) check_config; loop ;;
    check) check_fresh ;;
    *) echo "usage: $0 run|loop|check" >&2; exit "$E_USAGE" ;;
  esac
}

main "$@"
