#!/usr/bin/env bash

process_running() {
  local pid="$1"
  local stat
  stat="$(ps -p "$pid" -o stat= 2>/dev/null | tr -d '[:space:]')" || return 1
  [ -n "$stat" ] && [ "${stat#Z}" = "$stat" ]
}

collect_process_tree() {
  local pid="$1"
  local child
  printf '%s\n' "$pid"
  for child in $(pgrep -P "$pid" 2>/dev/null || true); do
    collect_process_tree "$child"
  done
}

signal_processes() {
  local signal="$1"
  shift
  local pid
  for pid in "$@"; do
    kill "-$signal" "$pid" >/dev/null 2>&1 || true
  done
}

process_group_members() {
  local pgid="$1"
  pgrep -g "$pgid" 2>/dev/null || true
}

signal_process_group() {
  local signal="$1"
  local pgid="$2"
  kill "-$signal" "-$pgid" >/dev/null 2>&1 || true
}

cleanup_process_group() {
  local pgid="$1"
  local members
  members="$(process_group_members "$pgid")"
  [ -n "$members" ] || return 0
  signal_process_group TERM "$pgid"
  sleep 1
  members="$(process_group_members "$pgid")"
  if [ -n "$members" ]; then
    signal_process_group KILL "$pgid"
    signal_processes KILL $members
  fi
}

run_bounded() {
  perl -MPOSIX=setsid -e 'setsid() or die "setsid: $!"; exec { $ARGV[0] } @ARGV or die "exec: $!"' "$@" &
  local pid=$!
  local deadline=$(( $(date +%s) + 15 ))
  local status=0

  while process_running "$pid" && [ "$(date +%s)" -lt "$deadline" ]; do
    sleep 1
  done

  if process_running "$pid"; then
    local targets
    targets="$(collect_process_tree "$pid" | sort -u)"
    signal_process_group TERM "$pid"
    signal_processes TERM $targets
    sleep 1
    targets="$(
      {
        printf '%s\n' $targets
        if process_running "$pid"; then
          collect_process_tree "$pid"
        fi
      } | sort -u
    )"
    signal_process_group KILL "$pid"
    signal_processes KILL $targets
  fi

  wait "$pid" || status=$?
  cleanup_process_group "$pid"
  return "$status"
}
