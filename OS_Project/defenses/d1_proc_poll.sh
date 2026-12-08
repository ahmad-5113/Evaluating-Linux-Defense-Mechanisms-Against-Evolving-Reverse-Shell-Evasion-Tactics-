#!/bin/bash
# ============================================================================
# defenses/d1_proc_poll.sh  --  D1: User-space /proc/[pid]/fd socket scanner
#
# Polls every 20 ms and inspects ONLY the PIDs currently listed in
#   /sys/fs/cgroup/system.slice/${UNIT_NAME}/cgroup.procs
# For each such PID it enumerates /proc/<pid>/fd/* symlinks looking for any
# target that begins with "socket:". Strict cgroup correlation guarantees we
# never fire on background Ubuntu apps (Chrome, VS Code, NetworkManager).
#
# CRITICAL TIMING RULE: never write $TTD_LOG at startup. The millisecond epoch
# timestamp is written ONLY at the exact instant a detection fires; immediately
# afterwards the attack's systemd scope is SIGKILLed so Duration_ms reflects
# real containment rather than surviving to the watchdog.
#
# A5/A6/A7 evasion notes:
#   * A5 (memfd_create) completes in ~200 ms -> often gone before a scan tick.
#   * A6 hides its PID via LD_PRELOAD readdir hook -> user-space enumeration
#     of the offending PID is suppressed.
#   * A7 masks getdents64 in-kernel -> same effect.
#   => D1 catches A1-A4 but misses A5/A6/A7.
#
# Usage: d1_proc_poll.sh <UNIT_NAME> <TTD_LOG>
# ============================================================================
set -u
UNIT_NAME="${1:?Usage: d1_proc_poll.sh <UNIT_NAME> <TTD_LOG>}"
TTD_LOG="${2:?Usage: d1_proc_poll.sh <UNIT_NAME> <TTD_LOG>}"
# Resolve the cgroup.procs file for this transient scope unit.
CG_BASE="/sys/fs/cgroup"
# FIX 1: Check both with and without .scope suffix
CANDIDATES=(
"${CG_BASE}/system.slice/${UNIT_NAME}/cgroup.procs"
"${CG_BASE}/system.slice/${UNIT_NAME%.scope}.scope/cgroup.procs"
"${CG_BASE}/${UNIT_NAME}/cgroup.procs"
"${CG_BASE}/user.slice/${UNIT_NAME}/cgroup.procs"
)
PROC_FILE=""
for f in "${CANDIDATES[@]}"; do
if [ -e "$f" ]; then PROC_FILE="$f"; break; fi
done
if [ -z "$PROC_FILE" ]; then
# Unit may appear a moment after launch; wait up to 3 s for it to exist.
for _ in $(seq 1 150); do
for f in "${CANDIDATES[@]}"; do
if [ -e "$f" ]; then PROC_FILE="$f"; break 2; fi
done
sleep 0.02
done
fi
[ -z "$PROC_FILE" ] && exit 3   # no such cgroup -> nothing to monitor

# Load allowed PIDs from cgroup.procs into an associative array for fast lookup
declare -A ALLOWED_PIDS
load_allowed_pids() {
    ALLOWED_PIDS=()
    if [ -r "$PROC_FILE" ]; then
        while read -r pid; do
            [ -n "$pid" ] && ALLOWED_PIDS["$pid"]=1
        done < "$PROC_FILE"
    fi
}

detect_and_kill() {
local pid="$1" fdlink="$2"
local now
now=$(python3 -c 'import time; print(int(time.time()*1000))' 2>/dev/null \
|| date +%s%3N)
echo "$now" > "$TTD_LOG"          # <-- written ONLY at detection instant
# Immediate containment: kill the whole attack scope.
systemctl kill --signal=SIGKILL "$UNIT_NAME" 2>/dev/null || true
kill -9 "$pid" 2>/dev/null || true
exit 0
}

while true; do
# Scope gone? stop quietly.
[ -r "$PROC_FILE" ] || exit 0

# FIX 4: Enumerate /proc using LD_PRELOAD if available to exercise A6 hooks
# FIX: Removed 'local' keyword as we are not in a function
ls_cmd="ls -1 /proc"
if [ -f /tmp/hook.so ]; then
    ls_cmd="LD_PRELOAD=/tmp/hook.so ls -1 /proc"
fi

# Load allowed PIDs
load_allowed_pids

# Use ls /proc to trigger user-space hooks (A6/A7)
# We parse the output of ls to get PIDs
while read -r pid_dir; do
    pid=$(basename "$pid_dir")
    
    # Check if this PID is in our allowed cgroup
    if [ -z "${ALLOWED_PIDS[$pid]+_}" ]; then
        continue
    fi

    [ -d "/proc/$pid/fd" ] || continue
    for fdlink in /proc/"$pid"/fd/*; do
        [ -e "$fdlink" ] || [ -L "$fdlink" ] || continue
        tgt=$(readlink "$fdlink" 2>/dev/null) || continue
        case "$tgt" in
            socket:*) detect_and_kill "$pid" "$fdlink" ;;
        esac
    done
done < <(eval "$ls_cmd" 2>/dev/null | grep '^[0-9]\+$')

sleep 0.02
done