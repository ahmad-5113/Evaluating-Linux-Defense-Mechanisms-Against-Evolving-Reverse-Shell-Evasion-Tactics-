#!/bin/bash
# ============================================================================
# defenses/d3_apparmor.sh  --  D3: Mandatory Access Control via AppArmor
# ============================================================================
set -u
TTD_LOG="${1:?Usage: d3_apparmor.sh <TTD_LOG> <COMMAND...>}"
shift
[ $# -ge 1 ] || { echo "d3_apparmor.sh: no command given" >&2; exit 2; }

PROFILE="cyberdefense_payload"
now_ms() {
python3 -c 'import time; print(int(time.time()*1000))' 2>/dev/null \
|| date +%s%3N
}

AUDIT_SRC=""
if command -v ausearch >/dev/null 2>&1 && [ -r /var/log/audit/audit.log ]; then
    AUDIT_SRC="/var/log/audit/audit.log"
elif [ -r /var/log/kern.log ]; then
    AUDIT_SRC="/var/log/kern.log"
elif [ -r /var/log/syslog ]; then
    AUDIT_SRC="/var/log/syslog"
fi

BLOCKED_LOG="$(mktemp /tmp/d3_block.XXXXXX)"
: > "$BLOCKED_LOG"

(
if [ -n "$AUDIT_SRC" ]; then
    timeout 8 tail -n 0 -F "$AUDIT_SRC" 2>/dev/null | \
    grep --line-buffered -E "apparmor=\"DENIED\".*profile=\"$PROFILE\"" \
    >> "$BLOCKED_LOG"
fi
) &
WATCH_PID=$!
cleanup() { kill "$WATCH_PID" 2>/dev/null || true; rm -f "$BLOCKED_LOG"; }
trap cleanup EXIT INT TERM

AA_EXEC="$(command -v aa-exec || echo /usr/bin/aa-exec)"

# FIX: Changed > /dev/null 2>&1 to 2>/dev/null to preserve stdout for Group C
"$AA_EXEC" -p "$PROFILE" -- "$@" 2>/dev/null
RC=$?

sleep 0.05
blocked=0
if [ -s "$BLOCKED_LOG" ]; then
    blocked=1
fi
if [ $RC -ne 0 ]; then
    blocked=1
fi

if [ "$blocked" -eq 1 ]; then
    echo "$(now_ms)" > "$TTD_LOG"
    exit 0
fi
exit 1