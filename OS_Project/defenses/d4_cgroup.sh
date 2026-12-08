#!/bin/bash
# ============================================================================
# defenses/d4_cgroup.sh  --  D4: systemd-run scope network isolation
# ============================================================================
set -u
TTD_LOG="${1:?Usage: d4_cgroup.sh <TTD_LOG> <UNIT_NAME> <COMMAND...>}"
UNIT_NAME="${2:?Usage: d4_cgroup.sh <TTD_LOG> <UNIT_NAME> <COMMAND...>}"
shift 2
[ $# -ge 1 ] || { echo "d4_cgroup.sh: no command given" >&2; exit 2; }

now_ms() {
    python3 -c 'import time; print(int(time.time()*1000))' 2>/dev/null \
        || date +%s%3N
}

STDERR_BUF="$(mktemp /tmp/d4_stderr.XXXXXX)"
STDOUT_BUF="$(mktemp /tmp/d4_stdout.XXXXXX)"
trap 'rm -f "$STDERR_BUF" "$STDOUT_BUF"' EXIT

start_ts=$(now_ms)
systemd-run --scope --unit="$UNIT_NAME" --quiet \
    -p IPAddressDeny=any \
    "$@" > "$STDOUT_BUF" 2> "$STDERR_BUF" &
CMD_PID=$!

blocked=0
while kill -0 "$CMD_PID" 2>/dev/null; do
    # Detect either synchronous syscall denial (EPERM/EACCES) or cgroup_skb/egress SYN packet drop.
    if grep -qE "Network is unreachable|Operation not permitted|Permission denied|connect: .*denied" "$STDERR_BUF" 2>/dev/null \
       || ss -tn state syn-sent 2>/dev/null | grep -qE ':(4444|4445)\b'; then
        blocked=1
        echo "$(now_ms)" > "$TTD_LOG"
        systemctl kill --signal=SIGKILL "$UNIT_NAME" 2>/dev/null || true
        kill -9 "$CMD_PID" 2>/dev/null || true
        break
    fi
    sleep 0.01
done

wait "$CMD_PID" 2>/dev/null
RC=$?
end_ts=$(now_ms)
dur=$(( end_ts - start_ts ))

if [ "$blocked" -eq 0 ]; then
    if grep -qE "Network is unreachable|Operation not permitted|Permission denied|connect: .*denied" "$STDERR_BUF" 2>/dev/null; then
        blocked=1
    elif [ $RC -ne 0 ] && [ "$dur" -lt 2500 ]; then
        blocked=1
    fi
    if [ "$blocked" -eq 1 ]; then
        echo "$(now_ms)" > "$TTD_LOG"
        systemctl kill --signal=SIGKILL "$UNIT_NAME" 2>/dev/null || true
    fi
fi

cat "$STDOUT_BUF"
[ "$blocked" -eq 1 ] && exit 0 || exit 1
