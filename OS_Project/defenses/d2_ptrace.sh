#!/bin/bash
# Trace only 'connect' syscalls. If 'connect(' is seen, log the TTD immediately.
# When grep finds the match and exits, strace gets a SIGPIPE and stops the attack.
strace -f -e trace=connect "$@" 2>&1 | grep -m 1 -q "connect(" && \
    python3 -c "import time; print(int(time.time()*1000))" > logs/ttd_d2.log
