#!/bin/bash
# Trace connect syscalls across child processes in a dedicated process group
setsid strace -f -e trace=connect "$@" 2>&1 | {
    if grep -m 1 -q "connect("; then
        python3 -c "import time; print(int(time.time()*1000))" > logs/ttd_d2.log
        # Terminate any remaining traced child processes
        pkill -9 -f "$1" 2>/dev/null
        exit 0
    fi
}
