#!/bin/bash
# Start the target command in the background
"$@" &
TARGET_PID=$!

# Poll only the target PID and its direct/indirect children
while kill -0 $TARGET_PID 2>/dev/null; do
    for pid in $TARGET_PID $(pgrep -P $TARGET_PID 2>/dev/null); do
        for fd in /proc/$pid/fd/*; do
            if [ -L "$fd" ] && readlink "$fd" 2>/dev/null | grep -q "socket:"; then
                # Log exact millisecond of detection
                python3 -c "import time; print(int(time.time()*1000))" > logs/ttd_d1.log
                # Kill child processes and parent wrapper immediately
                pkill -9 -P $TARGET_PID 2>/dev/null
                kill -9 $TARGET_PID 2>/dev/null
                exit 0
            fi
        done
    done
    sleep 0.02
done
