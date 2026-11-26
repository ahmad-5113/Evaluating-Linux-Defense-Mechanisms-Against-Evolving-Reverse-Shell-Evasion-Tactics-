#!/bin/bash
while true; do
for fd in /proc/[0-9]*/fd/*; do
if [ -L "$fd" ] && readlink "$fd" 2>/dev/null | grep -q "socket:"; then
python3 -c "import time; print(int(time.time()*1000))" > logs/ttd_d1.log; break 2
fi
done
sleep 0.05
done
