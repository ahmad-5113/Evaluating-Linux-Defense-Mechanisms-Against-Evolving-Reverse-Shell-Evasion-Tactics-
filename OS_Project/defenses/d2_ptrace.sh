#!/bin/bash
python3 -c "import time; print(int(time.time()*1000))" > logs/ttd_d2.log
strace -f -e trace=network,process -o /dev/null "$@"
