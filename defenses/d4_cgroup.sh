#!/bin/bash
python3 -c "import time; print(int(time.time()*1000))" > logs/ttd_d4.log
systemd-run --scope -p IPAddressDeny=any -p IPAddressAllow=localhost "$@"
