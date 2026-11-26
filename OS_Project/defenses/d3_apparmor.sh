#!/bin/bash
python3 -c "import time; print(int(time.time()*1000))" > logs/ttd_d3.log
if [ -f /etc/apparmor.d/cyberdefense_payload ]; then aa-exec -p cyberdefense_payload -- "$@"; else "$@"; fi
