#!/usr/bin/env python3
"""
defenses/d2_ptrace.py  --  D2: Syscall interception via strace (robust impl)
"""
import os
import re
import signal
import subprocess
import sys
import threading
import time

CONNECT_RE = re.compile(rb"connect\(.*AF_INET")
MEMFD_RE = re.compile(rb"memfd_create\(")

def now_ms():
    return int(time.time() * 1000)

def main():
    if len(sys.argv) < 3:
        sys.stderr.write("Usage: d2_ptrace.py <TTD_LOG> <COMMAND...>\n")
        sys.exit(2)
    
    ttd_log = sys.argv[1]
    command = sys.argv[2:]
    
    strace_bin = "strace"
    argv = [strace_bin, "-f", "-qq",
            "-e", "trace=connect,execve,memfd_create",
            "-o", "/dev/stderr"] + command
            
    # FIX: stdout=None to preserve workload throughput output for Group C
    proc = subprocess.Popen(argv,
                            stdout=None,
                            stderr=subprocess.PIPE,
                            preexec_fn=os.setsid)
                            
    detected = {"flag": False}

    def kill_group():
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except Exception:
            pass

    def reader():
        fd = proc.stderr
        for line in iter(fd.readline, b""):
            if CONNECT_RE.search(line) or MEMFD_RE.search(line):
                if not detected["flag"]:
                    detected["flag"] = True
                    with open(ttd_log, "w") as fh:
                        fh.write("%d\n" % now_ms())
                    kill_group()
                    break
        try:
            fd.close()
        except Exception:
            pass

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    
    try:
        proc.wait()
    except KeyboardInterrupt:
        kill_group()
    finally:
        t.join(timeout=1.0)
        if not detected["flag"]:
            kill_group()
            
    sys.exit(0 if detected["flag"] else 1)

if __name__ == "__main__":
    main()