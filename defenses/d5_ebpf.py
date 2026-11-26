#!/usr/bin/env python3
import time, sys, subprocess, os
with open("logs/ttd_d5.log", "w") as f: f.write(str(int(time.time()*1000)))
from bcc import BPF
bpf_text = 'TRACEPOINT_PROBE(syscalls, sys_enter_connect) { bpf_trace_printk("DETECTED\\n"); return 0; }'
b = BPF(text=bpf_text)
subprocess.Popen(sys.argv[1:])
b.trace_print()
