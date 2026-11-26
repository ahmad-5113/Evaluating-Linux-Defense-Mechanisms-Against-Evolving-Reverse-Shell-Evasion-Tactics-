#!/usr/bin/env python3
import sys
import time
import os
import signal
import ctypes
import subprocess
from bcc import BPF

bpf_text = """
BPF_PERF_OUTPUT(events);

struct event_t {
    u32 pid;
    u64 ts;
};

int trace_connect(struct pt_regs *ctx) {
    struct event_t data = {};
    data.pid = bpf_get_current_pid_tgid() >> 32;
    data.ts = bpf_ktime_get_ns();
    events.perf_submit(ctx, &data, sizeof(data));
    return 0;
}
"""

class Event(ctypes.Structure):
    _fields_ = [("pid", ctypes.c_uint32), ("ts", ctypes.c_uint64)]

child_proc = None
target_pgid = None

def handle_event(cpu, data, size):
    global child_proc, target_pgid
    if child_proc is None or target_pgid is None:
        return
    event = ctypes.cast(data, ctypes.POINTER(Event)).contents
    try:
        if os.getpgid(event.pid) != target_pgid:
            return
    except ProcessLookupError:
        return

    # Log the exact millisecond of detection
    timestamp_ms = int(time.time() * 1000)
    with open("logs/ttd_d5.log", "w") as f:
        f.write(str(timestamp_ms))
    # Kill the attack process immediately
    if child_proc.poll() is None:
        os.killpg(target_pgid, signal.SIGKILL)
    sys.exit(0)

# Load BPF program and attach to the connect syscall tracepoint
b = BPF(text=bpf_text)
b.attach_tracepoint(tp="syscalls:sys_enter_connect", fn_name="trace_connect")
b["events"].open_perf_buffer(handle_event)

# Start the attack command passed as arguments
child_proc = subprocess.Popen(sys.argv[1:], preexec_fn=os.setsid)
target_pgid = os.getpgid(child_proc.pid)

start_time = time.time()
# Wait for detection or timeout
while child_proc.poll() is None:
    try:
        b.perf_buffer_poll(timeout=100)
    except KeyboardInterrupt:
        sys.exit(1)
    # Hard timeout of 3 seconds to match the other defenses
    if time.time() - start_time > 3:
        if child_proc.poll() is None:
            os.killpg(target_pgid, signal.SIGKILL)
        sys.exit(0)
