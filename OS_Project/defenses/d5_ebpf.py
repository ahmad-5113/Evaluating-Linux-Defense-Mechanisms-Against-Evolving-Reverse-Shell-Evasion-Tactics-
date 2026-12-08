#!/usr/bin/env python3
"""
defenses/d5_ebpf.py  --  D5: Kernel BCC/eBPF tracepoint monitor
Uses BCC with a dedicated BPF_PERF_OUTPUT("events") ring buffer (NOT
bpf_trace_printk, so the A7 eBPF evasion cannot suppress it). Attaches two
kernel tracepoints:
1. TRACEPOINT_PROBE(syscalls, sys_enter_connect)
2. TRACEPOINT_PROBE(syscalls, sys_enter_bpf)
Inside both probes we read bpf_get_current_cgroup_id() and DROP any event whose
cgroup does not equal TARGET_CGID -> strict correlation guarantees we never
fire on background Ubuntu apps (Chrome, VS Code, NetworkManager). Matching
events are submitted to events.perf_submit().
In user space the perf callback, at the EXACT detection instant:
* writes the millisecond epoch timestamp to TTD_LOG (never at startup),
* runs `systemctl kill -s SIGKILL <UNIT_NAME>` for immediate containment,
* calls b.cleanup() and exits cleanly.
Because it observes connect() AND the bpf() syscall itself in kernel space,
D5 detects every attack including A6 (LD_PRELOAD) and A7 (eBPF /proc masking).
Usage: d5_ebpf.py <UNIT_NAME> <TTD_LOG>
   OR: d5_ebpf.py <CGROUP_ID> <UNIT_NAME> <TTD_LOG>  (legacy)
"""
import ctypes
import os
import subprocess
import sys
import time

BPF_SRC = r"""
#include <uapi/linux/ptrace.h>
struct event_t {
    u64 cgroup_id;
    u32 pid;
    u32 syscall;   // 1 = connect, 2 = bpf
};
BPF_PERF_OUTPUT(events);
BPF_ARRAY(target_cgid, u64, 1);

TRACEPOINT_PROBE(syscalls, sys_enter_connect) {
    u64 cgid = bpf_get_current_cgroup_id();
    int key = 0;
    u64 *target = target_cgid.lookup(&key);
    if (!target || *target == 0 || cgid != *target) return 0;

    struct event_t e = {};
    e.cgroup_id = cgid;
    e.pid = (u32)(bpf_get_current_pid_tgid() >> 32);
    e.syscall = 1;
    events.perf_submit(args, &e, sizeof(e));
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_bpf) {
    u64 cgid = bpf_get_current_cgroup_id();
    int key = 0;
    u64 *target = target_cgid.lookup(&key);
    if (!target || *target == 0 || cgid != *target) return 0;

    struct event_t e = {};
    e.cgroup_id = cgid;
    e.pid = (u32)(bpf_get_current_pid_tgid() >> 32);
    e.syscall = 2;
    events.perf_submit(args, &e, sizeof(e));
    return 0;
}
"""


def now_ms():
    return int(time.time() * 1000)


def get_cgroup_id_for_unit(unit_name):
    """Resolve cgroup inode for a systemd unit."""
    cg_base = "/sys/fs/cgroup"
    base_name = unit_name[:-6] if unit_name.endswith(".scope") else unit_name

    candidates = [
        os.path.join(cg_base, "system.slice", unit_name),
        os.path.join(cg_base, "system.slice", base_name + ".scope"),
        os.path.join(cg_base, unit_name),
        os.path.join(cg_base, "user.slice", unit_name),
    ]
    for path in candidates:
        if os.path.isdir(path):
            try:
                return os.stat(path).st_ino
            except Exception:
                pass
    return None


def main():
    if len(sys.argv) < 3:
        sys.stderr.write("Usage: d5_ebpf.py <UNIT_NAME> <TTD_LOG>\n")
        sys.exit(2)

    if len(sys.argv) == 4:
        initial_cgroup_id = int(sys.argv[1])
        unit_name = sys.argv[2]
        ttd_log = sys.argv[3]
    else:
        initial_cgroup_id = None
        unit_name = sys.argv[1]
        ttd_log = sys.argv[2]

    try:
        from bcc import BPF  # type: ignore
    except Exception as e:
        sys.stderr.write("[d5] BCC unavailable: %s\n" % e)
        sys.exit(3)

    try:
        b = BPF(text=BPF_SRC)
    except Exception as e:
        sys.stderr.write("[d5] failed to load BPF program: %s\n" % e)
        sys.exit(3)

    target_map = b["target_cgid"]
    if initial_cgroup_id is not None:
        target_map[ctypes.c_int(0)] = ctypes.c_uint64(initial_cgroup_id)
    else:
        target_map[ctypes.c_int(0)] = ctypes.c_uint64(0)

    detected = {"done": False}

    def kill_unit():
        subprocess.run(
            ["systemctl", "kill", "-s", "SIGKILL", unit_name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            ["systemctl", "kill", "--signal=SIGKILL", unit_name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def on_event(cpu, data, size):
        if detected["done"]:
            return
        detected["done"] = True
        with open(ttd_log, "w") as fh:
            fh.write("%d\n" % now_ms())
        kill_unit()
        try:
            b.cleanup()
        except Exception:
            pass
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(0)

    b["events"].open_perf_buffer(on_event)

    if ttd_log != "/dev/null":
        try:
            with open(ttd_log + ".ready", "w") as f:
                pass
        except Exception:
            pass

    deadline = time.time() + 8.0
    while time.time() < deadline and not detected["done"]:
        if initial_cgroup_id is None:
            cid = get_cgroup_id_for_unit(unit_name)
            if cid is not None:
                target_map[ctypes.c_int(0)] = ctypes.c_uint64(cid)
                initial_cgroup_id = cid

        b.perf_buffer_poll(timeout=2)

    try:
        b.cleanup()
    except Exception:
        pass
    sys.exit(1)


if __name__ == "__main__":
    main()