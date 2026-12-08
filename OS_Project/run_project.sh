#!/bin/bash
# ============================================================================
# run_project.sh  --  Master orchestrator (Ubuntu DEFENDER / System-Under-Test)
# ============================================================================
set -u
ATTACKER_IP="${1:?Usage: sudo bash run_project.sh <ATTACKER_IP>}"
N=5
WATCHDOG_SEC=3
CGROUP_BASE="/sys/fs/cgroup"
HERE="$(cd "$(dirname "$0")" && pwd)"
LOGS="${HERE}/logs"
mkdir -p "$LOGS"
RAW_CSV="${LOGS}/results_raw.csv"
AVG_CSV="${LOGS}/results_averaged.csv"
SYSINFO="${LOGS}/system_info.txt"
export ATTACKER_IP WATCHDOG_SEC N HERE LOGS

CSV_HEADER="Group,Run,Workload,Defense,Attack,PwnedOK,Detected,TTD_ms,Duration_ms,CPU_Util_pct,Peak_Ram_KB,Peak_Ram_MB,Cycles,Instructions,Throughput"
echo "$CSV_HEADER" > "$RAW_CSV"

{
echo "===== system_info captured $(date -Is) ====="
echo "--- lsb_release -a ---";       lsb_release -a 2>/dev/null || true
echo "--- uname -r ---";             uname -r 2>/dev/null || true
echo "--- cgroup version ---";       stat -fc %T "$CGROUP_BASE" 2>/dev/null || true
echo "--- lscpu ---";                lscpu 2>/dev/null || cat /proc/cpuinfo | head -40
echo "--- free -h ---";              free -h 2>/dev/null || true
} > "$SYSINFO" 2>&1

now_ms() {
    python3 -c 'import time; print(int(time.time()*1000))' 2>/dev/null \
        || date +%s%3N
}
log() { echo "[run_project] $*" >&2; }

declare -a MONITOR_PIDS=()
cleanup() {
    log "Cleanup trap firing..."
    apparmor_parser -R /etc/apparmor.d/cyberdefense_payload 2>/dev/null || true
    rm -f /etc/apparmor.d/cyberdefense_payload
    for pid in "${MONITOR_PIDS[@]:-}"; do
        [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
    done
    pkill -f 'd1_proc_poll.sh' 2>/dev/null || true
    pkill -f 'd5_ebpf.py'       2>/dev/null || true
    rm -f /tmp/f /tmp/hook.so /tmp/bench_cgroup.id 2>/dev/null || true
}
trap cleanup EXIT INT TERM

write_apparmor_profile() {
    cat > /etc/apparmor.d/cyberdefense_payload <<'APPARMOR'
#include <tunables/global>
profile cyberdefense_payload flags=(attach_disconnected,mediate_deleted) {
#include <abstractions/base>
/bin/**                 ixr,
/usr/bin/**             ixr,
/usr/sbin/**            ixr,
/sbin/**                ixr,
/lib/**                 mr,
/usr/lib/**             mr,
/etc/**                 r,
/proc/self/fd           r,
/proc/self/fd/**        rwix,
/proc/sys/**            r,
/dev/tcp/**             rw,
/dev/shm/**             rw,
/tmp/**                 rw,
owner @{PROC}/@{pid}/**  rw,
owner @{PROC}/@{pid}/task/@{tid}/** rw,
deny network inet stream,
deny network inet dgram,
deny network inet6 stream,
deny network inet6 dgram,
}
APPARMOR
    if command -v apparmor_parser >/dev/null 2>&1; then
        apparmor_parser -r /etc/apparmor.d/cyberdefense_payload 2>/dev/null \
            && log "AppArmor profile loaded." \
            || log "WARNING: could not load AppArmor profile (D3 may be degraded)."
    else
        log "WARNING: apparmor_parser not installed; D3 will rely on aa-exec absence."
    fi
}
write_apparmor_profile

read_ttd() {
    local f="$1"
    if [ -s "$f" ]; then head -n1 "$f" | tr -dc '0-9'; else echo ""; fi
}

attack_cmd() {
    local atk="$1"
    case "$atk" in
        A1) echo "bash '${HERE}/attacks/a1_dup2.sh' ${ATTACKER_IP}" ;;
        A2) echo "bash '${HERE}/attacks/a2_pipe.sh' ${ATTACKER_IP}" ;;
        A3) echo "python3 '${HERE}/attacks/a3_pty.py' ${ATTACKER_IP}" ;;
        A4) echo "bash '${HERE}/attacks/a4_tls.sh' ${ATTACKER_IP}" ;;
        A5) echo "python3 '${HERE}/attacks/a5_memfd.py' ${ATTACKER_IP}" ;;
        A6) echo "bash '${HERE}/attacks/a6_preload.sh' ${ATTACKER_IP}" ;;
        A7) echo "python3 '${HERE}/attacks/a7_ebpf_evade.py' ${ATTACKER_IP}" ;;
        *) echo "" ;;
    esac
}

launch_attack_in_scope() {
    local unit="$1" cmd="$2"
    local start end
    start=$(now_ms)
    timeout --signal=SIGKILL "${WATCHDOG_SEC}s" \
        systemd-run --scope --unit="$unit" --quiet bash -c "$cmd" \
        > /dev/null 2>&1
    local rc=$?
    end=$(now_ms)
    echo "$start $end $(( end - start )) $rc"
}

run_group_a() {
    log "=== GROUP A: baseline attacks (${N} runs each) ==="
    for atk in A1 A2 A3 A4 A5 A6 A7; do
        for run in $(seq 1 "$N"); do
            local unit="bench_atk_${atk}_${run}_$$.scope"
            local cmd; cmd="$(attack_cmd "$atk")"
            local out start end dur rc
            out="$(launch_attack_in_scope "$unit" "$cmd")"
            read -r start end dur rc <<< "$out"
            echo "A,${run},baseline,None,${atk},,-1,0,${dur},,,,,," >> "$RAW_CSV"
            log "  A/${atk}/run${run}: duration=${dur}ms rc=${rc}"
            rm -f /tmp/hook.so
            sleep 0.3
        done
    done
}

run_group_b() {
    log "=== GROUP B: defense x attack matrix (${N} runs each) ==="
    for def in D1 D2 D3 D4 D5; do
        for atk in A1 A2 A3 A4 A5 A6 A7; do
            for run in $(seq 1 "$N"); do
                local unit="bench_${def}_${atk}_${run}_$$.scope"
                local ttd_log="${LOGS}/ttd_${def}_${atk}_${run}.log"
                rm -f "$ttd_log" "${ttd_log}.ready"
                local cmd; cmd="$(attack_cmd "$atk")"
                local start end dur detected ttd
                case "$def" in
                    D1)
                        bash "${HERE}/defenses/d1_proc_poll.sh" "$unit" "$ttd_log" &
                        MONITOR_PIDS+=("$!")
                        local mpid=$!
                        start=$(now_ms)
                        launch_attack_in_scope "$unit" "$cmd" > /dev/null 2>&1
                        end=$(now_ms)
                        kill "$mpid" 2>/dev/null || true
                        wait "$mpid" 2>/dev/null || true
                        ;;
                    D2)
                        start=$(now_ms)
                        timeout --signal=SIGKILL "${WATCHDOG_SEC}s" systemd-run --scope --unit="$unit" --quiet python3 "${HERE}/defenses/d2_ptrace.py" "$ttd_log" bash -c "$cmd" > /dev/null 2>&1
                        end=$(now_ms)
                        ;;
                    D3)
                        start=$(now_ms)
                        timeout --signal=SIGKILL "${WATCHDOG_SEC}s" systemd-run --scope --unit="$unit" --quiet bash "${HERE}/defenses/d3_apparmor.sh" "$ttd_log" bash -c "$cmd" > /dev/null 2>&1
                        end=$(now_ms)
                        ;;
                    D4)
                        start=$(now_ms)
                        timeout --signal=SIGKILL "${WATCHDOG_SEC}s" bash "${HERE}/defenses/d4_cgroup.sh" "$ttd_log" "$unit" \
                            bash -c "$cmd" > /dev/null 2>&1
                        end=$(now_ms)
                        ;;
                    D5)
                        python3 "${HERE}/defenses/d5_ebpf.py" "$unit" "$ttd_log" &
                        MONITOR_PIDS+=("$!")
                        local mpid=$!
                        local ready_wait=0
                        while [ ! -f "${ttd_log}.ready" ] && [ $ready_wait -lt 250 ]; do
                            sleep 0.02
                            ready_wait=$((ready_wait + 1))
                        done
                        start=$(now_ms)
                        launch_attack_in_scope "$unit" "$cmd" > /dev/null 2>&1
                        end=$(now_ms)
                        kill "$mpid" 2>/dev/null || true
                        wait "$mpid" 2>/dev/null || true
                        ;;
                esac
                dur=$(( end - start ))
                ttd="$(read_ttd "$ttd_log")"
                if [ -n "$ttd" ]; then
                    detected=1
                    ttd=$(( ttd - start ))
                    [ "$ttd" -lt 0 ] && ttd=0
                else
                    detected=0
                    ttd=0
                fi
                echo "B,${run},${def}-matrix,${def},${atk},,${detected},${ttd},${dur},,,,,," >> "$RAW_CSV"
                log "  B/${def}/${atk}/run${run}: det=${detected} ttd=${ttd}ms dur=${dur}ms"
                rm -f "$ttd_log" "${ttd_log}.ready"
                systemctl reset-failed "$unit" 2>/dev/null || true
                rm -f /tmp/hook.so
                sleep 0.2
            done
        done
    done
}

measure_workload() {
    local wl_label="$1"
    local workload_cmd="$2"
    local wrapper="$3"
    local time_out perf_out stdout_f
    time_out="$(mktemp /tmp/gc_time.XXXXXX)"
    perf_out="$(mktemp /tmp/gc_perf.XXXXXX)"
    stdout_f="$(mktemp /tmp/gc_out.XXXXXX)"

    local inner=( bash -c "$workload_cmd" )
    local final_cmd=()
    local d1_pid=""
    local d5_pid=""
    local d4_unit=""

    case "$wrapper" in
        "")
            final_cmd=( "${inner[@]}" )
            ;;
        d1)
            bash "${HERE}/defenses/d1_proc_poll.sh" "nonexistent_unit_d1_bench.scope" /dev/null &
            d1_pid=$!
            sleep 0.1
            final_cmd=( "${inner[@]}" )
            ;;
        d2)
            final_cmd=( python3 "${HERE}/defenses/d2_ptrace.py" /dev/null "${inner[@]}" )
            ;;
        d3)
            final_cmd=( bash "${HERE}/defenses/d3_apparmor.sh" /dev/null "${inner[@]}" )
            ;;
        d4)
            d4_unit="bench_gc_d4_${RANDOM}_$$.scope"
            final_cmd=( bash "${HERE}/defenses/d4_cgroup.sh" /dev/null "$d4_unit" "${inner[@]}" )
            ;;
        d5)
            python3 "${HERE}/defenses/d5_ebpf.py" 999999999 "nonexistent_unit_d5_bench.scope" /dev/null &
            d5_pid=$!
            sleep 0.1
            final_cmd=( "${inner[@]}" )
            ;;
    esac

    /usr/bin/time -f "%P,%M" -o "$time_out" \
        perf stat -e cycles,instructions -x , -o "$perf_out" \
        "${final_cmd[@]}" > "$stdout_f" 2>&1

    if [ -n "$d4_unit" ]; then
        systemctl reset-failed "$d4_unit" 2>/dev/null || true
    fi
    if [ -n "$d1_pid" ]; then kill "$d1_pid" 2>/dev/null || true; wait "$d1_pid" 2>/dev/null || true; fi
    if [ -n "$d5_pid" ]; then kill "$d5_pid" 2>/dev/null || true; wait "$d5_pid" 2>/dev/null || true; fi

    local cpu_pct ram_kb
    cpu_pct="$(cut -d, -f1 "$time_out" 2>/dev/null | tr -dc '0-9.')"
    ram_kb="$(cut -d, -f2 "$time_out" 2>/dev/null | tr -dc '0-9.')"
    [ -z "$cpu_pct" ] && cpu_pct=0
    [ -z "$ram_kb" ] && ram_kb=0
    local ram_mb; ram_mb="$(awk "BEGIN{printf \"%.2f\", ${ram_kb:-0}/1024}")"

    local cycles instr
    cycles="$(grep -E ',,cycles' "$perf_out" 2>/dev/null | head -n1 | cut -d, -f1 | tr -dc '0-9')"
    instr="$(grep -E ',,instructions' "$perf_out" 2>/dev/null | head -n1 | cut -d, -f1 | tr -dc '0-9')"
    [ -z "$cycles" ] && cycles=0
    [ -z "$instr" ] && instr=0

    local thr=0
    if [ "$wl_label" = "cpu" ]; then
        thr="$(grep -Eo 'events per second:[[:space:]]*[0-9.]+' "$stdout_f" 2>/dev/null | grep -Eo '[0-9.]+' | head -n1)"
        [ -z "$thr" ] && thr="$(grep -Eo '[0-9.]+ \(approx.*\)' "$stdout_f" 2>/dev/null | grep -Eo '^[0-9.]+' | head -n1)"
    else
        thr="$(awk '/getpid[[:space:]]+[0-9]+/ {print $(NF-1)}' "$stdout_f" | tail -n1)"
        [ -z "$thr" ] && thr="$(awk '/syscall[[:space:]]+[0-9]+/ {print $(NF-1)}' "$stdout_f" | tail -n1)"
        [ -z "$thr" ] && thr="$(grep -Eo 'bogo ?ops[ /]?s?[[:space:]]*[0-9.]+' "$stdout_f" 2>/dev/null | grep -Eo '[0-9.]+$' | head -n1)"
    fi
    [ -z "$thr" ] && thr=0
    rm -f "$time_out" "$perf_out" "$stdout_f"
    echo "${cpu_pct},${ram_kb},${ram_mb},${cycles},${instr},${thr}"
}

run_group_c() {
    log "=== GROUP C: overhead benchmarks (${N} runs each) ==="
    local syscall_workload
    if command -v stress-ng >/dev/null 2>&1; then
        syscall_workload="stress-ng --getpid 1 --timeout 2s --metrics-brief"
    else
        syscall_workload="dd if=/dev/zero of=/dev/null bs=1 count=100000 2>&1"
    fi
    local cpu_workload="sysbench cpu --cpu-max-prime=5000 --threads=2 run"
    for cfg in Control D1 D2 D3 D4 D5; do
        local wrapper=""
        case "$cfg" in Control) wrapper="" ;; *) wrapper="$(echo "$cfg" | tr 'A-Z' 'a-z')" ;; esac
        for wl in cpu syscall; do
            local wcmd
            [ "$wl" = "cpu" ] && wcmd="$cpu_workload" || wcmd="$syscall_workload"
            for run in $(seq 1 "$N"); do
                local fields
                fields="$(measure_workload "$wl" "$wcmd" "$wrapper")"
                echo "C,${run},${wl},${cfg},None,,0,0,0,${fields}" >> "$RAW_CSV"
                log "  C/${cfg}/${wl}/run${run}: ${fields}"
            done
        done
    done
}

main() {
    log "Attacker/Listener IP : ${ATTACKER_IP}"
    log "Repetitions (N)      : ${N}"
    log "Watchdog (sec)       : ${WATCHDOG_SEC}"
    log "Raw CSV              : ${RAW_CSV}"
    run_group_a
    run_group_b
    run_group_c
    log "Aggregating results..."
    python3 "${HERE}/aggregate_results.py" "$RAW_CSV" "$AVG_CSV"
    log "Generating graphs..."
    python3 "${HERE}/plot_graphs.py" "$AVG_CSV" "$RAW_CSV"
    log "DONE. Outputs in ${LOGS}/"
    log "Verify teardown:  sudo aa-status | grep cyberdefense || echo 'AppArmor clean'"
}
main "$@"
