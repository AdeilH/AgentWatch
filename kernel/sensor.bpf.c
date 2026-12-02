// SPDX-License-Identifier: GPL-2.0
/* AgentWatch kernel sensor (spec §12). Metadata only: binaries, argv, paths,
 * IPs, ports. No file contents, env, memory, or payloads are ever read.
 * Probes: exec (argv blob), fork/exit (attribution), connect4/6.
 * openat lands in phase 7 (kernel/sensor.bpf.c grows the probe + watch map).
 * D39: lsm/bprm_check_security denies deny-listed execs for agent trees. */
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "wire.hpp"

char LICENSE[] SEC("license") = "GPL";

#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif
#ifndef EPERM
#define EPERM 1
#endif

/* agent_pids: 4096 — a generous agent process tree (spec K3). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, __u8);
} agent_pids SEC(".maps");

/* events: 4 MB ringbuf — burst headroom (spec §12.5). */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22);
} events SEC(".maps");

/* dropped: 1 slot — consumers print lost-event counts (§12.5). */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} dropped SEC(".maps");

/* D38: openat is gated on its RETURN VALUE — a failed lookup (ENOENT) is not
 * a read. sys_enter_openat can't see the return code, so the enter probe
 * stages the pathname/flags here (keyed by tid) and sys_exit_openat submits
 * the wire record only on success. LRU: a task dying between enter/exit
 * self-cleans. Connect stays entry-only on purpose: a refused connect is
 * still an exfiltration attempt worth alerting on. */
struct aw_openat_stage {
    __s64 flags;
    char path[AW_PATH_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, __u32); /* tid */
    __type(value, struct aw_openat_stage);
} openat_stage SEC(".maps");

static __always_inline int is_agent(__u32 tgid) {
    return bpf_map_lookup_elem(&agent_pids, &tgid) != 0;
}

/* D39: deny_bins — executable basenames the agent tree may never exec.
 * Seeded from userspace (rules/blocked-commands + --block-cmd); keys are
 * zero-padded so lookups are exact-byte (struct aw_deny_key). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, struct aw_deny_key);
    __type(value, __u8);
} deny_bins SEC(".maps");

/* D41: allow_paths — full absolute paths exempt from the deny list, one per
 * deny-listed name: the message shim (<shim-dir>/<name>). The shim prints a
 * readable denial and exits 126; everything else (absolute paths, copies)
 * still hits the basename backstop below. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, struct aw_allow_key);
    __type(value, __u8);
} allow_paths SEC(".maps");

/* Reserve + zero-init one record, or count the drop (§12.5). */
static __always_inline struct aw_wire_event *reserve(__u8 kind) {
    struct aw_wire_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        __u32 key = 0;
        __u64 *d = bpf_map_lookup_elem(&dropped, &key);
        if (d)
            __sync_fetch_and_add(d, 1);
        return 0;
    }
    __builtin_memset(e, 0, sizeof(*e));
    e->version = AW_WIRE_VERSION;
    e->kind = kind;
    e->pid = bpf_get_current_pid_tgid() >> 32;
    return e;
}

SEC("tp/sched/sched_process_exec")
int on_exec(struct trace_event_raw_sched_process_exec *ctx) {
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    if (!is_agent(tgid))
        return 0;

    struct aw_wire_event *e = reserve(AW_EV_EXEC);
    if (!e)
        return 0;

    /* argv blob: mm->arg_start..arg_end, bounded, parsed in userspace (K4). */
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    unsigned long arg_start = BPF_CORE_READ(task, mm, arg_start);
    unsigned long arg_end = BPF_CORE_READ(task, mm, arg_end);
    unsigned long len = arg_end > arg_start ? arg_end - arg_start : 0;
    if (len > AW_ARGV_BYTES)
        len = AW_ARGV_BYTES;
    if (len > 0)
        bpf_probe_read_user(e->argv, len, (const void *)arg_start);

    __u16 off = ctx->__data_loc_filename & 0xFFFF;
    bpf_probe_read_kernel_str(e->path, AW_PATH_LEN, (const char *)ctx + off);

    bpf_ringbuf_submit(e, 0);
    return 0;
}

/* D39: enforcement probe. Runs inside execve before the new image starts;
 * returning -EPERM fails the exec itself, so the agent sees
 * "Operation not permitted" instead of the command running (the
 * sched_process_exec tracepoint never fires for a denied exec). Matches the
 * executable basename only — args and shell builtins never reach execve here.
 * Bounded scans only: no unbounded loops (D19). */
SEC("lsm/bprm_check_security")
int BPF_PROG(check_exec, struct linux_binprm *bprm) {
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    if (!is_agent(tgid))
        return 0;

    /* full is zeroed before the str-read: the helper copies the string but
     * does not guarantee zeroing the tail, and the D41 allow lookup compares
     * the whole 256-byte key — stack garbage past the NUL would make an
     * exact-byte match miss (D44). The zeroed tail also matches the
     * userspace-seeded keys byte-for-byte. */
    char full[AW_PATH_LEN] = {};
    const char *filename = BPF_CORE_READ(bprm, filename);
    bpf_probe_read_kernel_str(full, sizeof(full), filename);

    /* D41: exact-path allow first — a shim runs to deliver its denial; no
     * event here, the sched_process_exec tracepoint reports it normally.
     * full doubles as the key (char[AW_PATH_LEN], zero-padded by the
     * str-read helper), keeping the probe within the 512-byte BPF stack. */
    if (bpf_map_lookup_elem(&allow_paths, full))
        return 0;

    /* basename via one register-only scan + a helper read. Copying the
     * basename through stack loops — whether key.name[n++] at a variable
     * offset or full[start + k] into a constant one — creates stack states
     * that genuinely differ per path, so the verifier's pruning fails and
     * the program blows the 1M-insn budget the first time check_exec
     * actually loads (bpf LSM active; degraded mode never verified it).
     * Instead: find the basename start in a register, then read the basename
     * straight from the source string into the key. bpf_probe_read_kernel_str
     * zero-fills the remainder, matching the userspace-seeded exact-byte
     * keys (first 64 bytes after the last '/'). D44. */
    int start = 0;
    for (int i = 0; i < AW_PATH_LEN && full[i]; i++) {
        if (full[i] == '/')
            start = i + 1;
    }
    struct aw_deny_key key = {};
    bpf_probe_read_kernel_str(key.name, sizeof(key.name), filename + start);
    if (!bpf_map_lookup_elem(&deny_bins, &key))
        return 0;

    struct aw_wire_event *e = reserve(AW_EV_DENIED);
    if (e) {
        __builtin_memcpy(e->path, full, AW_PATH_LEN);
        bpf_ringbuf_submit(e, 0);
    }
    return -EPERM;
}

SEC("tp/sched/sched_process_fork")
int on_fork(struct trace_event_raw_sched_process_fork *ctx) {
    __u32 ptgid = bpf_get_current_pid_tgid() >> 32;
    if (!is_agent(ptgid))
        return 0;
    /* Insert child (process or thread tid); checks always use tgid so thread
     * keys are inert, and exit cleans them up. */
    __u8 one = 1;
    __u32 child = ctx->child_pid;
    bpf_map_update_elem(&agent_pids, &child, &one, BPF_ANY);
    return 0;
}

SEC("tp/sched/sched_process_exit")
int on_exit(void *ctx) {  /* fields unused: attribution uses current task */
    __u64 id = bpf_get_current_pid_tgid();
    __u32 pid = (__u32)id; /* exiting task's pid; leader exit removes the tgid */
    if (is_agent(pid))
        bpf_map_delete_elem(&agent_pids, &pid);
    return 0;
}

SEC("tp/syscalls/sys_enter_openat")
int on_openat(struct trace_event_raw_sys_enter *ctx) {
    __u64 id = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(id >> 32);
    if (!is_agent(tgid))
        return 0;

    __u32 tid = (__u32)id;
    struct aw_openat_stage stage = {};
    stage.flags = (__s64)ctx->args[2]; /* userspace: write flags -> file_edit, else sensitive filter */
    bpf_probe_read_user_str(stage.path, AW_PATH_LEN, (const char *)ctx->args[1]);
    bpf_map_update_elem(&openat_stage, &tid, &stage, BPF_ANY);
    return 0;
}

SEC("tp/syscalls/sys_exit_openat")
int on_openat_exit(struct trace_event_raw_sys_exit *ctx) {
    __u64 id = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(id >> 32);
    if (!is_agent(tgid))
        return 0;
    __u32 tid = (__u32)id;
    struct aw_openat_stage *stage = bpf_map_lookup_elem(&openat_stage, &tid);
    if (!stage)
        return 0;
    if (ctx->ret >= 0) { /* failed lookups are attempts, not reads (D38) */
        struct aw_wire_event *e = reserve(AW_EV_OPEN);
        if (e) {
            e->flags = stage->flags;
            __builtin_memcpy(e->path, stage->path, AW_PATH_LEN);
            bpf_ringbuf_submit(e, 0);
        }
    }
    bpf_map_delete_elem(&openat_stage, &tid);
    return 0;
}

SEC("kprobe/tcp_v4_connect")
int BPF_KPROBE(on_connect4, struct sock *sk, struct sockaddr *uaddr, int addr_len) {
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    if (!is_agent(tgid))
        return 0;
    struct sockaddr_in sin = {};
    if (bpf_probe_read_kernel(&sin, sizeof(sin), uaddr) != 0)
        return 0;
    if (sin.sin_family != AF_INET)
        return 0;

    struct aw_wire_event *e = reserve(AW_EV_CONNECT);
    if (!e)
        return 0;
    e->family = AF_INET;
    e->port = bpf_ntohs(sin.sin_port);
    __builtin_memcpy(e->dst, &sin.sin_addr.s_addr, 4);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("kprobe/tcp_v6_connect")
int BPF_KPROBE(on_connect6, struct sock *sk, struct sockaddr *uaddr, int addr_len) {
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    if (!is_agent(tgid))
        return 0;

    struct sockaddr_in6 sin6 = {};
    if (bpf_probe_read_kernel(&sin6, sizeof(sin6), uaddr) != 0)
        return 0;
    if (sin6.sin6_family != AF_INET6)
        return 0;

    struct aw_wire_event *e = reserve(AW_EV_CONNECT);
    if (!e)
        return 0;
    e->family = AF_INET6;
    e->port = bpf_ntohs(sin6.sin6_port);
    __builtin_memcpy(e->dst, sin6.sin6_addr.in6_u.u6_addr8, 16);
    bpf_ringbuf_submit(e, 0);
    return 0;
}
