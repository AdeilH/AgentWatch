// SPDX-License-Identifier: GPL-2.0
/* AgentWatch kernel sensor — placeholder for phase 0 wiring. */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

SEC("tp/sched/sched_process_exec")
int on_exec(void *ctx) { return 0; }

char LICENSE[] SEC("license") = "GPL";
