#![no_std]
#![no_main]

use aya_ebpf::{
    EbpfContext as _,
    bindings::{bpf_ret_code, xdp_action},
    macros::{
        cgroup_skb, flow_dissector, kprobe, kretprobe, lsm, lsm_cgroup, map, tracepoint, uprobe,
        uretprobe, xdp,
    },
    maps::Array,
    programs::{
        FlowDissectorContext, LsmContext, ProbeContext, RetProbeContext, SkBuffContext,
        TracePointContext, XdpContext,
    },
};
#[cfg(not(test))]
extern crate ebpf_panic;

#[xdp]
const fn pass(_ctx: XdpContext) -> u32 {
    xdp_action::XDP_PASS
}

#[kprobe]
const fn test_kprobe(_ctx: ProbeContext) -> u32 {
    0
}

#[kretprobe]
const fn test_kretprobe(_ctx: RetProbeContext) -> u32 {
    0
}

#[tracepoint]
const fn test_tracepoint(_ctx: TracePointContext) -> u32 {
    0
}

#[uprobe]
const fn test_uprobe(_ctx: ProbeContext) -> u32 {
    0
}

#[uretprobe]
const fn test_uretprobe(_ctx: RetProbeContext) -> u32 {
    0
}

#[flow_dissector]
const fn test_flow(_ctx: FlowDissectorContext) -> u32 {
    // TODO: write an actual flow dissector. See tools/testing/selftests/bpf/progs/bpf_flow.c in the
    // Linux kernel for inspiration.
    bpf_ret_code::BPF_FLOW_DISSECTOR_CONTINUE
}

#[map]
static LSM_TARGET_TGID: Array<u32> = Array::with_max_entries(1, 0);

#[lsm(hook = "socket_bind")]
fn test_lsm(ctx: LsmContext) -> i32 {
    if LSM_TARGET_TGID.get(0) != Some(&ctx.tgid()) {
        // Preserve the preceding LSM program's result for other processes.
        return ctx.arg(3);
    }
    -1 // Disallow.
}

#[lsm_cgroup(hook = "socket_bind")]
const fn test_lsm_cgroup(_ctx: LsmContext) -> i32 {
    0 // Disallow.
}

#[cgroup_skb(egress)]
const fn test_cgroup_skb(_ctx: SkBuffContext) -> i32 {
    1
}
