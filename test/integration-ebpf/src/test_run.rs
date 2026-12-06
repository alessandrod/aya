#![no_std]
#![no_main]

use core::ptr;

use aya_ebpf::{
    bindings::{TC_ACT_OK, TC_ACT_SHOT, sk_action::SK_PASS, xdp_action},
    macros::{classifier, map, raw_tracepoint, socket_filter, xdp},
    maps::Array,
    programs::{RawTracePointContext, SkBuffContext, TcContext, XdpContext},
};
use integration_common::test_run::{
    CHANGE_HEAD_LEN, CHANGE_HEAD_VAL, CHANGE_TAIL_GROW_LEN, CHANGE_TAIL_SHRINK_LEN, IF_INDEX,
    SKB_LOAD_BYTES, XDP_MODIFY_LEN, XDP_MODIFY_VAL,
};
#[cfg(not(test))]
extern crate ebpf_panic;

#[map]
static EXEC_COUNT: Array<u64> = Array::with_max_entries(1, 0);

/// Stores the value of arg0 passed via `BPF_PROG_TEST_RUN` `ctx_in`.
#[map]
static LAST_ARG: Array<u64> = Array::with_max_entries(1, 0);

#[xdp]
const fn test_xdp(_ctx: XdpContext) -> u32 {
    xdp_action::XDP_PASS
}

#[socket_filter]
fn test_sock_filter(ctx: SkBuffContext) -> i64 {
    let len = ctx.len();
    let Ok(end) = usize::try_from(len) else {
        return -1;
    };
    let mut dst = [0; SKB_LOAD_BYTES.len()];
    // A buffer shorter than the packet receives only its first bytes.
    if ctx.load_bytes(0, &mut dst) != Ok(SKB_LOAD_BYTES.len()) {
        return -1;
    }
    if dst != SKB_LOAD_BYTES {
        return -1;
    }

    // Reading at the end of the packet or into an empty buffer succeeds.
    if ctx.load_bytes(end, &mut dst) != Ok(0) {
        return -1;
    }
    if ctx.load_bytes(0, &mut []) != Ok(0) {
        return -1;
    }

    // Offsets past the end of the packet are invalid.
    if ctx.load_bytes(end + 1, &mut dst) != Err(-1) {
        return -1;
    }
    i64::from(len)
}

#[classifier]
const fn test_classifier(_ctx: TcContext) -> i32 {
    SK_PASS as i32
}

#[classifier]
fn test_count_exec(_ctx: TcContext) -> i32 {
    if let Some(count) = EXEC_COUNT.get_ptr_mut(0) {
        unsafe {
            *count += 1;
        }
    }
    SK_PASS as i32
}

#[xdp]
fn test_xdp_modify(ctx: XdpContext) -> u32 {
    let data = ctx.data();
    let data_end = ctx.data_end();

    if data + XDP_MODIFY_LEN > data_end {
        return xdp_action::XDP_PASS;
    }

    let packet = ptr::with_exposed_provenance_mut::<u8>(data);
    unsafe {
        packet.write_bytes(XDP_MODIFY_VAL, XDP_MODIFY_LEN);
    }

    xdp_action::XDP_PASS
}

#[xdp]
fn test_xdp_context(ctx: XdpContext) -> u32 {
    let md = ctx.ctx;
    let ingress_ifindex = unsafe { (*md).ingress_ifindex };

    if ingress_ifindex == IF_INDEX {
        xdp_action::XDP_PASS
    } else {
        xdp_action::XDP_DROP
    }
}

/// Reads arg0 from the raw tracepoint context and stores it in `LAST_ARG`.
///
/// When invoked via `BPF_PROG_TEST_RUN`, the kernel populates the
/// `bpf_raw_tracepoint_args` register file from the `ctx_in` byte slice passed
/// by the caller. arg(0) therefore holds the first u64 from `ctx_in`.
#[raw_tracepoint]
fn test_raw_tp(ctx: RawTracePointContext) -> i32 {
    let arg0: u64 = ctx.arg(0);
    if let Some(slot) = LAST_ARG.get_ptr_mut(0) {
        unsafe {
            *slot = arg0;
        }
    }
    0
}

/// Prepends `CHANGE_HEAD_LEN` bytes to the packet and fills them with
/// `CHANGE_HEAD_VAL`.
#[classifier]
fn test_change_head(ctx: TcContext) -> i32 {
    if ctx.change_head(CHANGE_HEAD_LEN as u32, 0).is_err() {
        return TC_ACT_SHOT;
    }
    if ctx
        .store(0, &[CHANGE_HEAD_VAL; CHANGE_HEAD_LEN], 0)
        .is_err()
    {
        return TC_ACT_SHOT;
    }
    TC_ACT_OK
}

/// Grows the packet by `CHANGE_TAIL_GROW_LEN` bytes.
#[classifier]
fn test_change_tail_grow(ctx: TcContext) -> i32 {
    match ctx.change_tail(ctx.len() + CHANGE_TAIL_GROW_LEN, 0) {
        Ok(()) => TC_ACT_OK,
        Err(_) => TC_ACT_SHOT,
    }
}

/// Shrinks the packet by `CHANGE_TAIL_SHRINK_LEN` bytes.
#[classifier]
fn test_change_tail_shrink(ctx: TcContext) -> i32 {
    match ctx.change_tail(ctx.len() - CHANGE_TAIL_SHRINK_LEN, 0) {
        Ok(()) => TC_ACT_OK,
        Err(_) => TC_ACT_SHOT,
    }
}
