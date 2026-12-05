#![no_std]
#![no_main]

use aya_ebpf::{
    EbpfContext as _,
    macros::{map, perf_event},
    maps::{Array, HashMap},
    programs::PerfEventContext,
};

#[cfg(not(test))]
extern crate ebpf_panic;

#[map]
static READERS: HashMap<u32, u64> = HashMap::with_max_entries(1, 0);

#[map]
static TARGET_TGID: Array<u32> = Array::with_max_entries(1, 0);

#[perf_event]
fn perf_event_bp(ctx: PerfEventContext) -> u32 {
    let tgid = ctx.tgid();
    // A CPU-wide breakpoint may also fire on accesses by other test processes.
    if TARGET_TGID.get(0) != Some(&tgid) {
        return 0;
    }
    let addr = unsafe { (*ctx.ctx).addr };
    let _unused: Result<_, _> = READERS.insert(&tgid, &addr, 0);
    0
}
