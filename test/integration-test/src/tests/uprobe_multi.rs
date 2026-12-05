use std::{
    path::Path,
    process::{Command, Stdio},
};

use aya::{
    Ebpf, EbpfLoader,
    maps::ring_buf::RingBuf,
    programs::{
        ProbeKind, ProgramError, ProgramType, UProbe,
        links::{FdLink, LinkError},
        uprobe::{UProbeAttachLocation, UProbeAttachPoint, UProbeError, UProbeScope},
    },
    sys::{BpfHelper, is_helper_supported},
    util::KernelVersion,
};
use rstest::rstest;

const PROG_A: &str = "uprobe_multi_trigger_program_a";
const PROG_B: &str = "uprobe_multi_trigger_program_b";
const PROG_NO_COOKIE: &str = "uprobe_multi_trigger_program_no_cookie";
const PROG_SYMBOL_INVALID: &str = "uprobe_multi_missing_symbol";
const UPROBE_MULTI: &str = "uprobe_multi";
const UPROBE_SINGLE: &str = "uprobe_single";
const UPROBE_SCOPE_CHILD: &str = "AYA_INTEGRATION_TEST_UPROBE_SCOPE_CHILD";
// Ring buffer sizes are rounded up to a page-sized power-of-two multiple when
// the object is loaded. Using 512 here therefore yields a one-page ring
// buffer on supported test systems, which is ample for the handful of `u64`
// cookie records emitted by these tests.
const RING_BUF_BYTE_SIZE: u32 = 512;

#[rstest]
fn tracefs_cleanup(#[values(1, 2)] count: usize) {
    let mut bpf = Ebpf::load(crate::TEST).unwrap();
    // The ordinary uprobe section uses per-point links, including Many for two points.
    let program: &mut UProbe = bpf.program_mut("test_uprobe").unwrap().try_into().unwrap();
    program.load().unwrap();
    let points = [PROG_A, PROG_B];
    uprobe_multi_trigger_program_a();
    uprobe_multi_trigger_program_b();
    super::check_tracefs_cleanup(
        "uprobe",
        count,
        || {
            let id = program
                .attach(
                    points[..count].iter().copied(),
                    "/proc/self/exe",
                    UProbeScope::CallingProcess,
                )
                .unwrap();
            program.take_link(id).unwrap()
        },
        |link| {
            assert!(matches!(
                FdLink::try_from(link),
                Err(LinkError::InvalidLink)
            ));
        },
    );
}

fn bpf_cookie_supported() -> bool {
    is_helper_supported(ProgramType::KProbe, BpfHelper::BPF_FUNC_get_attach_cookie).unwrap()
}

fn run_scope_child() {
    let status = Command::new(std::env::current_exe().unwrap())
        .arg("tests::uprobe_multi::uprobe_multi_scope_child")
        .arg("--exact")
        .env(UPROBE_SCOPE_CHILD, "1")
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "scope test child failed: {status}");
}

#[test]
fn uprobe_multi_scope_child() {
    if std::env::var_os(UPROBE_SCOPE_CHILD).is_none() {
        return;
    }

    uprobe_multi_trigger_program_a();
    uprobe_multi_trigger_program_b();
}

#[test_log::test]
fn test_uprobe_attach_multi() {
    if !bpf_cookie_supported() {
        eprintln!(
            "skipping test: bpf_get_attach_cookie is unsupported so the test program cannot load"
        );
        return;
    }
    let mut bpf = EbpfLoader::new()
        .map_max_entries("RING_BUF", RING_BUF_BYTE_SIZE)
        .load(crate::UPROBE_MULTI)
        .unwrap();
    let ring_buf = bpf.take_map("RING_BUF").unwrap();
    let mut ring_buf = RingBuf::try_from(ring_buf).unwrap();
    let prog: &mut UProbe = bpf.program_mut(UPROBE_MULTI).unwrap().try_into().unwrap();
    prog.load().unwrap();

    const COOKIE_A: u64 = 0x11;
    const COOKIE_B: u64 = 0x22;

    let points = [
        UProbeAttachPoint {
            location: UProbeAttachLocation::Symbol(PROG_A),
            cookie: Some(COOKIE_A),
        },
        UProbeAttachPoint {
            location: UProbeAttachLocation::Symbol(PROG_B),
            cookie: Some(COOKIE_B),
        },
        UProbeAttachPoint {
            location: UProbeAttachLocation::Symbol(PROG_NO_COOKIE),
            cookie: None,
        },
    ];
    let attach_res = prog.attach(
        points,
        Path::new("/proc/self/exe"),
        UProbeScope::CallingProcess,
    );
    let link_id = match attach_res {
        Ok(link) => link,
        Err(ProgramError::UProbeError(UProbeError::MultiLinkNotSupported)) => {
            let kernel_version = KernelVersion::current().unwrap();
            let multi_min = KernelVersion::new(6, 6, 0);
            assert!(
                kernel_version < multi_min,
                "kernel {kernel_version:?} is >= 6.6 but returned MultiLinkNotSupported"
            );
            return;
        }
        Err(err) => panic!("attach failed: {err:?}"),
    };

    // Drain any stale events emitted by other tests before we generate fresh ones.
    while ring_buf.next().is_some() {}

    // CallingProcess must ignore events from another process.
    run_scope_child();
    uprobe_multi_trigger_program_a();
    uprobe_multi_trigger_program_b();
    uprobe_multi_trigger_program_no_cookie();
    uprobe_multi_trigger_program_a();

    prog.detach(link_id).unwrap();
    // Call again, expect no events because detach removed all active links.
    uprobe_multi_trigger_program_a();

    const EXP: &[u64] = &[COOKIE_A, COOKIE_B, 0, COOKIE_A];
    let mut seen = Vec::new();
    while let Some(record) = ring_buf.next() {
        let data = record.as_ref();
        match data.try_into() {
            Ok(bytes) => seen.push(u64::from_ne_bytes(bytes)),
            Err(std::array::TryFromSliceError { .. }) => {
                panic!("invalid ring buffer data: {data:x?}")
            }
        }
    }
    assert_eq!(seen, EXP);
}

#[test_log::test]
fn test_uprobe_unknown_program_falls_back_to_multiple_single_points() {
    if !bpf_cookie_supported() {
        eprintln!(
            "skipping test: bpf_get_attach_cookie is unsupported so the test program cannot load"
        );
        return;
    }
    let mut bpf = EbpfLoader::new()
        .map_max_entries("RING_BUF", RING_BUF_BYTE_SIZE)
        .load(crate::UPROBE_MULTI)
        .unwrap();
    let ring_buf = bpf.take_map("RING_BUF").unwrap();
    let mut ring_buf = RingBuf::try_from(ring_buf).unwrap();
    let info = {
        let prog: &mut UProbe = bpf.program_mut(UPROBE_SINGLE).unwrap().try_into().unwrap();
        prog.load().unwrap();
        prog.info().unwrap()
    };
    // Handles reconstructed from program info do not know whether the original
    // section was `uprobe` or `uprobe.multi`, so attach must probe and fall back.
    let mut prog =
        unsafe { UProbe::from_program_info(info, UPROBE_SINGLE.into(), ProbeKind::Entry) }.unwrap();

    const COOKIE_A: u64 = 0x33;
    const COOKIE_B: u64 = 0x44;
    let points = [
        UProbeAttachPoint {
            location: UProbeAttachLocation::Symbol(PROG_A),
            cookie: Some(COOKIE_A),
        },
        UProbeAttachPoint {
            location: UProbeAttachLocation::Symbol(PROG_B),
            cookie: Some(COOKIE_B),
        },
    ];
    let link_id = prog
        .attach(
            points,
            Path::new("/proc/self/exe"),
            UProbeScope::CallingProcess,
        )
        .expect("unknown-mode multi-point attach should fall back to single attach");

    // Drain any stale events emitted by other tests before we generate fresh ones.
    while ring_buf.next().is_some() {}

    // CallingProcess must be preserved when unknown mode falls back to the
    // legacy per-point attach path.
    run_scope_child();
    uprobe_multi_trigger_program_a();
    uprobe_multi_trigger_program_b();

    prog.detach(link_id).unwrap();
    // Call again, expect no events because detach removed all underlying links.
    uprobe_multi_trigger_program_a();
    uprobe_multi_trigger_program_b();

    // Attach the same unknown-mode handle again. The first attach should have
    // selected the legacy per-point mode for this ordinary `uprobe` program; a
    // second attach verifies the handle remains usable after fallback and detach.
    let link_id = prog
        .attach(
            points,
            Path::new("/proc/self/exe"),
            UProbeScope::CallingProcess,
        )
        .expect("unknown-mode fallback should allow attaching again");

    uprobe_multi_trigger_program_a();
    uprobe_multi_trigger_program_b();

    prog.detach(link_id).unwrap();

    let mut seen = Vec::new();
    while let Some(record) = ring_buf.next() {
        let data = record.as_ref();
        match data.try_into() {
            Ok(bytes) => seen.push(u64::from_ne_bytes(bytes)),
            Err(std::array::TryFromSliceError { .. }) => {
                panic!("invalid ring buffer data: {data:x?}")
            }
        }
    }
    assert_eq!(seen, vec![COOKIE_A, COOKIE_B, COOKIE_A, COOKIE_B]);
}

#[test_log::test]
fn test_uprobe_single_program_composite_link_drop_detaches_all_points() {
    if !bpf_cookie_supported() {
        eprintln!(
            "skipping test: bpf_get_attach_cookie is unsupported so the test program cannot load"
        );
        return;
    }
    let mut bpf = EbpfLoader::new()
        .map_max_entries("RING_BUF", RING_BUF_BYTE_SIZE)
        .load(crate::UPROBE_MULTI)
        .unwrap();
    let ring_buf = bpf.take_map("RING_BUF").unwrap();
    let mut ring_buf = RingBuf::try_from(ring_buf).unwrap();
    let prog: &mut UProbe = bpf.program_mut(UPROBE_SINGLE).unwrap().try_into().unwrap();
    prog.load().unwrap();

    const COOKIE_A: u64 = 0x55;
    const COOKIE_B: u64 = 0x66;
    let points = [
        UProbeAttachPoint {
            location: UProbeAttachLocation::Symbol(PROG_A),
            cookie: Some(COOKIE_A),
        },
        UProbeAttachPoint {
            location: UProbeAttachLocation::Symbol(PROG_B),
            cookie: Some(COOKIE_B),
        },
    ];
    let link_id = prog
        .attach(
            points,
            Path::new("/proc/self/exe"),
            UProbeScope::CallingProcess,
        )
        .expect("legacy single-mode multi-point attach should succeed");

    // Drain any stale events emitted by other tests before we generate fresh ones.
    while ring_buf.next().is_some() {}

    uprobe_multi_trigger_program_a();
    uprobe_multi_trigger_program_b();

    let link = prog.take_link(link_id).unwrap();
    drop(link);

    // Call again, expect no events because dropping the managed composite link
    // must detach all underlying single-point links.
    uprobe_multi_trigger_program_a();
    uprobe_multi_trigger_program_b();

    let mut seen = Vec::new();
    while let Some(record) = ring_buf.next() {
        let data = record.as_ref();
        match data.try_into() {
            Ok(bytes) => seen.push(u64::from_ne_bytes(bytes)),
            Err(std::array::TryFromSliceError { .. }) => {
                panic!("invalid ring buffer data: {data:x?}")
            }
        }
    }
    assert_eq!(seen, vec![COOKIE_A, COOKIE_B]);
}

#[test_log::test]
fn test_uprobe_attach_multi_invalid_symbol() {
    if !bpf_cookie_supported() {
        eprintln!(
            "skipping test: bpf_get_attach_cookie is unsupported so the test program cannot load"
        );
        return;
    }
    let mut bpf = EbpfLoader::new()
        .map_max_entries("RING_BUF", RING_BUF_BYTE_SIZE)
        .load(crate::UPROBE_MULTI)
        .unwrap();
    let prog: &mut UProbe = bpf.program_mut(UPROBE_MULTI).unwrap().try_into().unwrap();
    prog.load().unwrap();

    let points = [PROG_A, PROG_SYMBOL_INVALID];

    let attach_res = prog.attach(
        points,
        Path::new("/proc/self/exe"),
        UProbeScope::CallingProcess,
    );
    match attach_res {
        Err(ProgramError::UProbeError(UProbeError::SymbolError { symbol, .. })) => {
            assert_eq!(symbol, PROG_SYMBOL_INVALID);
        }
        Err(ProgramError::UProbeError(UProbeError::MultiLinkNotSupported)) => {
            let kernel_version = KernelVersion::current().unwrap();
            // Multi-uprobe landed in Linux 6.6 (see BPF_TRACE_UPROBE_MULTI in
            // https://github.com/torvalds/linux/blob/ffc253263/include/uapi/linux/bpf.h#L1042).
            let multi_min = KernelVersion::new(6, 6, 0);
            assert!(
                kernel_version < multi_min,
                "kernel {kernel_version:?} is >= 6.6 but returned MultiLinkNotSupported"
            );
        }
        Err(err) => panic!("unexpected error for invalid symbol: {err:?}"),
        Ok(link) => panic!("attach succeeded for invalid symbol: {link:?}"),
    }
}

// Keep these bodies distinct so link-time ICF does not fold the symbols onto
// the same address; the exact values are otherwise irrelevant to the tests.
#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn uprobe_multi_trigger_program_a() {
    std::hint::black_box(0u64);
}

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn uprobe_multi_trigger_program_b() {
    std::hint::black_box(1u64);
}

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn uprobe_multi_trigger_program_no_cookie() {
    std::hint::black_box(2u64);
}
