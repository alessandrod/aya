use std::{
    convert::TryInto as _, fs::remove_file, num::NonZeroU32, path::Path, thread, time::Duration,
};

use assert_matches::assert_matches;
use aya::{
    Ebpf, EbpfLoader,
    maps::{Array, RingBuf},
    pin::PinError,
    programs::{
        CgroupAttachMode, CgroupSockAddr, FlowDissector, KProbe, LinkOrder, ProbeKind, Program,
        ProgramError, SchedClassifier, TcAttach, TcAttachType, TracePoint, UProbe, Xdp, XdpMode,
        flow_dissector::{FlowDissectorLink, FlowDissectorLinkId},
        kprobe::{KProbeLink, KProbeLinkId},
        links::{FdLink, LinkError, PinnedLink},
        loaded_programs,
        trace_point::{TracePointLink, TracePointLinkId},
        uprobe::{UProbeLink, UProbeLinkId, UProbeScope},
        xdp::{XdpLink, XdpLinkId},
    },
    sys::is_perf_link_supported,
    test_helpers::NetNsGuard,
    util::KernelVersion,
};
use aya_obj::programs::XdpAttachType;
use rstest::rstest;

const MAX_RETRIES: usize = 100;
pub(crate) const RETRY_DURATION: Duration = Duration::from_millis(10);

#[test_log::test]
fn long_name() {
    let _netns = NetNsGuard::new().unwrap();
    let mut bpf = Ebpf::load(crate::NAME_TEST).unwrap();
    let name_prog: &mut Xdp = bpf
        .program_mut("ihaveaverylongname")
        .unwrap()
        .try_into()
        .unwrap();
    name_prog.load().unwrap();
    name_prog.attach(c"lo", XdpMode::default()).unwrap();

    // We used to be able to assert with bpftool that the program name was short.
    // It seem though that it now uses the name from the ELF symbol table instead.
    // Therefore, as long as we were able to load the program, this is good enough.
}

#[test_log::test]
fn memmove() {
    let mut bpf = Ebpf::load(crate::MEMMOVE_TEST).unwrap();
    let prog: &mut Xdp = bpf.program_mut("do_dnat").unwrap().try_into().unwrap();
    prog.load().unwrap();
}

#[test_log::test]
fn ringbuffer_btf_map() {
    let mut bpf = Ebpf::load(crate::RINGBUF_BTF).unwrap();
    let ring_buf = bpf.take_map("map").unwrap();
    let mut ring_buf = RingBuf::try_from(ring_buf).unwrap();

    let prog: &mut UProbe = bpf.program_mut("bpf_prog").unwrap().try_into().unwrap();
    prog.load().unwrap();
    prog.attach(
        ["trigger_bpf_program"],
        "/proc/self/exe",
        UProbeScope::CallingProcess,
    )
    .unwrap();

    trigger_bpf_program();

    let item = ring_buf.next().unwrap();
    let item: [u8; 4] = (*item).try_into().unwrap();
    let val = u32::from_ne_bytes(item);
    assert_eq!(val, 0xdeadbeef);
}

#[rstest]
#[case::btf(["map_1", "map_2", "map_pin_by_name"])]
#[case::legacy(["map_1_legacy", "map_2_legacy", "map_pin_by_name_legacy"])]
#[test_attr(test_log::test)]
fn pin_lifecycle_multiple_maps(#[case] map_names: [&str; 3]) {
    let [_, _, pinned_name] = map_names;
    let directory = tempfile::Builder::new()
        .prefix("map-pin-")
        .tempdir_in("/sys/fs/bpf")
        .unwrap();
    let mut loader = EbpfLoader::new();
    loader.default_map_pin_directory(directory.path());
    let map_pin_by_name_path = directory.path().join(pinned_name);

    // Only the pin should keep the map alive between loads.
    {
        let mut bpf = loader.load(crate::MULTIMAP).unwrap();
        let mut map: Array<_, u64> = bpf.map_mut(pinned_name).unwrap().try_into().unwrap();
        map.set(0, &1, 0).unwrap();
    }
    assert!(map_pin_by_name_path.exists());

    let mut bpf = loader.load(crate::MULTIMAP).unwrap();
    let map_pin_by_name: Array<_, u64> = bpf.map(pinned_name).unwrap().try_into().unwrap();
    assert_eq!(map_pin_by_name.get(&0, 0).unwrap(), 1);
    remove_file(&map_pin_by_name_path).unwrap();

    // Pin and unpin through the untyped map API before using typed arrays.
    for name in map_names {
        let map = bpf.map(name).unwrap();
        let path = directory.path().join(name);
        map.pin(&path).unwrap();
        assert!(path.exists());
        remove_file(path).unwrap();
    }

    let prog: &mut UProbe = bpf.program_mut("bpf_prog").unwrap().try_into().unwrap();
    prog.load().unwrap();
    prog.attach(
        ["trigger_bpf_program"],
        "/proc/self/exe",
        UProbeScope::CallingProcess,
    )
    .unwrap();

    trigger_bpf_program();

    for (name, expected) in map_names.into_iter().zip([24, 42, 44]) {
        let map: Array<_, u64> = bpf.map(name).unwrap().try_into().unwrap();
        assert_eq!(map.get(&0, 0).unwrap(), expected, "{name}");
        let path = directory.path().join(name);
        map.pin(&path).unwrap();
        assert!(path.exists());
        remove_file(path).unwrap();
    }
}

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn trigger_bpf_program() {
    core::hint::black_box(trigger_bpf_program);
}

fn poll(mut predicate: impl FnMut() -> bool) -> bool {
    (0..MAX_RETRIES).any(|attempt| {
        if attempt != 0 {
            thread::sleep(RETRY_DURATION);
        }
        predicate()
    })
}

fn is_loaded(id: u32) -> bool {
    // Objects can disappear while the kernel's ID iterator is open.
    loaded_programs()
        .filter_map(Result::ok)
        .any(|prog| prog.id() == id)
}

#[track_caller]
fn assert_loaded(id: u32) {
    assert!(
        poll(|| is_loaded(id)),
        "program {id} not loaded after {MAX_RETRIES} attempts"
    );
}

#[track_caller]
fn assert_unloaded(id: u32) {
    assert!(
        poll(|| !is_loaded(id)),
        "program {id} still loaded after {MAX_RETRIES} attempts"
    );
}

trait UnloadProgramOps {
    type LinkId;
    type OwnedLink;

    fn load(&mut self) -> Result<(), ProgramError>;
    fn unload(&mut self) -> Result<(), ProgramError>;
    fn id(&self) -> u32;
    fn take_link(&mut self, id: Self::LinkId) -> Result<Self::OwnedLink, ProgramError>;
}

macro_rules! impl_unload_program_ops {
    ($program:ty, $link_id:ty, $link:ty) => {
        impl UnloadProgramOps for $program {
            type LinkId = $link_id;
            type OwnedLink = $link;

            fn load(&mut self) -> Result<(), ProgramError> {
                <$program>::load(self)
            }

            fn unload(&mut self) -> Result<(), ProgramError> {
                <$program>::unload(self)
            }

            fn id(&self) -> u32 {
                self.info().unwrap().id()
            }

            fn take_link(&mut self, id: Self::LinkId) -> Result<Self::OwnedLink, ProgramError> {
                <$program>::take_link(self, id)
            }
        }
    };
}

impl_unload_program_ops!(Xdp, XdpLinkId, XdpLink);
impl_unload_program_ops!(KProbe, KProbeLinkId, KProbeLink);
impl_unload_program_ops!(TracePoint, TracePointLinkId, TracePointLink);
impl_unload_program_ops!(UProbe, UProbeLinkId, UProbeLink);
impl_unload_program_ops!(FlowDissector, FlowDissectorLinkId, FlowDissectorLink);

#[test_log::test]
fn unload_xdp() {
    let _netns = NetNsGuard::new().unwrap();
    type P = Xdp;

    let program_name = "pass";
    let attach = |prog: &mut P| prog.attach(c"lo", XdpMode::default()).unwrap();
    run_unload_program_test(
        crate::TEST,
        program_name,
        attach,
        /* expect_fd_link: */
        true, // xdp fallback is automatic, minimum version unclear.
    );
}

fn run_unload_program_test<P, F>(
    bpf_image: &[u8],
    program_name: &str,
    attach: F,
    expect_fd_link: bool,
) where
    P: UnloadProgramOps,
    F: Fn(&mut P) -> P::LinkId,
    P::OwnedLink: TryInto<FdLink, Error = LinkError>,
    for<'a> &'a mut Program: TryInto<&'a mut P, Error = ProgramError>,
{
    let mut bpf = Ebpf::load(bpf_image).unwrap();
    let prog: &mut P = bpf.program_mut(program_name).unwrap().try_into().unwrap();
    prog.load().unwrap();
    let id = prog.id();
    assert_loaded(id);
    let link = attach(prog);
    let owned_link: P::OwnedLink = prog.take_link(link).unwrap();
    match owned_link.try_into() {
        Ok(fd_link) => {
            assert!(
                expect_fd_link,
                "{program_name}: unexpectedly obtained an fd-backed link",
            );
            prog.unload().unwrap();
            assert_eq!(fd_link.info().unwrap().program_id(), id);
        }
        Err(err) => {
            assert_matches!(err, LinkError::InvalidLink);
            assert!(
                !expect_fd_link,
                "{program_name}: expected to obtain an fd-backed link on this kernel"
            );
            prog.unload().unwrap();
        }
    }

    assert_unloaded(id);
    prog.load().unwrap();
    let id = prog.id();

    assert_loaded(id);
    attach(prog);

    assert_loaded(id);
    prog.unload().unwrap();

    assert_unloaded(id);
}

#[test_log::test]
fn unload_kprobe() {
    type P = KProbe;

    let program_name = "test_kprobe";
    let attach = |prog: &mut P| prog.attach("try_to_wake_up", 0).unwrap();
    run_unload_program_test(
        crate::TEST,
        program_name,
        attach,
        is_perf_link_supported().unwrap(), // probe uses perf_attach.
    );
}

#[test_log::test]
fn basic_tracepoint() {
    type P = TracePoint;

    let program_name = "test_tracepoint";
    let attach = |prog: &mut P| prog.attach("syscalls", "sys_enter_kill").unwrap();
    run_unload_program_test(
        crate::TEST,
        program_name,
        attach,
        is_perf_link_supported().unwrap(), // tracepoint uses perf_attach.
    );
}

#[rstest]
#[case::all_processes(UProbeScope::AllProcesses)]
#[case::calling_process(UProbeScope::CallingProcess)]
#[case::one_process(
    UProbeScope::OneProcess(NonZeroU32::new(std::process::id()).unwrap()))]
#[test_attr(test_log::test)]
fn basic_uprobe_scopes(#[case] scope: UProbeScope) {
    type P = UProbe;

    let program_name = "test_uprobe";
    let attach = |prog: &mut P| {
        prog.attach(["uprobe_function"], "/proc/self/exe", scope)
            .unwrap()
    };

    run_unload_program_test(
        crate::TEST,
        program_name,
        attach,
        is_perf_link_supported().unwrap(), // probe uses perf_attach.
    );
}

#[test_log::test]
fn basic_flow_dissector() {
    let _netns = NetNsGuard::new().unwrap();
    type P = FlowDissector;

    let program_name = "test_flow";
    let attach = |prog: &mut P| {
        let net_ns = std::fs::File::open("/proc/self/ns/net").unwrap();
        prog.attach(net_ns).unwrap()
    };
    run_unload_program_test(
        crate::TEST,
        program_name,
        attach,
        KernelVersion::current().unwrap() >= KernelVersion::new(5, 7, 0), // See FlowDissector::attach.
    );
}

#[test_log::test]
fn pin_link() {
    let _netns = NetNsGuard::new().unwrap();
    type P = Xdp;

    let program_name = "pass";
    let attach = |prog: &mut P| prog.attach(c"lo", XdpMode::default()).unwrap();

    let mut bpf = Ebpf::load(crate::TEST).unwrap();
    let prog: &mut P = bpf.program_mut(program_name).unwrap().try_into().unwrap();
    prog.load().unwrap();
    let id = prog.info().unwrap().id();
    let link_id = attach(prog);
    let link = prog.take_link(link_id).unwrap();
    assert_loaded(id);

    let fd_link: FdLink = link.try_into().unwrap();
    let pinned = fd_link.pin("/sys/fs/bpf/aya-xdp-pinned-link").unwrap();

    // because of the pin, the program is still attached
    prog.unload().unwrap();
    assert_loaded(id);

    // delete the pin, but the program is still attached
    let new_link = pinned.unpin().unwrap();
    assert_loaded(id);

    // finally when new_link is dropped we're detached
    drop(new_link);
    assert_unloaded(id);
}

#[test_log::test]
fn pin_tcx_link() {
    // TCX links require kernel >= 6.6
    let kernel_version = KernelVersion::current().unwrap();
    if kernel_version < KernelVersion::new(6, 6, 0) {
        eprintln!("skipping pin_tcx_link test on kernel {kernel_version:?}");
        return;
    }

    let _netns = NetNsGuard::new().unwrap();

    let program_name = "tcx_next";
    let pin_path = "/sys/fs/bpf/aya-tcx-test-lo";
    let mut bpf = Ebpf::load(crate::TCX).unwrap();
    let prog: &mut SchedClassifier = bpf.program_mut(program_name).unwrap().try_into().unwrap();
    prog.load().unwrap();
    let id = prog.info().unwrap().id();

    let link_id = prog
        .attach(
            c"lo",
            TcAttach::Tcx {
                attach_type: TcAttachType::Ingress,
                order: LinkOrder::default(),
            },
        )
        .unwrap();
    let link = prog.take_link(link_id).unwrap();
    assert_loaded(id);

    let fd_link: FdLink = link.try_into().unwrap();
    fd_link.pin(pin_path).unwrap();

    // Because of the pin, the program is still attached
    prog.unload().unwrap();
    assert_loaded(id);

    // Load a new program and atomically replace the old one using attach_to_link
    let mut bpf = Ebpf::load(crate::TCX).unwrap();
    let prog: &mut SchedClassifier = bpf.program_mut(program_name).unwrap().try_into().unwrap();
    prog.load().unwrap();
    let replacement_id = prog.info().unwrap().id();

    let old_link = PinnedLink::from_pin(pin_path).unwrap();
    let link = FdLink::from(old_link).try_into().unwrap();
    let _link_id = prog.attach_to_link(link).unwrap();

    assert_unloaded(id);
    assert_loaded(replacement_id);

    // Clean up: remove the stale pin file and drop the bpf instance (which drops the program and link)
    remove_file(pin_path).unwrap();
    drop(bpf);
    assert_unloaded(replacement_id);
}

#[test_log::test]
fn pin_cgroup_link() {
    // bpf_link for cgroup programs requires kernel >= 5.7; below that `attach`
    // produces a BPF_PROG_ATTACH link, which cannot be pinned or updated.
    let kernel_version = KernelVersion::current().unwrap();
    if kernel_version < KernelVersion::new(5, 7, 0) {
        eprintln!("skipping pin_cgroup_link test on kernel {kernel_version:?}");
        return;
    }

    use aya::test_helpers::Cgroup;
    let _netns = NetNsGuard::new().unwrap();
    let root_cgroup = Cgroup::root().unwrap();
    let cgroup = root_cgroup
        .create_child("aya-test-pin-cgroup-link")
        .unwrap();
    let cgroup_fd = cgroup.fd().unwrap();

    let program_name = "cgroup_connect";
    let pin_path = "/sys/fs/bpf/aya-cgroup-test-connect4";
    let mut bpf = Ebpf::load(crate::CGROUP_CONNECT).unwrap();
    let prog: &mut CgroupSockAddr = bpf.program_mut(program_name).unwrap().try_into().unwrap();
    prog.load().unwrap();
    let id = prog.info().unwrap().id();

    let link_id = prog.attach(&cgroup_fd, CgroupAttachMode::Single).unwrap();
    let link = prog.take_link(link_id).unwrap();
    assert_loaded(id);

    let fd_link: FdLink = link.try_into().unwrap();
    fd_link.pin(pin_path).unwrap();

    // Because of the pin, the program is still attached
    prog.unload().unwrap();
    assert_loaded(id);

    // Load a new program and atomically replace the old one using attach_to_link
    let mut bpf = Ebpf::load(crate::CGROUP_CONNECT).unwrap();
    let prog: &mut CgroupSockAddr = bpf.program_mut(program_name).unwrap().try_into().unwrap();
    prog.load().unwrap();
    let replacement_id = prog.info().unwrap().id();

    let old_link = PinnedLink::from_pin(pin_path).unwrap();
    let link = FdLink::from(old_link).try_into().unwrap();
    let _link_id = prog.attach_to_link(link).unwrap();

    assert_unloaded(id);
    assert_loaded(replacement_id);

    // Clean up: remove the stale pin file and drop the bpf instance (which drops the program and link)
    remove_file(pin_path).unwrap();
    drop(bpf);
    assert_unloaded(replacement_id);
}

trait PinProgramOps {
    fn pin<P: AsRef<Path>>(&mut self, path: P) -> Result<(), PinError>;
    fn unpin(&mut self) -> Result<(), std::io::Error>;
}

macro_rules! impl_pin_program_ops {
    ($program:ty) => {
        impl PinProgramOps for $program {
            fn pin<P: AsRef<Path>>(&mut self, path: P) -> Result<(), PinError> {
                <$program>::pin(self, path)
            }

            fn unpin(&mut self) -> Result<(), std::io::Error> {
                <$program>::unpin(self)
            }
        }
    };
}

impl_pin_program_ops!(Xdp);
impl_pin_program_ops!(KProbe);
impl_pin_program_ops!(TracePoint);
impl_pin_program_ops!(UProbe);

#[test_log::test]
fn pin_lifecycle() {
    let _netns = NetNsGuard::new().unwrap();
    type P = Xdp;

    let program_name = "pass";
    let attach = |prog: &mut P| prog.attach(c"lo", XdpMode::default()).unwrap();
    let program_pin = "/sys/fs/bpf/aya-xdp-test-prog";
    let link_pin = "/sys/fs/bpf/aya-xdp-test-lo";
    let from_pin = |program_pin: &str| P::from_pin(program_pin, XdpAttachType::Interface).unwrap();

    let kernel_version = KernelVersion::current().unwrap();
    if kernel_version < KernelVersion::new(5, 18, 0) {
        eprintln!(
            "skipping test on kernel {kernel_version:?}, support for BPF_F_XDP_HAS_FRAGS was added in 5.18.0; see https://github.com/torvalds/linux/commit/c2f2cdbef"
        );
        return;
    }
    run_pin_program_lifecycle_test(
        crate::PASS,
        program_name,
        program_pin,
        link_pin,
        from_pin,
        attach,
        Some(|prog: &mut P, pinned: FdLink| {
            prog.attach_to_link(pinned.try_into().unwrap()).unwrap()
        }),
        /* expect_fd_link: */
        true, // xdp fallback is automatic, minimum version unclear.
    );
}

#[expect(clippy::too_many_arguments, reason = "let's see you do better")]
fn run_pin_program_lifecycle_test<P>(
    bpf_image: &[u8],
    program_name: &str,
    program_pin: &str,
    link_pin: &str,
    from_pin: fn(&str) -> P,
    attach: fn(&mut P) -> P::LinkId,
    attach_to_link: Option<fn(&mut P, FdLink) -> P::LinkId>,
    expect_fd_link: bool,
) where
    P: UnloadProgramOps + PinProgramOps,
    P::OwnedLink: TryFrom<FdLink, Error = LinkError> + TryInto<FdLink, Error = LinkError>,
    for<'a> &'a mut Program: TryInto<&'a mut P, Error = ProgramError>,
{
    let mut prog = {
        // 1. Load Program and Pin
        let mut bpf = Ebpf::load(bpf_image).unwrap();
        let prog: &mut P = bpf.program_mut(program_name).unwrap().try_into().unwrap();
        prog.load().unwrap();
        prog.pin(program_pin).unwrap();

        // 2. Load program from bpffs but don't attach it
        let prog = from_pin(program_pin);
        scopeguard::guard(prog, |mut prog| prog.unpin().unwrap())
    };

    let id = prog.id();

    // should still be loaded since prog was pinned
    assert_loaded(id);

    // 3. Load program from bpffs and attach
    {
        let link_id = attach(&mut *prog);
        let link = prog.take_link(link_id).unwrap();
        match link.try_into() {
            Ok(fd_link) => {
                assert!(
                    expect_fd_link,
                    "{program_name}: unexpectedly obtained an fd-backed link when perf-link support is unavailable"
                );
                fd_link.pin(link_pin).unwrap();

                // Unpin the program. It will stay attached since its links were pinned.
                drop(prog);

                // 4. Load a new version of the program, unpin link, and atomically replace old program
                {
                    let link = PinnedLink::from_pin(link_pin).unwrap().unpin().unwrap();
                    // The pin kept the link and its program alive after drop(prog).
                    assert_eq!(link.info().unwrap().program_id(), id);
                    let link: P::OwnedLink = link
                        .try_into()
                        .expect("pinned link should round-trip through FdLink");
                    let link: FdLink = link.try_into().unwrap();
                    if let Some(attach_to_link) = attach_to_link {
                        let mut bpf = Ebpf::load(bpf_image).unwrap();
                        let prog: &mut P =
                            bpf.program_mut(program_name).unwrap().try_into().unwrap();
                        prog.load().unwrap();
                        attach_to_link(prog, link);
                        let replacement_id = prog.id();
                        assert_loaded(replacement_id);
                        drop(bpf);
                        assert_unloaded(replacement_id);
                    }
                }
            }
            Err(err) => {
                assert_matches!(err, LinkError::InvalidLink);
                assert!(
                    !expect_fd_link,
                    "{program_name}: expected an fd-backed link on this kernel"
                );

                // Unpin the program. It will be unloaded since its link was not pinned.
                drop(prog);
            }
        }
    }

    // program should be unloaded
    assert_unloaded(id);
}

#[test_log::test]
fn pin_lifecycle_tracepoint() {
    type P = TracePoint;

    let program_name = "test_tracepoint";
    let attach = |prog: &mut P| prog.attach("syscalls", "sys_enter_kill").unwrap();
    let program_pin = "/sys/fs/bpf/aya-tracepoint-test-prog";
    let link_pin = "/sys/fs/bpf/aya-tracepoint-test-sys-enter-kill";
    let from_pin = |program_pin: &str| P::from_pin(program_pin).unwrap();
    run_pin_program_lifecycle_test(
        crate::TEST,
        program_name,
        program_pin,
        link_pin,
        from_pin,
        attach,
        None,
        is_perf_link_supported().unwrap(), // tracepoint uses perf_attach.
    );
}

#[test_log::test]
fn pin_lifecycle_kprobe() {
    type P = KProbe;

    let program_name = "test_kprobe";
    let attach = |prog: &mut P| prog.attach("try_to_wake_up", 0).unwrap();
    let program_pin = "/sys/fs/bpf/aya-kprobe-test-prog";
    let link_pin = "/sys/fs/bpf/aya-kprobe-test-try-to-wake-up";
    let from_pin = |program_pin: &str| P::from_pin(program_pin, ProbeKind::Entry).unwrap();
    run_pin_program_lifecycle_test(
        crate::TEST,
        program_name,
        program_pin,
        link_pin,
        from_pin,
        attach,
        None,
        is_perf_link_supported().unwrap(), // probe uses perf_attach.
    );
}

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn uprobe_function() {
    core::hint::black_box(uprobe_function);
}

#[test_log::test]
fn pin_lifecycle_uprobe() {
    type P = UProbe;

    let program_name = "test_uprobe";
    let attach = |prog: &mut P| {
        prog.attach(
            ["uprobe_function"],
            "/proc/self/exe",
            UProbeScope::CallingProcess,
        )
        .unwrap()
    };
    let program_pin = "/sys/fs/bpf/aya-uprobe-test-prog";
    let link_pin = "/sys/fs/bpf/aya-uprobe-test-uprobe-function";
    let from_pin = |program_pin: &str| P::from_pin(program_pin, ProbeKind::Entry).unwrap();
    run_pin_program_lifecycle_test(
        crate::TEST,
        program_name,
        program_pin,
        link_pin,
        from_pin,
        attach,
        None,
        is_perf_link_supported().unwrap(), // probe uses perf_attach.
    );

    // Make sure the function isn't optimized out.
    uprobe_function();
}
