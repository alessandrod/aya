//! Integration test for `bpf_printk` argument passing.
//!
//! This test verifies that `PrintkArg` correctly passes values to
//! `bpf_trace_printk` and `bpf_trace_vprintk`. It reads trace events from
//! `trace_pipe` to verify that `bpf-printk()`-ed values match.
//!
//! NOTE: This test requires that no other process is opening `trace_pipe`, as
//! that would prevent this test from opening the file. The kernel makes sure
//! that only one instance of open fd refers to the file across the system.

use std::{
    fs::File,
    io::{ErrorKind, Read as _, Write as _},
    os::unix::fs::OpenOptionsExt as _,
    path::Path,
};

use aya::{
    Ebpf,
    programs::{UProbe, uprobe::UProbeScope},
    util::KernelVersion,
};
use integration_common::printk::{
    MARKER, TEST_CHAR, TEST_I8, TEST_I16, TEST_I32, TEST_I64, TEST_ISIZE, TEST_U8, TEST_U16,
    TEST_U32, TEST_U64, TEST_USIZE,
};
use rstest::rstest;
use tokio::{
    io::{Interest, unix::AsyncFd},
    time::{Duration, timeout},
};

#[expect(clippy::useless_format, reason = "symmetry")]
#[rstest]
#[case::few(
    None,
    "test_bpf_printk",
    [
        format!("{MARKER}"),
        format!("{MARKER}_CHAR_AS_U32:{:x}", TEST_CHAR as u32),
        format!("{MARKER}_U8:{TEST_U8}"),
        format!("{MARKER}_U16:{TEST_U16}"),
        format!("{MARKER}_U32:{TEST_U32:x}"),
        format!("{MARKER}_U64:{TEST_U64:x}"),
        format!("{MARKER}_USIZE:{TEST_USIZE}"),
        format!("{MARKER}_I8:{TEST_I8}"),
        format!("{MARKER}_I16:{TEST_I16}"),
        format!("{MARKER}_I32:{TEST_I32:x}"),
        format!("{MARKER}_I64:{TEST_I64:x}"),
        format!("{MARKER}_ISIZE:{TEST_ISIZE}"),
        format!("{MARKER}_MULTI_printk:{TEST_U8:x},{TEST_I32:x}"),
    ])]
// bpf_trace_vprintk was added in Linux 5.16; see
// https://docs.ebpf.io/linux/helper-function/bpf_trace_vprintk/.
#[case::many(
    Some(("bpf_trace_vprintk", KernelVersion::new(5, 16, 0))),
    "test_bpf_printk_for_many_args",
    [
        format!("{MARKER}_MULTI_vprintk:{TEST_U8},{TEST_U16},{TEST_I8},{TEST_I16}")
    ])]
#[test_attr(tokio::test)]
async fn bpf_printk<const N: usize>(
    #[case] minimum_kernel_version: Option<(&str, KernelVersion)>,
    #[case] bpf_program_name: &str,
    #[case] expected: [String; N],
) {
    if let Some((helper_name, minimum_kernel_version)) = minimum_kernel_version {
        let kernel_version = KernelVersion::current().unwrap();
        if kernel_version < minimum_kernel_version {
            eprintln!(
                "skipping test on kernel {kernel_version:?}, {helper_name} was introduced in {minimum_kernel_version:?}"
            );
            return;
        }
    }

    let _lock = super::lock_tracefs("printk");
    let mut ebpf = Ebpf::load(crate::PRINTK_TEST).unwrap();
    let prog: &mut UProbe = ebpf
        .program_mut(bpf_program_name)
        .unwrap()
        .try_into()
        .unwrap();
    prog.load().unwrap();
    prog.attach(
        ["trigger_bpf_printk"],
        "/proc/self/exe",
        UProbeScope::CallingProcess,
    )
    .unwrap();

    let tracefs_mount = "/sys/kernel/debug/tracing";
    let tracefs_mount = Path::new(tracefs_mount);

    // Loading a program that uses either printk helper schedules a kernel
    // worker to enable the event. Enable it synchronously before the trigger.
    // Older kernels write directly to the trace buffer without this event.
    let enable = tracefs_mount.join("events/bpf_trace/bpf_trace_printk/enable");
    match File::options().write(true).open(enable) {
        Ok(mut file) => file.write_all(b"1").unwrap(),
        Err(err) => assert_eq!(
            err.kind(),
            ErrorKind::NotFound,
            "failed to open the printk event: {err}"
        ),
    }

    // Opening for writing with the O_TRUNC flag clears the buffer: make sure there is no
    // traces emitted by the previous run of this test that might have been left unconsumed
    // Reference: https://docs.kernel.org/6.18/trace/ftrace.html#the-file-system
    let trace_path = tracefs_mount.join("trace");
    File::options()
        .write(true)
        .truncate(true)
        .open(&trace_path)
        .unwrap_or_else(|err| {
            panic!(
                "failed to open trace path: {}: {err:?}",
                trace_path.display()
            )
        });

    let trace_pipe_path = tracefs_mount.join("trace_pipe");
    let pipe = File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&trace_pipe_path)
        .unwrap_or_else(|err| {
            panic!(
                "failed to open trace pipe path: {}: {err:?}",
                trace_pipe_path.display()
            )
        });

    // SAFETY: The File owns its FD, and reading does not close or replace it.
    let mut pipe = unsafe { AsyncFd::register_with_interest(pipe, Interest::READABLE) }.unwrap();

    let mut trace_lines = Vec::new();
    let mut read_buf = String::new();

    trigger_bpf_printk();

    let result = timeout(Duration::from_secs(5), async {
        while trace_lines.len() != expected.len() {
            let mut guard = pipe
                .readable_mut()
                .await
                .expect("error waiting for trace_pipe");
            match guard.get_inner_mut().read_to_string(&mut read_buf) {
                Ok(n) => {
                    panic!("trace_pipe EOF: n={n}");
                }
                Err(err) => {
                    assert_eq!(
                        err.kind(),
                        ErrorKind::WouldBlock,
                        "error reading trace_pipe: {err:?}"
                    );
                }
            }
            guard.clear_ready();

            loop {
                let buf = read_buf.as_str();
                let Some(start) = buf.find(MARKER) else { break };
                let buf = &buf[start..];
                let Some(end) = buf.find('\n') else { break };
                let buf = &buf[..end];

                trace_lines.push(buf.to_string());

                read_buf.drain(..=(start + end));
            }
            // Discard unrelated lines.
            while let Some(i) = read_buf.find('\n') {
                read_buf.drain(..=i);
            }
        }
    })
    .await;

    assert_eq!(trace_lines, expected, "timeout={}", result.is_ok());
}

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn trigger_bpf_printk() {
    core::hint::black_box(());
}
