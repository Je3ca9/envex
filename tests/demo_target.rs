use std::env;
use std::io::{self, Read};
use std::thread;
use std::time::Duration;

/// Demo target process for envex testing.
///
/// A simple process that sleeps or waits for input — designed to be launched
/// *with* environment variables set externally (by a shell, script, or test
/// harness).  Environment variables must be set before exec because Linux
/// freezes /proc/<pid>/environ at exec time.
///
/// If passed a number as the first argument, sleeps for that many seconds
/// instead of waiting on stdin (useful when backgrounded in shell scripts).
///
/// With --seccomp, installs a BPF filter that blocks ptrace,
/// process_vm_readv, and process_vm_writev with EPERM before sleeping.
/// envex is unaffected because it reads /proc/<pid>/environ via normal
/// file I/O (open + read), not ptrace.
///
/// Usage:
///   DB_PASSWORD=hunter2 GITHUB_TOKEN=ghp_abc123 ./demo_target 30 &
///   envex --pid $!
///   kill $!
///
/// Or use the demo script which injects a full set of fake secrets:
///   tests/demo.sh
fn main() {
    let args: Vec<String> = env::args().collect();
    let use_seccomp = args.iter().any(|a| a == "--seccomp");

    if use_seccomp {
        install_seccomp_filter();
    }

    let pid = std::process::id();
    eprintln!("[demo_target] PID {} ready", pid);

    // If a sleep duration (seconds) is given as arg, use that instead of stdin.
    if let Some(secs) = args
        .iter()
        .filter(|a| *a != "--seccomp")
        .nth(1)
        .and_then(|s| s.parse::<u64>().ok())
    {
        thread::sleep(Duration::from_secs(secs));
    } else {
        let mut buf = [0u8; 1];
        let _ = io::stdin().read(&mut buf);
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_cast)]
fn install_seccomp_filter() {
    use seccompiler::{BpfProgram, SeccompAction, SeccompFilter};
    use std::collections::BTreeMap;

    let arch = if cfg!(target_arch = "x86_64") {
        seccompiler::TargetArch::x86_64
    } else if cfg!(target_arch = "aarch64") {
        seccompiler::TargetArch::aarch64
    } else {
        eprintln!("[demo_target] seccomp: unsupported architecture");
        return;
    };

    // Block ptrace-family syscalls; allow everything else.
    let rules = BTreeMap::from([
        (libc::SYS_ptrace as i64, vec![]),
        (libc::SYS_process_vm_readv as i64, vec![]),
        (libc::SYS_process_vm_writev as i64, vec![]),
    ]);

    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        arch,
    )
    .expect("seccomp filter creation failed");

    let bpf: BpfProgram = filter.try_into().expect("seccomp BPF compilation failed");
    seccompiler::apply_filter(&bpf).expect("seccomp filter install failed");

    eprintln!(
        "[demo_target] seccomp filter active (ptrace, process_vm_readv, process_vm_writev → EPERM)"
    );
}
