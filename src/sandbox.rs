use seccompiler::{BpfProgram, SeccompAction, SeccompFilter};
use std::collections::BTreeMap;

/// Blocked syscalls and their rationale.
#[allow(clippy::unnecessary_cast)]
const BLOCKED_SYSCALLS: &[(&str, i64)] = &[
    ("ptrace", libc::SYS_ptrace as i64),
    ("process_vm_readv", libc::SYS_process_vm_readv as i64),
    ("process_vm_writev", libc::SYS_process_vm_writev as i64),
    ("socket", libc::SYS_socket as i64),
    ("connect", libc::SYS_connect as i64),
    ("bind", libc::SYS_bind as i64),
    ("listen", libc::SYS_listen as i64),
    #[cfg(target_arch = "x86_64")]
    ("accept", libc::SYS_accept as i64),
    ("accept4", libc::SYS_accept4 as i64),
    ("execve", libc::SYS_execve as i64),
    ("execveat", libc::SYS_execveat as i64),
];

#[allow(clippy::unnecessary_cast)]
fn blocked_syscall_numbers() -> BTreeMap<i64, Vec<seccompiler::SeccompRule>> {
    BLOCKED_SYSCALLS
        .iter()
        .map(|(_, nr)| (*nr, vec![]))
        .collect()
}

/// Install a seccomp BPF denylist filter.
///
/// Blocks ptrace, process memory access, networking, and exec syscalls
/// with EPERM. Everything else (file I/O, memory allocation, signals,
/// etc.) is allowed.
pub fn enable() {
    let arch = if cfg!(target_arch = "x86_64") {
        seccompiler::TargetArch::x86_64
    } else if cfg!(target_arch = "aarch64") {
        seccompiler::TargetArch::aarch64
    } else {
        eprintln!("warning: seccomp sandbox not available on this architecture");
        return;
    };

    let rules = blocked_syscall_numbers();

    let filter = match SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        arch,
    ) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("warning: failed to create seccomp filter: {e}");
            return;
        }
    };

    let bpf: BpfProgram = match filter.try_into() {
        Ok(b) => b,
        Err(e) => {
            eprintln!("warning: failed to compile seccomp BPF: {e}");
            return;
        }
    };

    if let Err(e) = seccompiler::apply_filter(&bpf) {
        eprintln!("warning: failed to install seccomp filter: {e}");
    }
}
