use std::collections::HashMap;
use std::fs;

/// Information about a running process.
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,
    pub exe: Option<String>,
    pub cmdline: Option<String>,
    pub uid: Option<u32>,
    pub container_id: Option<String>,
    pub start_time: Option<u64>,
    pub env_vars: Vec<(String, String)>,
}

/// Read environment variables from /proc/[pid]/environ.
/// Returns None if the process is inaccessible.
fn read_environ(pid: u32) -> Option<Vec<(String, String)>> {
    let path = format!("/proc/{}/environ", pid);
    let data = fs::read(&path).ok()?;
    let vars = data
        .split(|&b| b == 0)
        .filter(|chunk| !chunk.is_empty())
        .filter_map(|chunk| {
            let s = String::from_utf8_lossy(chunk);
            let (key, value) = s.split_once('=')?;
            Some((key.to_string(), value.to_string()))
        })
        .collect();
    Some(vars)
}

/// Read the process command name from /proc/[pid]/comm.
fn read_comm(pid: u32) -> Option<String> {
    let path = format!("/proc/{}/comm", pid);
    fs::read_to_string(&path).ok().map(|s| s.trim().to_string())
}

/// Read the executable path from /proc/[pid]/exe.
fn read_exe(pid: u32) -> Option<String> {
    let path = format!("/proc/{}/exe", pid);
    fs::read_link(&path)
        .ok()
        .and_then(|p| p.to_str().map(String::from))
}

/// Read the full command line from /proc/[pid]/cmdline.
fn read_cmdline(pid: u32) -> Option<String> {
    let path = format!("/proc/{}/cmdline", pid);
    let data = fs::read(&path).ok()?;
    if data.is_empty() {
        return None;
    }
    let args: Vec<String> = data
        .split(|&b| b == 0)
        .filter(|chunk| !chunk.is_empty())
        .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
        .collect();
    if args.is_empty() {
        return None;
    }
    Some(args.join(" "))
}

/// Read UID and PPID from /proc/[pid]/status in a single read.
fn read_status(pid: u32) -> (Option<u32>, Option<u32>) {
    let path = format!("/proc/{}/status", pid);
    let content = match fs::read_to_string(&path) {
        Ok(c) => c,
        Err(_) => return (None, None),
    };
    let mut uid = None;
    let mut ppid = None;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            uid = rest.split_whitespace().next().and_then(|s| s.parse().ok());
        } else if let Some(rest) = line.strip_prefix("PPid:") {
            ppid = rest.trim().parse().ok();
        }
        if uid.is_some() && ppid.is_some() {
            break;
        }
    }
    (uid, ppid)
}

/// Read the process start time (clock ticks since boot) from /proc/[pid]/stat.
/// Field 22 (1-indexed) is starttime.
fn read_start_time(pid: u32) -> Option<u64> {
    let path = format!("/proc/{}/stat", pid);
    let content = fs::read_to_string(&path).ok()?;
    // The comm field (field 2) is wrapped in parens and may contain spaces.
    // Find the last ')' to skip past it.
    let after_comm = content.rfind(')')? + 1;
    // Fields after comm start at field 3. starttime is field 22, so index 19 after comm.
    let fields: Vec<&str> = content[after_comm..].split_whitespace().collect();
    // field 3 = index 0, field 22 = index 19
    fields.get(19)?.parse().ok()
}

/// Read the container ID from /proc/[pid]/cgroup.
/// Looks for docker, containerd, podman, or k8s cgroup paths.
fn read_container_id(pid: u32) -> Option<String> {
    let path = format!("/proc/{}/cgroup", pid);
    let content = fs::read_to_string(&path).ok()?;
    for line in content.lines() {
        // v2: "0::/system.slice/docker-<id>.scope" or "0::/kubepods/...<id>"
        // v1: "...:cpuset:/docker/<id>" or "...:memory:/kubepods/.../pod<uid>/<id>"
        for segment in line.rsplit('/') {
            let segment = segment
                .strip_prefix("docker-")
                .or_else(|| segment.strip_prefix("cri-containerd-"))
                .or_else(|| segment.strip_prefix("crio-"))
                .map(|s| s.strip_suffix(".scope").unwrap_or(s))
                .unwrap_or(segment);
            // Container IDs are 64-char hex (docker/containerd) or 12-char short IDs
            if segment.len() >= 12 && segment.chars().all(|c| c.is_ascii_hexdigit()) {
                // Return first 12 chars as short ID
                return Some(segment[..12].to_string());
            }
        }
    }
    None
}

/// Build a UID → username map from /etc/passwd.
pub fn load_usernames() -> HashMap<u32, String> {
    let mut map = HashMap::new();
    if let Ok(content) = fs::read_to_string("/etc/passwd") {
        for line in content.lines() {
            // format: name:x:uid:gid:gecos:home:shell
            let fields: Vec<&str> = line.splitn(4, ':').collect();
            if fields.len() >= 3
                && let Ok(uid) = fields[2].parse::<u32>()
            {
                map.insert(uid, fields[0].to_string());
            }
        }
    }
    map
}

/// Fill in deferred metadata (exe, cmdline, start_time, container_id) for a
/// process.  Call this only for processes that produced findings to minimise
/// `/proc` touches and reduce the tool's forensic footprint.
pub fn enrich(proc: &mut ProcessInfo) {
    proc.exe = read_exe(proc.pid);
    proc.cmdline = read_cmdline(proc.pid);
    proc.start_time = read_start_time(proc.pid);
    proc.container_id = read_container_id(proc.pid);
}

/// Enumerate all processes from /proc and read their environment variables.
/// Silently skips processes that are inaccessible (permission denied, exited, etc.).
///
/// Only reads environ, comm, and status per PID.  Heavier metadata (exe,
/// cmdline, stat, cgroup) is deferred to [`enrich`] so processes without
/// findings never cause additional `/proc` reads.
pub fn enumerate_processes() -> Vec<ProcessInfo> {
    let mut procs = Vec::new();
    let entries = match fs::read_dir("/proc") {
        Ok(e) => e,
        Err(_) => return procs,
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let pid: u32 = match name_str.parse() {
            Ok(p) => p,
            Err(_) => continue,
        };
        let env_vars = match read_environ(pid) {
            Some(v) if !v.is_empty() => v,
            _ => continue,
        };
        let comm = read_comm(pid).unwrap_or_else(|| "unknown".to_string());
        let (uid, ppid) = read_status(pid);
        procs.push(ProcessInfo {
            pid,
            ppid,
            name: comm,
            exe: None,
            cmdline: None,
            uid,
            container_id: None,
            start_time: None,
            env_vars,
        });
    }
    procs.sort_by_key(|p| p.pid);
    procs
}
