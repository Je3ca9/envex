use std::collections::BTreeMap;
use std::io::Write;

use colored::Colorize;

use crate::cli::OutputFormat;

use crate::detect::Detection;
use crate::process::ProcessInfo;
use crate::rules::Confidence;

// ---------------------------------------------------------------------------
// A fully assembled finding for one env var in one process
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, serde::Serialize)]
pub struct Finding {
    pub pid: u32,
    pub process: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ppid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_time: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    pub name: String,
    pub value: String,
    pub confidence: Confidence,
    pub detections: Vec<Detection>,
}

impl Finding {
    /// The overall confidence is the maximum across all detections.
    pub fn confidence(detections: &[Detection]) -> Confidence {
        detections
            .iter()
            .map(|d| d.confidence)
            .max()
            .unwrap_or(Confidence::Low)
    }
}

// ---------------------------------------------------------------------------
// Redaction
// ---------------------------------------------------------------------------

/// Redact a value, showing first 4 and last 4 characters.
pub fn redact(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 12 {
        return "*".repeat(chars.len());
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{}{}{}", head, "*".repeat(chars.len() - 8), tail,)
}

// ---------------------------------------------------------------------------
// Banner
// ---------------------------------------------------------------------------

pub fn print_banner() {
    let banner = r#"
  ___  _ ____   _____  __
 / _ \| '_ \ \ / / _ \ \/ /
|  __/| | | \ V /  __/>  <
 \___||_| |_|\_/ \___/_/\_\
"#;
    eprintln!("{}", banner.bold());
}

// ---------------------------------------------------------------------------
// Text output
// ---------------------------------------------------------------------------

pub fn write_findings_text(out: &mut dyn Write, findings: &[Finding], redact_values: bool) {
    if findings.is_empty() {
        let _ = writeln!(out, "{}", "No secrets detected.".dimmed());
        return;
    }

    // Group findings by PID
    struct ProcessGroup<'a> {
        pid: u32,
        process: &'a str,
        exe: Option<&'a str>,
        uid: Option<u32>,
        username: Option<&'a str>,
        container_id: Option<&'a str>,
        findings: Vec<&'a Finding>,
    }

    let mut grouped: Vec<ProcessGroup> = Vec::new();
    for f in findings {
        if let Some(g) = grouped.iter_mut().find(|g| g.pid == f.pid) {
            g.findings.push(f);
        } else {
            grouped.push(ProcessGroup {
                pid: f.pid,
                process: &f.process,
                exe: f.exe.as_deref(),
                uid: f.uid,
                username: f.username.as_deref(),
                container_id: f.container_id.as_deref(),
                findings: vec![f],
            });
        }
    }

    for ProcessGroup {
        pid,
        process,
        exe,
        uid,
        username,
        container_id,
        findings: group,
    } in &grouped
    {
        // Process header
        let uid_str = match (uid, username) {
            (Some(u), Some(name)) => format!(" uid={}({})", u, name),
            (Some(u), None) => format!(" uid={}", u),
            _ => String::new(),
        };
        let ctr_str = match container_id {
            Some(id) => format!(" container={}", id),
            None => String::new(),
        };
        let exe_str = match exe {
            Some(path) => format!(" ({})", path),
            None => String::new(),
        };
        let _ = writeln!(
            out,
            "{} {} {}{}{}{}",
            "PID".bold(),
            pid.to_string().bold().white(),
            process.bold().cyan(),
            exe_str.dimmed(),
            uid_str.dimmed(),
            ctr_str.dimmed(),
        );

        for f in group {
            let conf_colored = match f.confidence {
                Confidence::High => format!(" {} ", f.confidence)
                    .on_red()
                    .white()
                    .bold()
                    .to_string(),
                Confidence::Medium => format!(" {} ", f.confidence)
                    .on_yellow()
                    .black()
                    .bold()
                    .to_string(),
                Confidence::Low => format!(" {} ", f.confidence).on_cyan().black().to_string(),
            };

            let val_display = if redact_values {
                redact(&f.value)
            } else {
                f.value.clone()
            };

            let rules: Vec<String> = f
                .detections
                .iter()
                .map(|d| format!("{} ({})", d.description, d.source))
                .collect();

            let _ = writeln!(
                out,
                "  {} {}{}{} {}",
                conf_colored,
                f.name.bold().yellow(),
                "=".dimmed(),
                val_display.dimmed(),
                rules.join(", ").dimmed(),
            );
        }
        let _ = writeln!(out);
    }
}

// ---------------------------------------------------------------------------
// Summary footer
// ---------------------------------------------------------------------------

pub fn write_summary(
    out: &mut dyn Write,
    findings: &[Finding],
    total_processes: usize,
    total_vars: usize,
) {
    let high = findings
        .iter()
        .filter(|f| f.confidence == Confidence::High)
        .count();
    let med = findings
        .iter()
        .filter(|f| f.confidence == Confidence::Medium)
        .count();
    let low = findings
        .iter()
        .filter(|f| f.confidence == Confidence::Low)
        .count();

    let _ = writeln!(out, "{}", "─".repeat(60).dimmed());
    let _ = writeln!(
        out,
        "Scanned {} processes, {} env vars",
        total_processes.to_string().bold(),
        total_vars.to_string().bold(),
    );
    let _ = writeln!(
        out,
        "Findings: {} high, {} medium, {} low",
        high.to_string().red().bold(),
        med.to_string().yellow().bold(),
        low.to_string().cyan(),
    );
}

// ---------------------------------------------------------------------------
// JSON output
// ---------------------------------------------------------------------------

pub fn write_findings_json(out: &mut dyn Write, findings: &[Finding]) {
    match serde_json::to_string_pretty(findings) {
        Ok(json) => {
            let _ = writeln!(out, "{}", json);
        }
        Err(e) => eprintln!("error serializing JSON: {}", e),
    }
}

/// JSON output with values redacted.
pub fn write_findings_json_redacted(out: &mut dyn Write, findings: &[Finding]) {
    let redacted: Vec<serde_json::Value> = findings
        .iter()
        .map(|f| {
            let mut v = serde_json::to_value(f).unwrap_or_default();
            if let Some(obj) = v.as_object_mut() {
                obj.insert(
                    "value".to_string(),
                    serde_json::Value::String(redact(&f.value)),
                );
            }
            v
        })
        .collect();
    match serde_json::to_string_pretty(&redacted) {
        Ok(json) => {
            let _ = writeln!(out, "{}", json);
        }
        Err(e) => eprintln!("error serializing JSON: {}", e),
    }
}

// ---------------------------------------------------------------------------
// JSONL output (one JSON object per line)
// ---------------------------------------------------------------------------

pub fn write_findings_jsonl(out: &mut dyn Write, findings: &[Finding], redact_values: bool) {
    for f in findings {
        let val = if redact_values {
            let mut v = serde_json::to_value(f).unwrap_or_default();
            if let Some(obj) = v.as_object_mut() {
                obj.insert(
                    "value".to_string(),
                    serde_json::Value::String(redact(&f.value)),
                );
            }
            v
        } else {
            serde_json::to_value(f).unwrap_or_default()
        };
        if let Ok(line) = serde_json::to_string(&val) {
            let _ = writeln!(out, "{}", line);
        }
    }
}

pub fn write_dedup_jsonl(out: &mut dyn Write, deduped: &[DedupFinding], redact_values: bool) {
    for df in deduped {
        let val = if redact_values {
            let mut v = serde_json::to_value(df).unwrap_or_default();
            if let Some(obj) = v.as_object_mut() {
                obj.insert(
                    "value".to_string(),
                    serde_json::Value::String(redact(&df.value)),
                );
            }
            v
        } else {
            serde_json::to_value(df).unwrap_or_default()
        };
        if let Ok(line) = serde_json::to_string(&val) {
            let _ = writeln!(out, "{}", line);
        }
    }
}

// ---------------------------------------------------------------------------
// CSV output
// ---------------------------------------------------------------------------

/// Escape a field for CSV: wrap in double-quotes, doubling any internal quotes.
fn csv_escape(s: &str) -> String {
    if s.contains('"') || s.contains(',') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub fn write_findings_csv(out: &mut dyn Write, findings: &[Finding], redact_values: bool) {
    let _ = writeln!(
        out,
        "pid,ppid,process,exe,cmdline,uid,username,container_id,start_time,name,value,confidence,rules"
    );
    for f in findings {
        let uid_str = f.uid.map_or(String::new(), |u| u.to_string());
        let ppid_str = f.ppid.map_or(String::new(), |p| p.to_string());
        let start_str = f.start_time.map_or(String::new(), |t| t.to_string());
        let uname = f.username.as_deref().unwrap_or("");
        let ctr = f.container_id.as_deref().unwrap_or("");
        let exe = f.exe.as_deref().unwrap_or("");
        let cmdline = f.cmdline.as_deref().unwrap_or("");
        let val = if redact_values {
            redact(&f.value)
        } else {
            f.value.clone()
        };
        let rule_list: Vec<String> = f
            .detections
            .iter()
            .map(|d| format!("{}({})", d.rule_id, d.source))
            .collect();
        let _ = writeln!(
            out,
            "{},{},{},{},{},{},{},{},{},{},{},{},{}",
            f.pid,
            ppid_str,
            csv_escape(&f.process),
            csv_escape(exe),
            csv_escape(cmdline),
            uid_str,
            csv_escape(uname),
            csv_escape(ctr),
            start_str,
            csv_escape(&f.name),
            csv_escape(&val),
            f.confidence,
            csv_escape(&rule_list.join(";")),
        );
    }
}

// ---------------------------------------------------------------------------
// Dedup scan mode: group identical findings across processes
// ---------------------------------------------------------------------------

/// Reference to a process that contains a given secret.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ProcessRef {
    pub pid: u32,
    pub process: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ppid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_time: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
}

/// A deduplicated finding: one unique (name, value) with all processes that share it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DedupFinding {
    pub name: String,
    pub value: String,
    pub confidence: Confidence,
    pub detections: Vec<Detection>,
    pub processes: Vec<ProcessRef>,
}

/// Group findings by (name, value), merging process references.
/// Results sorted by confidence descending, then process count descending.
pub fn dedup_findings(findings: &[Finding]) -> Vec<DedupFinding> {
    use std::collections::HashMap;

    // Key: (name, value) → index into deduped vec
    let mut map: HashMap<(String, String), usize> = HashMap::new();
    let mut deduped: Vec<DedupFinding> = Vec::new();

    for f in findings {
        let key = (f.name.clone(), f.value.clone());
        if let Some(&idx) = map.get(&key) {
            deduped[idx].processes.push(ProcessRef {
                pid: f.pid,
                process: f.process.clone(),
                exe: f.exe.clone(),
                cmdline: f.cmdline.clone(),
                uid: f.uid,
                username: f.username.clone(),
                ppid: f.ppid,
                start_time: f.start_time,
                container_id: f.container_id.clone(),
            });
            // Keep the highest confidence / most detections
            if f.confidence > deduped[idx].confidence {
                deduped[idx].confidence = f.confidence;
                deduped[idx].detections = f.detections.clone();
            }
        } else {
            let idx = deduped.len();
            map.insert(key, idx);
            deduped.push(DedupFinding {
                name: f.name.clone(),
                value: f.value.clone(),
                confidence: f.confidence,
                detections: f.detections.clone(),
                processes: vec![ProcessRef {
                    pid: f.pid,
                    process: f.process.clone(),
                    exe: f.exe.clone(),
                    cmdline: f.cmdline.clone(),
                    uid: f.uid,
                    username: f.username.clone(),
                    ppid: f.ppid,
                    start_time: f.start_time,
                    container_id: f.container_id.clone(),
                }],
            });
        }
    }

    deduped.sort_by(|a, b| {
        b.confidence
            .cmp(&a.confidence)
            .then(b.processes.len().cmp(&a.processes.len()))
            .then(a.name.cmp(&b.name))
    });

    deduped
}

pub fn write_dedup_text(out: &mut dyn Write, deduped: &[DedupFinding], redact_values: bool) {
    if deduped.is_empty() {
        let _ = writeln!(out, "{}", "No secrets detected.".dimmed());
        return;
    }

    for df in deduped {
        let conf_colored = match df.confidence {
            Confidence::High => format!(" {} ", df.confidence)
                .on_red()
                .white()
                .bold()
                .to_string(),
            Confidence::Medium => format!(" {} ", df.confidence)
                .on_yellow()
                .black()
                .bold()
                .to_string(),
            Confidence::Low => format!(" {} ", df.confidence).on_cyan().black().to_string(),
        };

        let val_display = if redact_values {
            redact(&df.value)
        } else {
            df.value.clone()
        };

        let rules: Vec<String> = df
            .detections
            .iter()
            .map(|d| format!("{} ({})", d.description, d.source))
            .collect();

        let _ = writeln!(
            out,
            "{} {}{}{} {}",
            conf_colored,
            df.name.bold().yellow(),
            "=".dimmed(),
            val_display.dimmed(),
            rules.join(", ").dimmed(),
        );

        let pid_list: Vec<String> = df
            .processes
            .iter()
            .map(|p| {
                let mut s = format!("{} ({})", p.pid, p.process);
                if let Some(ref exe) = p.exe {
                    s.push_str(&format!(" {}", exe));
                }
                match (p.uid, &p.username) {
                    (Some(u), Some(name)) => s.push_str(&format!(" uid={}({})", u, name)),
                    (Some(u), None) => s.push_str(&format!(" uid={}", u)),
                    _ => {}
                }
                if let Some(ref ctr) = p.container_id {
                    s.push_str(&format!(" [{}]", ctr));
                }
                s
            })
            .collect();

        let _ = writeln!(
            out,
            "  {} {} {}",
            "seen in".dimmed(),
            df.processes.len().to_string().bold().white(),
            if df.processes.len() == 1 {
                "process:".dimmed()
            } else {
                "processes:".dimmed()
            },
        );
        for pid_str in &pid_list {
            let _ = writeln!(out, "    {}", pid_str.dimmed());
        }
        let _ = writeln!(out);
    }
}

pub fn write_dedup_summary(
    out: &mut dyn Write,
    deduped: &[DedupFinding],
    total_findings: usize,
    total_processes: usize,
    total_vars: usize,
) {
    let high = deduped
        .iter()
        .filter(|f| f.confidence == Confidence::High)
        .count();
    let med = deduped
        .iter()
        .filter(|f| f.confidence == Confidence::Medium)
        .count();
    let low = deduped
        .iter()
        .filter(|f| f.confidence == Confidence::Low)
        .count();

    let _ = writeln!(out, "{}", "─".repeat(60).dimmed());
    let _ = writeln!(
        out,
        "Scanned {} processes, {} env vars",
        total_processes.to_string().bold(),
        total_vars.to_string().bold(),
    );
    let _ = writeln!(
        out,
        "Unique secrets: {} ({} total occurrences across processes)",
        deduped.len().to_string().bold(),
        total_findings.to_string().bold(),
    );
    let _ = writeln!(
        out,
        "Findings: {} high, {} medium, {} low",
        high.to_string().red().bold(),
        med.to_string().yellow().bold(),
        low.to_string().cyan(),
    );
}

pub fn write_dedup_json(out: &mut dyn Write, deduped: &[DedupFinding]) {
    match serde_json::to_string_pretty(deduped) {
        Ok(json) => {
            let _ = writeln!(out, "{}", json);
        }
        Err(e) => eprintln!("error serializing JSON: {}", e),
    }
}

pub fn write_dedup_json_redacted(out: &mut dyn Write, deduped: &[DedupFinding]) {
    let redacted: Vec<serde_json::Value> = deduped
        .iter()
        .map(|f| {
            let mut v = serde_json::to_value(f).unwrap_or_default();
            if let Some(obj) = v.as_object_mut() {
                obj.insert(
                    "value".to_string(),
                    serde_json::Value::String(redact(&f.value)),
                );
            }
            v
        })
        .collect();
    match serde_json::to_string_pretty(&redacted) {
        Ok(json) => {
            let _ = writeln!(out, "{}", json);
        }
        Err(e) => eprintln!("error serializing JSON: {}", e),
    }
}

pub fn write_dedup_csv(out: &mut dyn Write, deduped: &[DedupFinding], redact_values: bool) {
    let _ = writeln!(out, "name,value,confidence,rules,process_count,pids");
    for df in deduped {
        let val = if redact_values {
            redact(&df.value)
        } else {
            df.value.clone()
        };
        let rule_list: Vec<String> = df
            .detections
            .iter()
            .map(|d| format!("{}({})", d.rule_id, d.source))
            .collect();
        let pid_list: Vec<String> = df
            .processes
            .iter()
            .map(|p| {
                let mut s = format!("{}({})", p.pid, p.process);
                match (p.uid, &p.username) {
                    (Some(u), Some(name)) => s.push_str(&format!(":{}({})", u, name)),
                    (Some(u), None) => s.push_str(&format!(":{}", u)),
                    _ => {}
                }
                s
            })
            .collect();
        let _ = writeln!(
            out,
            "{},{},{},{},{},{}",
            csv_escape(&df.name),
            csv_escape(&val),
            df.confidence,
            csv_escape(&rule_list.join(";")),
            df.processes.len(),
            csv_escape(&pid_list.join(";")),
        );
    }
}

// ---------------------------------------------------------------------------
// Dump mode: de-duplicated env var listing
// ---------------------------------------------------------------------------

/// Dump entry for JSON serialization.
#[derive(serde::Serialize)]
struct DumpEntry {
    name: String,
    value: String,
    pids: Vec<DumpPid>,
}

#[derive(serde::Serialize)]
struct DumpPid {
    pid: u32,
    process: String,
}

/// Collect de-duplicated env vars.  Returns (entries, unique_count, proc_count, var_count).
fn collect_dump(
    processes: &[ProcessInfo],
    pid_filter: Option<u32>,
    name_filter: Option<&str>,
    redact_values: bool,
) -> (Vec<DumpEntry>, usize, usize, usize) {
    let mut vars: BTreeMap<String, BTreeMap<String, Vec<(u32, String)>>> = BTreeMap::new();
    let mut proc_count = 0;
    let mut var_count = 0;

    for proc in processes {
        if let Some(target_pid) = pid_filter
            && proc.pid != target_pid
        {
            continue;
        }
        if let Some(nf) = name_filter
            && !proc.name.to_lowercase().contains(&nf.to_lowercase())
        {
            continue;
        }
        proc_count += 1;
        var_count += proc.env_vars.len();

        for (name, value) in &proc.env_vars {
            vars.entry(name.clone())
                .or_default()
                .entry(value.clone())
                .or_default()
                .push((proc.pid, proc.name.clone()));
        }
    }

    let unique = vars.len();
    let mut entries = Vec::new();
    for (name, values) in &vars {
        for (value, pids) in values {
            let display_val = if redact_values {
                redact(value)
            } else {
                value.clone()
            };
            let pid_entries: Vec<DumpPid> = pids
                .iter()
                .map(|(p, n)| DumpPid {
                    pid: *p,
                    process: n.clone(),
                })
                .collect();
            entries.push(DumpEntry {
                name: name.clone(),
                value: display_val,
                pids: pid_entries,
            });
        }
    }

    (entries, unique, proc_count, var_count)
}

/// Write all environment variables de-duplicated across processes.
/// Respects the output format (text/json/csv).
pub fn write_dump(
    out: &mut dyn Write,
    processes: &[ProcessInfo],
    pid_filter: Option<u32>,
    name_filter: Option<&str>,
    redact_values: bool,
    format: OutputFormat,
) {
    let (entries, unique_vars, proc_count, var_count) =
        collect_dump(processes, pid_filter, name_filter, redact_values);

    match format {
        OutputFormat::Json => match serde_json::to_string_pretty(&entries) {
            Ok(json) => {
                let _ = writeln!(out, "{}", json);
            }
            Err(e) => eprintln!("error serializing JSON: {}", e),
        },
        OutputFormat::Csv => {
            let _ = writeln!(out, "name,value,pids");
            for e in &entries {
                let pid_list: Vec<String> = e
                    .pids
                    .iter()
                    .map(|p| format!("{}({})", p.pid, p.process))
                    .collect();
                let _ = writeln!(
                    out,
                    "{},{},{}",
                    csv_escape(&e.name),
                    csv_escape(&e.value),
                    csv_escape(&pid_list.join(";")),
                );
            }
        }
        _ => {
            // Default text: TSV
            for e in &entries {
                let pid_list: Vec<String> = e
                    .pids
                    .iter()
                    .map(|p| format!("{}({})", p.pid, p.process))
                    .collect();
                let _ = writeln!(out, "{}\t{}\t[{}]", e.name, e.value, pid_list.join(", "));
            }
        }
    }

    eprintln!(
        "\n{} unique variables across {} processes ({} total entries)",
        unique_vars, proc_count, var_count,
    );
}

// ---------------------------------------------------------------------------
// SARIF output (OASIS SARIF v2.1.0)
// ---------------------------------------------------------------------------

/// Write findings in SARIF 2.1.0 format for integration with GitHub Code
/// Scanning, VS Code, and other SARIF-consuming tools.
pub fn write_sarif(out: &mut dyn Write, findings: &[Finding], redact_values: bool) {
    // Collect unique rules
    let mut rule_ids: Vec<String> = Vec::new();
    let mut rule_map: std::collections::HashMap<String, &Detection> =
        std::collections::HashMap::new();
    for f in findings {
        for d in &f.detections {
            if !rule_map.contains_key(&d.rule_id) {
                rule_ids.push(d.rule_id.clone());
                rule_map.insert(d.rule_id.clone(), d);
            }
        }
    }

    let rules: Vec<serde_json::Value> = rule_ids
        .iter()
        .map(|id| {
            let d = rule_map[id];
            serde_json::json!({
                "id": d.rule_id,
                "shortDescription": { "text": d.description },
                "defaultConfiguration": {
                    "level": match d.confidence {
                        Confidence::High => "error",
                        Confidence::Medium => "warning",
                        Confidence::Low => "note",
                    }
                }
            })
        })
        .collect();

    let results: Vec<serde_json::Value> = findings
        .iter()
        .map(|f| {
            let val = if redact_values {
                redact(&f.value)
            } else {
                f.value.clone()
            };
            let rule_list: Vec<String> = f.detections.iter().map(|d| d.rule_id.clone()).collect();
            let primary_rule = rule_list.first().cloned().unwrap_or_default();
            let rule_index = rule_ids
                .iter()
                .position(|r| r == &primary_rule)
                .unwrap_or(0);

            let exe_str = f.exe.as_deref().unwrap_or("unknown");
            let message = format!(
                "Secret detected: {}={} in process {} (PID {})",
                f.name, val, f.process, f.pid,
            );

            serde_json::json!({
                "ruleId": primary_rule,
                "ruleIndex": rule_index,
                "level": match f.confidence {
                    Confidence::High => "error",
                    Confidence::Medium => "warning",
                    Confidence::Low => "note",
                },
                "message": { "text": message },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": format!("/proc/{}/environ", f.pid),
                            "uriBaseId": "ROOTPATH"
                        }
                    },
                    "logicalLocations": [{
                        "name": f.name,
                        "fullyQualifiedName": format!("{}:{}:{}", f.process, f.pid, f.name),
                        "kind": "variable"
                    }]
                }],
                "properties": {
                    "pid": f.pid,
                    "process": f.process,
                    "exe": exe_str,
                    "uid": f.uid,
                    "confidence": format!("{}", f.confidence),
                    "rules": rule_list,
                }
            })
        })
        .collect();

    let sarif = serde_json::json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "envex",
                    "informationUri": "https://github.com/bcoles/envex",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules
                }
            },
            "results": results
        }]
    });

    match serde_json::to_string_pretty(&sarif) {
        Ok(json) => {
            let _ = writeln!(out, "{}", json);
        }
        Err(e) => eprintln!("error serializing SARIF: {}", e),
    }
}
