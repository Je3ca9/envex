mod cli;
mod detect;
mod output;
mod process;
mod rules;
mod sandbox;

use clap::{CommandFactory, Parser};
use clap_complete::generate;
use std::collections::HashSet;
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use cli::{Cli, ConfidenceLevel, OutputFormat};
use detect::Engine;
use output::Finding;
use rules::Confidence;

/// Run a single scan pass.  Returns the findings vec.
fn scan_once(
    engine: &Engine,
    cli: &Cli,
    min_confidence: Confidence,
    out: &mut dyn Write,
    mut seen_pids: Option<&mut HashSet<u32>>,
) -> Vec<Finding> {
    let usernames = process::load_usernames();
    let mut processes = process::enumerate_processes();

    let fmt = cli.format;
    let is_json = fmt == OutputFormat::Json;
    let is_jsonl = fmt == OutputFormat::Jsonl;
    let is_csv = fmt == OutputFormat::Csv;
    let is_sarif = fmt == OutputFormat::Sarif;

    // --- Dump mode ---
    if cli.dump {
        output::write_dump(
            &mut *out,
            &processes,
            cli.pid,
            cli.process_name.as_deref(),
            cli.redact,
            fmt,
        );
        let _ = out.flush();
        return vec![];
    }

    let excluded_pids: HashSet<u32> = cli.exclude_pid.iter().copied().collect();
    let own_pid = std::process::id();

    let mut findings: Vec<Finding> = Vec::new();
    let mut total_processes = 0;
    let mut total_vars = 0;

    // --- Phase 1: scan with minimal /proc reads (environ + comm + status) ---
    let mut pids_with_findings: HashSet<u32> = HashSet::new();

    for proc in &processes {
        // PID filter
        if let Some(target_pid) = cli.pid
            && proc.pid != target_pid
        {
            continue;
        }
        // Process name filter
        if let Some(ref name_filter) = cli.process_name
            && !proc
                .name
                .to_lowercase()
                .contains(&name_filter.to_lowercase())
        {
            continue;
        }
        // Exclude PIDs
        if excluded_pids.contains(&proc.pid) || proc.pid == own_pid {
            continue;
        }
        // Exclude process names
        if cli
            .exclude_name
            .iter()
            .any(|ex| proc.name.to_lowercase().contains(&ex.to_lowercase()))
        {
            continue;
        }
        // UID filter
        if let Some(target_uid) = cli.uid
            && proc.uid != Some(target_uid)
        {
            continue;
        }
        // In watch mode, skip already-seen PIDs
        if let Some(ref mut seen) = seen_pids
            && !seen.insert(proc.pid)
        {
            continue;
        }

        total_processes += 1;
        total_vars += proc.env_vars.len();

        for (name, value) in &proc.env_vars {
            if value.trim().is_empty() {
                continue;
            }
            // Exclude var names
            if cli
                .exclude_var
                .iter()
                .any(|ex| name.to_lowercase().contains(&ex.to_lowercase()))
            {
                continue;
            }
            // Allowlist: skip if name matches
            if cli
                .allow_name
                .iter()
                .any(|a| name.to_lowercase().contains(&a.to_lowercase()))
            {
                continue;
            }
            // Allowlist: skip if value matches
            if cli
                .allow_value
                .iter()
                .any(|a| value.to_lowercase().contains(&a.to_lowercase()))
            {
                continue;
            }
            let detections = engine.analyze(name, value);
            if detections.is_empty() {
                continue;
            }

            let confidence = Finding::confidence(&detections);
            if confidence < min_confidence {
                continue;
            }

            pids_with_findings.insert(proc.pid);
            let username = proc.uid.and_then(|u| usernames.get(&u).cloned());
            findings.push(Finding {
                pid: proc.pid,
                process: proc.name.clone(),
                exe: None,
                cmdline: None,
                uid: proc.uid,
                username,
                ppid: proc.ppid,
                start_time: None,
                container_id: None,
                name: name.clone(),
                value: value.clone(),
                confidence,
                detections,
            });
        }
    }

    // --- Phase 2: enrich only processes with findings (exe, cmdline, stat, cgroup) ---
    // This avoids touching extra /proc files for the majority of processes
    // that have no secrets, reducing the tool's forensic footprint.
    if !findings.is_empty() {
        for proc in &mut processes {
            if pids_with_findings.contains(&proc.pid) {
                process::enrich(proc);
            }
        }

        for f in &mut findings {
            if let Some(proc) = processes.iter().find(|p| p.pid == f.pid) {
                f.exe.clone_from(&proc.exe);
                f.cmdline.clone_from(&proc.cmdline);
                f.start_time = proc.start_time;
                f.container_id.clone_from(&proc.container_id);
            }
        }
    }

    // Sort findings: high confidence first, then by name
    findings.sort_by(|a, b| b.confidence.cmp(&a.confidence).then(a.name.cmp(&b.name)));

    // In watch mode, suppress all output when no new findings
    let is_watch = seen_pids.is_some();
    if is_watch && findings.is_empty() {
        return findings;
    }

    // --- Output (unless quiet) ---
    if !cli.quiet {
        if cli.summary {
            // Summary only — no individual findings
            if cli.show_all {
                output::write_summary(out, &findings, total_processes, total_vars);
            } else {
                let deduped = output::dedup_findings(&findings);
                output::write_dedup_summary(
                    out,
                    &deduped,
                    findings.len(),
                    total_processes,
                    total_vars,
                );
            }
        } else if cli.show_all {
            if is_sarif {
                output::write_sarif(out, &findings, cli.redact);
            } else if is_json {
                if cli.redact {
                    output::write_findings_json_redacted(out, &findings);
                } else {
                    output::write_findings_json(out, &findings);
                }
            } else if is_jsonl {
                output::write_findings_jsonl(out, &findings, cli.redact);
            } else if is_csv {
                output::write_findings_csv(out, &findings, cli.redact);
            } else {
                output::write_findings_text(out, &findings, cli.redact);
                output::write_summary(out, &findings, total_processes, total_vars);
            }
        } else {
            let deduped = output::dedup_findings(&findings);
            if is_sarif {
                output::write_sarif(out, &findings, cli.redact);
            } else if is_json {
                if cli.redact {
                    output::write_dedup_json_redacted(out, &deduped);
                } else {
                    output::write_dedup_json(out, &deduped);
                }
            } else if is_jsonl {
                output::write_dedup_jsonl(out, &deduped, cli.redact);
            } else if is_csv {
                output::write_dedup_csv(out, &deduped, cli.redact);
            } else {
                output::write_dedup_text(out, &deduped, cli.redact);
                output::write_dedup_summary(
                    out,
                    &deduped,
                    findings.len(),
                    total_processes,
                    total_vars,
                );
            }
        }
        let _ = out.flush();
    }

    findings
}

fn main() {
    let cli = Cli::parse();

    // --- Seccomp sandbox ---
    if !cli.no_sandbox {
        sandbox::enable();
    }

    // --- Shell completions ---
    if let Some(shell) = cli.completions {
        let mut cmd = Cli::command();
        generate(shell, &mut cmd, "envex", &mut std::io::stdout());
        return;
    }

    // --- Build the detection engine ---
    let mut engine = Engine::new();
    if cli.no_entropy {
        engine.entropy_enabled = false;
    }
    if let Some(threshold) = cli.min_entropy {
        engine.entropy_threshold = threshold;
    }

    for path in &cli.rules {
        match engine.load_rules_file(path) {
            Ok(n) => eprintln!("Loaded {} rules from {}", n, path.display()),
            Err(e) => eprintln!("Warning: {}", e),
        }
    }

    // --- List rules mode ---
    if cli.list_rules {
        let rules = engine.list_rules();
        println!("{:<30} {:<8} DESCRIPTION", "RULE ID", "TYPE");
        println!("{}", "─".repeat(70));
        for (id, kind, desc) in &rules {
            println!("{:<30} {:<8} {}", id, kind, desc);
        }
        println!("\nTotal: {} rules", rules.len());
        return;
    }

    // --- Color control ---
    if cli.no_color || cli.quiet {
        colored::control::set_override(false);
    }

    // --- Output file redirect ---
    let mut out: Box<dyn Write> = if cli.quiet {
        Box::new(std::io::sink())
    } else if let Some(ref path) = cli.output {
        colored::control::set_override(false);
        let f = std::fs::File::create(path).unwrap_or_else(|e| {
            eprintln!("error: cannot create {}: {}", path.display(), e);
            std::process::exit(1);
        });
        Box::new(std::io::BufWriter::new(f))
    } else {
        Box::new(std::io::BufWriter::new(std::io::stdout().lock()))
    };

    // --- Banner ---
    let is_structured = cli.format != OutputFormat::Text;
    if !cli.no_banner && !is_structured && !cli.quiet {
        output::print_banner();
        eprintln!("Engine: {} rules loaded\n", engine.rule_count(),);
    }

    let min_confidence = match cli.confidence {
        ConfidenceLevel::High => Confidence::High,
        ConfidenceLevel::Medium => Confidence::Medium,
        ConfidenceLevel::Low => Confidence::Low,
    };

    // --- Watch mode ---
    if let Some(interval) = cli.watch {
        let interval = std::time::Duration::from_secs(interval.max(1));
        let mut seen_pids = HashSet::new();
        let mut total_found: usize = 0;

        // Graceful SIGINT handling
        let running = Arc::new(AtomicBool::new(true));
        let r = running.clone();
        let _ = ctrlc::set_handler(move || {
            r.store(false, Ordering::SeqCst);
        });

        let deadline = cli
            .timeout
            .map(|secs| std::time::Instant::now() + std::time::Duration::from_secs(secs));

        if !cli.quiet {
            let timeout_str = match cli.timeout {
                Some(secs) => format!(" for {} seconds", secs),
                None => String::new(),
            };
            eprintln!(
                "Watch mode: scanning every {} seconds{} (Ctrl-C to stop)\n",
                interval.as_secs(),
                timeout_str,
            );
        }

        while running.load(Ordering::SeqCst) {
            if let Some(dl) = deadline
                && std::time::Instant::now() >= dl
            {
                break;
            }

            let prev_pids = seen_pids.len();
            let new_findings = scan_once(
                &engine,
                &cli,
                min_confidence,
                &mut *out,
                Some(&mut seen_pids),
            );
            total_found += new_findings.len();
            if !cli.quiet && (seen_pids.len() != prev_pids || !new_findings.is_empty()) {
                eprint!(
                    "\r\x1b[2K[watch] {} secrets found so far, {} PIDs seen",
                    total_found,
                    seen_pids.len(),
                );
            }
            std::thread::sleep(interval);
        }

        // Final summary on exit
        if !cli.quiet {
            eprintln!(
                "\n\n[watch] Done. {} total secrets found across {} PIDs.",
                total_found,
                seen_pids.len(),
            );
        }

        if total_found > 0 {
            std::process::exit(1);
        }
        return;
    }

    // --- Single scan ---
    let findings = scan_once(&engine, &cli, min_confidence, &mut *out, None);

    // --- Exit code: 1 if any secrets found, 0 if clean ---
    if !findings.is_empty() {
        std::process::exit(1);
    }
}
