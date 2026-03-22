use clap::{Parser, ValueEnum};
use clap_complete::Shell;
use std::path::PathBuf;

/// Output format for findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Text,
    Json,
    Jsonl,
    Csv,
    Sarif,
}

impl std::fmt::Display for OutputFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OutputFormat::Text => write!(f, "text"),
            OutputFormat::Json => write!(f, "json"),
            OutputFormat::Jsonl => write!(f, "jsonl"),
            OutputFormat::Csv => write!(f, "csv"),
            OutputFormat::Sarif => write!(f, "sarif"),
        }
    }
}

/// Minimum confidence level for filtering results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ConfidenceLevel {
    Low,
    Medium,
    High,
}

/// envex — extract and analyze environment variables from running processes
#[derive(Parser)]
#[command(name = "envex", version, about)]
pub struct Cli {
    /// Only scan processes matching this name (substring, case-insensitive)
    #[arg(short = 'n', long)]
    pub process_name: Option<String>,

    /// Only scan a specific PID
    #[arg(short, long)]
    pub pid: Option<u32>,

    /// Redact secret values in output (values are shown by default)
    #[arg(long)]
    pub redact: bool,

    /// Minimum confidence level to display
    #[arg(short, long, default_value = "low")]
    pub confidence: ConfidenceLevel,

    /// Disable entropy-based detection
    #[arg(long)]
    pub no_entropy: bool,

    /// Load additional rules from a file (envex YAML, Gitleaks TOML, Kingfisher YAML)
    #[arg(short, long)]
    pub rules: Vec<PathBuf>,

    /// List all loaded detection rules and exit
    #[arg(long)]
    pub list_rules: bool,

    /// Suppress banner
    #[arg(long)]
    pub no_banner: bool,

    /// Disable colored output
    #[arg(long)]
    pub no_color: bool,

    /// Dump all environment variables (de-duplicated across processes) and exit
    #[arg(short, long)]
    pub dump: bool,

    /// Write output to a file instead of stdout
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Exclude processes matching this name (substring, case-insensitive; repeatable)
    #[arg(long)]
    pub exclude_name: Vec<String>,

    /// Exclude a specific PID (repeatable)
    #[arg(long)]
    pub exclude_pid: Vec<u32>,

    /// Exclude env var names matching any of these substrings (case-insensitive; repeatable)
    #[arg(long)]
    pub exclude_var: Vec<String>,

    /// Suppress all output; only set exit code (1 = secrets found)
    #[arg(short, long)]
    pub quiet: bool,

    /// Only scan processes owned by this UID
    #[arg(short, long, value_name = "UID")]
    pub uid: Option<u32>,

    /// Allowlist: skip env var values matching any of these substrings (case-insensitive; repeatable)
    #[arg(long)]
    pub allow_value: Vec<String>,

    /// Allowlist: skip env var names matching any of these substrings (case-insensitive; repeatable)
    #[arg(long)]
    pub allow_name: Vec<String>,

    /// Watch mode: rescan every N seconds for new processes (default: 5)
    #[arg(short, long, value_name = "SECS", default_missing_value = "5", num_args = 0..=1)]
    pub watch: Option<u64>,

    /// Stop watch mode after N seconds (requires --watch)
    #[arg(long, value_name = "SECS", requires = "watch")]
    pub timeout: Option<u64>,

    /// Show all occurrences. By default, results are deduplicated by secret.
    #[arg(long)]
    pub show_all: bool,

    /// Print only a summary line (counts), no individual findings
    #[arg(long, conflicts_with = "format")]
    pub summary: bool,

    /// Minimum Shannon entropy (bits per character) for entropy-based detection
    #[arg(long, value_name = "BITS")]
    pub min_entropy: Option<f64>,

    /// Disable the seccomp sandbox
    #[arg(long)]
    pub no_sandbox: bool,

    /// Output format
    #[arg(short, long, default_value = "text")]
    pub format: OutputFormat,

    /// Generate shell completions and exit (bash, zsh, fish, elvish, powershell)
    #[arg(long, value_name = "SHELL")]
    pub completions: Option<Shell>,
}
