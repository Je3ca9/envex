use std::io::Write;
use std::process::{Command, Stdio};

// ---------------------------------------------------------------------------
// Helper: run envex with env vars injected via a child process
// ---------------------------------------------------------------------------

fn envex_bin() -> String {
    let p = std::path::Path::new(env!("CARGO_BIN_EXE_envex"));
    p.to_str().unwrap().to_string()
}

fn demo_bin() -> String {
    let p = std::path::Path::new(env!("CARGO_BIN_EXE_demo_target"));
    p.to_str().unwrap().to_string()
}

/// Spawn demo_target with the given env vars, scan it with envex --format json,
/// and return the parsed JSON findings array.
fn scan_env_vars(vars: &[(&str, &str)]) -> Vec<serde_json::Value> {
    // Spawn demo_target with a clean environment + our test vars
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    for (k, v) in vars {
        cmd.env(k, v);
    }
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().expect("failed to spawn demo_target");
    let pid = child.id();

    // Give it a moment to start
    std::thread::sleep(std::time::Duration::from_millis(100));

    // Run envex against the demo target (--show-all for per-process findings)
    let output = Command::new(envex_bin())
        .args(["--pid", &pid.to_string(), "--show-all", "--format", "json"])
        .output()
        .expect("failed to run envex");

    // Kill the demo target
    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);
    if stdout.trim().is_empty() {
        return vec![];
    }
    serde_json::from_str::<Vec<serde_json::Value>>(&stdout).unwrap_or_default()
}

/// Find a finding by env var name in the JSON results.
fn find_by_name<'a>(
    findings: &'a [serde_json::Value],
    name: &str,
) -> Option<&'a serde_json::Value> {
    findings.iter().find(|f| f["name"].as_str() == Some(name))
}

fn detection_rule_ids(finding: &serde_json::Value) -> Vec<String> {
    finding["detections"]
        .as_array()
        .unwrap_or(&vec![])
        .iter()
        .filter_map(|d| d["rule_id"].as_str().map(String::from))
        .collect()
}

fn detection_sources(finding: &serde_json::Value) -> Vec<String> {
    finding["detections"]
        .as_array()
        .unwrap_or(&vec![])
        .iter()
        .filter_map(|d| d["source"].as_str().map(String::from))
        .collect()
}

// ===========================================================================
// Layer 1: Name-based detection
// ===========================================================================

#[test]
fn name_password_variants() {
    let findings = scan_env_vars(&[
        ("DB_PASSWORD", "hunter2"),
        ("MYSQL_PASSWD", "root123"),
        ("REDIS_PASS", "letmein"),
        ("ADMIN_PWD", "changeme"),
    ]);
    assert!(
        find_by_name(&findings, "DB_PASSWORD").is_some(),
        "DB_PASSWORD not detected"
    );
    assert!(
        find_by_name(&findings, "MYSQL_PASSWD").is_some(),
        "MYSQL_PASSWD not detected"
    );
    assert!(
        find_by_name(&findings, "REDIS_PASS").is_some(),
        "REDIS_PASS not detected"
    );
    assert!(
        find_by_name(&findings, "ADMIN_PWD").is_some(),
        "ADMIN_PWD not detected"
    );

    for name in &["DB_PASSWORD", "MYSQL_PASSWD", "REDIS_PASS", "ADMIN_PWD"] {
        let f = find_by_name(&findings, name).unwrap();
        assert_eq!(
            f["confidence"].as_str(),
            Some("High"),
            "{} should be High",
            name
        );
        assert!(
            detection_sources(f).contains(&"Name".to_string()),
            "{} should be name-sourced",
            name
        );
    }
}

#[test]
fn name_secret_and_key_variants() {
    let findings = scan_env_vars(&[
        ("APP_SECRET", "someval"),
        ("MY_API_KEY", "someval"),
        ("SIGNING_KEY", "someval"),
        ("ENCRYPTION_KEY", "someval"),
        ("PRIVATE_KEY_DATA", "someval"),
    ]);
    for name in &[
        "APP_SECRET",
        "MY_API_KEY",
        "SIGNING_KEY",
        "ENCRYPTION_KEY",
        "PRIVATE_KEY_DATA",
    ] {
        let f = find_by_name(&findings, name).unwrap_or_else(|| panic!("{} not detected", name));
        assert_eq!(
            f["confidence"].as_str(),
            Some("High"),
            "{} should be High",
            name
        );
    }
}

#[test]
fn name_token_variants() {
    let findings = scan_env_vars(&[
        ("ACCESS_TOKEN", "tok123"),
        ("AUTH_TOKEN", "tok456"),
        ("REFRESH_TOKEN", "tok789"),
        ("MY_BEARER_TOKEN", "Bearer xyz"),
    ]);
    for name in &[
        "ACCESS_TOKEN",
        "AUTH_TOKEN",
        "REFRESH_TOKEN",
        "MY_BEARER_TOKEN",
    ] {
        assert!(
            find_by_name(&findings, name).is_some(),
            "{} not detected",
            name
        );
    }
}

#[test]
fn name_provider_specific() {
    let findings = scan_env_vars(&[
        ("AWS_SECRET_ACCESS_KEY", "placeholder"),
        ("GITHUB_TOKEN", "placeholder"),
        ("GITLAB_TOKEN", "placeholder"),
        ("SLACK_TOKEN", "placeholder"),
        ("OPENAI_API_KEY", "placeholder"),
        ("ANTHROPIC_API_KEY", "placeholder"),
        ("VAULT_TOKEN", "placeholder"),
        ("NPM_TOKEN", "placeholder"),
        ("SENTRY_DSN", "placeholder"),
        ("DD_API_KEY", "placeholder"),
    ]);
    for name in &[
        "AWS_SECRET_ACCESS_KEY",
        "GITHUB_TOKEN",
        "GITLAB_TOKEN",
        "SLACK_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "VAULT_TOKEN",
        "NPM_TOKEN",
        "SENTRY_DSN",
        "DD_API_KEY",
    ] {
        let f = find_by_name(&findings, name).unwrap_or_else(|| panic!("{} not detected", name));
        assert_eq!(
            f["confidence"].as_str(),
            Some("High"),
            "{} should be High",
            name
        );
    }
}

#[test]
fn name_connection_strings() {
    let findings = scan_env_vars(&[
        ("DATABASE_URL", "postgres://localhost/db"),
        ("REDIS_DSN", "redis://localhost:6379"),
        ("MY_CONNECTION_STRING", "Server=..."),
        ("APP_CONN_STR", "host=..."),
    ]);
    for name in &[
        "DATABASE_URL",
        "REDIS_DSN",
        "MY_CONNECTION_STRING",
        "APP_CONN_STR",
    ] {
        assert!(
            find_by_name(&findings, name).is_some(),
            "{} not detected",
            name
        );
    }
}

#[test]
fn name_medium_confidence_generic() {
    let findings = scan_env_vars(&[
        ("MY_CUSTOM_TOKEN", "val"),
        ("ENCRYPTION_KEY", "val"), // This is "contains ENCRYPTION_KEY" → High
        ("CACHE_KEY", "val"),      // Ends with _KEY → Medium
        ("TLS_CERT", "val"),       // Ends with _CERT → Medium
    ]);
    let cache = find_by_name(&findings, "CACHE_KEY").expect("CACHE_KEY not detected");
    assert_eq!(cache["confidence"].as_str(), Some("Medium"));

    let tls = find_by_name(&findings, "TLS_CERT").expect("TLS_CERT not detected");
    assert_eq!(tls["confidence"].as_str(), Some("Medium"));
}

#[test]
fn name_case_insensitive() {
    let findings = scan_env_vars(&[
        ("db_password", "hunter2"),
        ("My_Api_Key", "val123"),
        ("github_token", "ghtok"),
    ]);
    assert!(
        find_by_name(&findings, "db_password").is_some(),
        "lowercase password not detected"
    );
    assert!(
        find_by_name(&findings, "My_Api_Key").is_some(),
        "mixed-case API key not detected"
    );
    assert!(
        find_by_name(&findings, "github_token").is_some(),
        "lowercase github_token not detected"
    );
}

// ===========================================================================
// Layer 2: Value-pattern detection
// ===========================================================================

#[test]
fn value_github_tokens() {
    let findings = scan_env_vars(&[
        ("RANDOM_A", "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"),
        ("RANDOM_B", "gho_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"),
        ("RANDOM_C", "ghs_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"),
    ]);
    for name in &["RANDOM_A", "RANDOM_B", "RANDOM_C"] {
        let f = find_by_name(&findings, name).unwrap_or_else(|| panic!("{} not detected", name));
        assert!(
            detection_sources(f).contains(&"Value".to_string()),
            "{} should have value source",
            name
        );
        let rules = detection_rule_ids(f);
        assert!(
            rules.iter().any(|r| r.starts_with("github-")),
            "{} should match github rule",
            name
        );
    }
}

#[test]
fn value_gitlab_pat() {
    let findings = scan_env_vars(&[("SOME_VAR", "glpat-aBcDeFgHiJkLmNoPqRsT")]);
    let f = find_by_name(&findings, "SOME_VAR").expect("GitLab PAT not detected");
    assert!(detection_rule_ids(f).contains(&"gitlab-pat".to_string()));
}

#[test]
fn value_stripe_keys() {
    let findings = scan_env_vars(&[
        ("PAY_KEY", "sk_live_aBcDeFgHiJkLmNoPqRsTuVwXy"),
        ("PAY_TEST", "sk_test_aBcDeFgHiJkLmNoPqRsTuVwXy"),
    ]);
    let live = find_by_name(&findings, "PAY_KEY").expect("Stripe live key not detected");
    assert!(detection_rule_ids(live).contains(&"stripe-secret".to_string()));
    assert_eq!(live["confidence"].as_str(), Some("High"));

    let test = find_by_name(&findings, "PAY_TEST").expect("Stripe test key not detected");
    assert!(detection_rule_ids(test).contains(&"stripe-test".to_string()));
}

#[test]
fn value_openai_keys() {
    let findings = scan_env_vars(&[(
        "AI_KEY",
        "sk-proj-aBcDeFgHiJkLmNoPqRsTuVwXyZaBcDeFgHiJkLmNoPqRsTuVwXyZ",
    )]);
    let f = find_by_name(&findings, "AI_KEY").expect("OpenAI key not detected");
    assert!(detection_rule_ids(f).contains(&"openai-key-v2".to_string()));
}

#[test]
fn value_slack_bot_token() {
    let findings = scan_env_vars(&[(
        "NOTIF",
        "xoxb-1234567890-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx",
    )]);
    let f = find_by_name(&findings, "NOTIF").expect("Slack bot token not detected");
    assert!(detection_rule_ids(f).contains(&"slack-bot".to_string()));
}

#[test]
fn value_vault_token() {
    let findings = scan_env_vars(&[("SECRET_STORE", "hvs.ABCDEFGHIJKLMNOPQRSTUVWXYZab")]);
    let f = find_by_name(&findings, "SECRET_STORE").expect("Vault token not detected");
    assert!(detection_rule_ids(f).contains(&"vault-token".to_string()));
}

#[test]
fn value_npm_token() {
    let findings = scan_env_vars(&[("REGISTRY", "npm_aBcDeFgHiJkLmNoPqRsTuVwXyZaBcDeFgHiJ")]);
    let f = find_by_name(&findings, "REGISTRY").expect("NPM token not detected");
    assert!(detection_rule_ids(f).contains(&"npm-token".to_string()));
}

#[test]
fn value_sendgrid_key() {
    let findings = scan_env_vars(&[(
        "MAILER",
        "SG.aBcDeFgHiJkLmNoPqRsTuV.WxYzAbCdEfGhIjKlMnOpQrStUvWxYzAbCdEfGhIjKlMnO",
    )]);
    let f = find_by_name(&findings, "MAILER").expect("SendGrid key not detected");
    assert!(detection_rule_ids(f).contains(&"sendgrid-key".to_string()));
}

#[test]
fn value_pem_private_key() {
    let findings = scan_env_vars(&[(
        "CERT_DATA",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAK...",
    )]);
    let f = find_by_name(&findings, "CERT_DATA").expect("PEM private key not detected");
    assert!(detection_rule_ids(f).contains(&"pem-private-key".to_string()));
}

#[test]
fn value_jwt() {
    let findings = scan_env_vars(&[(
        "SESSION",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
    )]);
    let f = find_by_name(&findings, "SESSION").expect("JWT not detected");
    assert!(detection_rule_ids(f).contains(&"jwt".to_string()));
}

#[test]
fn value_url_with_credentials() {
    let findings = scan_env_vars(&[("BACKEND", "postgres://admin:s3cret@db.internal:5432/prod")]);
    let f = find_by_name(&findings, "BACKEND").expect("URL credentials not detected");
    assert!(detection_rule_ids(f).contains(&"url-credentials".to_string()));
}

#[test]
fn value_google_api_key() {
    let findings = scan_env_vars(&[("MAPS", "AIzaSyABCDEFGHIJKLMNOPQRSTUVWXYZ12345678")]);
    let f = find_by_name(&findings, "MAPS").expect("Google API key not detected");
    assert!(detection_rule_ids(f).contains(&"google-api-key".to_string()));
}

#[test]
fn value_aws_access_key() {
    let findings = scan_env_vars(&[("CLOUD_ID", "AKIAIOSFODNN7EXAMPLE")]);
    let f = find_by_name(&findings, "CLOUD_ID").expect("AWS access key not detected");
    assert!(detection_rule_ids(f).contains(&"aws-access-key".to_string()));
}

// ===========================================================================
// Layer 3: Entropy detection
// ===========================================================================

#[test]
fn entropy_catches_random_strings() {
    let findings = scan_env_vars(&[("CUSTOM_DATA", "xK9mQ2pL7nR4wE6yH8jF3aT5bV0cU1dGiOsSzW")]);
    let f = find_by_name(&findings, "CUSTOM_DATA").expect("Entropy not detected");
    assert!(detection_rule_ids(f).contains(&"entropy".to_string()));
    assert_eq!(f["confidence"].as_str(), Some("Low"));
}

#[test]
fn entropy_skips_short_strings() {
    // 15 chars = below min_len threshold of 16
    let findings = scan_env_vars(&[("THING", "aB3kL9mN2pQ5rT7")]);
    assert!(
        find_by_name(&findings, "THING").is_none(),
        "Short high-entropy string should not be flagged"
    );
}

#[test]
fn entropy_skips_low_entropy() {
    let findings = scan_env_vars(&[("BORING", "aaaaaaaaaaaaaaaaaaaaaaaaaaaa")]);
    assert!(
        find_by_name(&findings, "BORING").is_none(),
        "Low-entropy string should not be flagged"
    );
}

#[test]
fn entropy_not_used_when_name_matches() {
    // DB_PASSWORD triggers a name rule — entropy should NOT also fire
    let findings = scan_env_vars(&[("DB_PASSWORD", "xK9mQ2pL7nR4wE6yH8jF3aT5bV0cU1dGiOsSzW")]);
    let f = find_by_name(&findings, "DB_PASSWORD").expect("DB_PASSWORD not detected");
    let sources = detection_sources(f);
    assert!(
        !sources.contains(&"Entropy".to_string()),
        "Entropy should not fire when name matches"
    );
}

// ===========================================================================
// Multi-layer combined detection
// ===========================================================================

#[test]
fn both_name_and_value_match() {
    // GITHUB_TOKEN (name=high) + ghp_* (value=high)
    let findings = scan_env_vars(&[("GITHUB_TOKEN", "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij")]);
    let f = find_by_name(&findings, "GITHUB_TOKEN").expect("GITHUB_TOKEN not detected");
    let sources = detection_sources(f);
    assert!(
        sources.contains(&"Name".to_string()),
        "Should have Name source"
    );
    assert!(
        sources.contains(&"Value".to_string()),
        "Should have Value source"
    );
    assert_eq!(f["confidence"].as_str(), Some("High"));
}

#[test]
fn value_detection_on_innocuous_name() {
    // Generic variable name, but value reveals it's a GitHub PAT
    let findings = scan_env_vars(&[("MY_CONFIG", "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij")]);
    let f = find_by_name(&findings, "MY_CONFIG").expect("Value pattern should catch this");
    let sources = detection_sources(f);
    assert!(sources.contains(&"Value".to_string()));
    assert!(
        !sources.contains(&"Name".to_string()),
        "MY_CONFIG should not trigger name rule"
    );
}

#[test]
fn name_only_short_value() {
    // Name match with a short non-patterned value
    let findings = scan_env_vars(&[("DB_PASSWORD", "pw")]);
    let f = find_by_name(&findings, "DB_PASSWORD").expect("DB_PASSWORD not detected");
    assert_eq!(detection_sources(f), vec!["Name".to_string()]);
}

// ===========================================================================
// False positive resistance
// ===========================================================================

#[test]
fn no_false_positives_on_common_vars() {
    let findings = scan_env_vars(&[
        ("HOME", "/home/user"),
        ("PATH", "/usr/bin:/bin:/usr/local/bin"),
        ("SHELL", "/bin/bash"),
        ("TERM", "xterm-256color"),
        ("LANG", "en_US.UTF-8"),
        ("USER", "testuser"),
        ("EDITOR", "vim"),
        ("HOSTNAME", "webserver-01"),
        ("PWD", "/home/user/project"),
        ("DISPLAY", ":0"),
        ("XDG_SESSION_TYPE", "x11"),
        ("COLORTERM", "truecolor"),
        ("LOGNAME", "user"),
        ("LS_COLORS", "rs=0:di=01;34:ln=01;36"),
    ]);
    // None of these should be flagged
    for name in &[
        "HOME",
        "PATH",
        "SHELL",
        "TERM",
        "LANG",
        "USER",
        "EDITOR",
        "HOSTNAME",
        "DISPLAY",
        "XDG_SESSION_TYPE",
        "COLORTERM",
        "LOGNAME",
    ] {
        assert!(
            find_by_name(&findings, name).is_none(),
            "{} should NOT be flagged",
            name
        );
    }
}

#[test]
fn no_false_positive_on_short_numbers() {
    let findings = scan_env_vars(&[
        ("APP_PORT", "8080"),
        ("MAX_RETRIES", "3"),
        ("TIMEOUT_MS", "5000"),
    ]);
    for name in &["APP_PORT", "MAX_RETRIES", "TIMEOUT_MS"] {
        assert!(
            find_by_name(&findings, name).is_none(),
            "{} should NOT be flagged",
            name
        );
    }
}

#[test]
fn no_false_positive_on_urls_without_creds() {
    let findings = scan_env_vars(&[
        ("API_ENDPOINT", "https://api.example.com/v1"),
        ("CDN_URL", "https://cdn.example.com/assets"),
    ]);
    // These have no credentials embedded
    assert!(
        find_by_name(&findings, "API_ENDPOINT").is_none(),
        "Plain URL should not be flagged"
    );
    assert!(
        find_by_name(&findings, "CDN_URL").is_none(),
        "Plain CDN URL should not be flagged"
    );
}

// ===========================================================================
// Confidence filtering (via CLI)
// ===========================================================================

#[test]
fn confidence_filter_high_only() {
    // Spawn with a mix of confidence levels
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("DB_PASSWORD", "hunter2"); // HIGH (name)
    cmd.env("CACHE_KEY", "somevalue"); // MEDIUM (name: _KEY suffix)
    cmd.env("CUSTOM_DATA", "xK9mQ2pL7nR4wE6yH8jF3aT5bV0cU1dGiOsSzW"); // LOW (entropy)
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args([
            "--pid",
            &pid.to_string(),
            "--format",
            "json",
            "--confidence",
            "high",
        ])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let findings: Vec<serde_json::Value> = serde_json::from_str(&stdout).unwrap_or_default();

    // Should only contain HIGH findings
    for f in &findings {
        assert_eq!(
            f["confidence"].as_str(),
            Some("High"),
            "Found non-High finding when filtering for high: {:?}",
            f["name"]
        );
    }
    assert!(
        find_by_name(&findings, "DB_PASSWORD").is_some(),
        "HIGH finding should be present"
    );
}

// ===========================================================================
// External YAML rules
// ===========================================================================

#[test]
fn external_yaml_rules() {
    let dir = tempfile::tempdir().expect("failed to create temp dir");
    let yaml_path = dir.path().join("custom.yaml");
    std::fs::write(
        &yaml_path,
        r#"
name_rules:
  - id: custom-magic
    description: "Custom magic variable"
    pattern: "MAGIC_VAR"
    match_kind: exact
    confidence: high

value_rules:
  - id: custom-prefix
    description: "Custom prefix token"
    pattern: "^custom_[a-z0-9]{16,}$"
    confidence: high
"#,
    )
    .unwrap();

    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("MAGIC_VAR", "abcdef");
    cmd.env("NORMAL_VAR", "custom_abcdef0123456789");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args([
            "--pid",
            &pid.to_string(),
            "--format",
            "json",
            "--rules",
            yaml_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let findings: Vec<serde_json::Value> = serde_json::from_str(&stdout).unwrap_or_default();

    let magic =
        find_by_name(&findings, "MAGIC_VAR").expect("Custom name rule should match MAGIC_VAR");
    assert!(detection_rule_ids(magic).contains(&"custom-magic".to_string()));

    let normal =
        find_by_name(&findings, "NORMAL_VAR").expect("Custom value rule should match NORMAL_VAR");
    assert!(detection_rule_ids(normal).contains(&"custom-prefix".to_string()));
}

// ===========================================================================
// JSON output structure
// ===========================================================================

#[test]
fn json_output_structure() {
    let findings = scan_env_vars(&[("DB_PASSWORD", "hunter2")]);
    let f = find_by_name(&findings, "DB_PASSWORD").unwrap();

    // Verify all expected fields exist
    assert!(f["pid"].is_number());
    assert!(f["process"].is_string());
    assert!(f["name"].is_string());
    assert!(f["value"].is_string());
    assert!(f["confidence"].is_string());
    assert!(f["detections"].is_array());

    let det = &f["detections"][0];
    assert!(det["rule_id"].is_string());
    assert!(det["description"].is_string());
    assert!(det["confidence"].is_string());
    assert!(det["source"].is_string());
}

// ===========================================================================
// Redaction (text output)
// ===========================================================================

#[test]
fn text_output_redacts_with_flag() {
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("DB_PASSWORD", "SuperSecretPassword123");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    // With --redact, values should be hidden
    let output = Command::new(envex_bin())
        .args(["--pid", &pid.to_string(), "--no-banner", "--redact"])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);

    // The full password should NOT appear in output
    assert!(
        !stdout.contains("SuperSecretPassword123"),
        "Full password should be redacted with --redact flag"
    );
    // But the variable name should
    assert!(
        stdout.contains("DB_PASSWORD"),
        "Variable name should appear"
    );
}

#[test]
fn text_output_shows_values_by_default() {
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("DB_PASSWORD", "SuperSecretPassword123");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    // Without --redact, values should be visible
    let output = Command::new(envex_bin())
        .args(["--pid", &pid.to_string(), "--no-banner"])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("SuperSecretPassword123"),
        "Values should be shown by default"
    );
}

// ===========================================================================
// Edge cases
// ===========================================================================

#[test]
fn empty_value_not_flagged() {
    let findings = scan_env_vars(&[("SECRET_KEY", "")]);
    // Empty values should be skipped entirely
    assert!(
        find_by_name(&findings, "SECRET_KEY").is_none(),
        "Empty value should not produce findings"
    );
}

#[test]
fn whitespace_only_value_not_flagged() {
    let findings = scan_env_vars(&[("DB_PASSWORD", "   ")]);
    assert!(
        find_by_name(&findings, "DB_PASSWORD").is_none(),
        "Whitespace-only value should not produce findings"
    );
}

#[test]
fn whitespace_value_trimmed() {
    // Value with leading/trailing whitespace around a known token
    let findings = scan_env_vars(&[("TOKEN", "  ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij  ")]);
    let f = find_by_name(&findings, "TOKEN").expect("Whitespace-padded token not detected");
    assert!(detection_rule_ids(f).contains(&"github-pat".to_string()));
}

// ===========================================================================
// Username in JSON output
// ===========================================================================

#[test]
fn json_output_includes_username() {
    let findings = scan_env_vars(&[("DB_PASSWORD", "hunter2")]);
    let f = find_by_name(&findings, "DB_PASSWORD").unwrap();
    // Should have a username field (resolved from our UID)
    assert!(
        f.get("username").is_some(),
        "JSON output should include username field"
    );
    let username = f["username"].as_str().unwrap_or("");
    assert!(
        !username.is_empty(),
        "Username should be resolved, got empty"
    );
}

// ===========================================================================
// CSV output
// ===========================================================================

#[test]
fn csv_output_format() {
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("DB_PASSWORD", "hunter2");
    cmd.env("GITHUB_TOKEN", "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args(["--pid", &pid.to_string(), "--show-all", "--format", "csv"])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.trim().lines().collect();

    // First line is the header
    assert!(
        lines[0].starts_with(
            "pid,ppid,process,exe,cmdline,uid,username,container_id,start_time,name,value,confidence,rules"
        ),
        "CSV header missing, got: {}",
        lines[0]
    );
    // Should have at least 2 data rows + header
    assert!(
        lines.len() >= 3,
        "Expected header + at least 2 findings, got {} lines",
        lines.len()
    );
    // Check that a data row contains the PID
    assert!(
        lines[1].starts_with(&pid.to_string()),
        "Data row should start with PID"
    );
}

// ===========================================================================
// Gitleaks TOML rules loading
// ===========================================================================

#[test]
fn gitleaks_toml_rules() {
    let dir = tempfile::tempdir().expect("failed to create temp dir");
    let toml_path = dir.path().join("gitleaks.toml");
    std::fs::write(
        &toml_path,
        r#"
title = "custom gitleaks config"

[[rules]]
id = "fake-cloud-key"
description = "Fake cloud API key"
regex = '''fakecloud_[a-zA-Z0-9]{20,}'''
keywords = ["fakecloud_"]

[[rules]]
id = "internal-token"
description = "Internal service token"
regex = '''intsvc-[a-f0-9]{32}'''
keywords = ["intsvc-"]
"#,
    )
    .unwrap();

    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("CLOUD_KEY", "fakecloud_aBcDeFgHiJkLmNoPqRsT123456");
    cmd.env("SVC_TOKEN", "intsvc-0123456789abcdef0123456789abcdef");
    cmd.env("NORMAL", "nothing-special");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args([
            "--pid",
            &pid.to_string(),
            "--format",
            "json",
            "--no-entropy",
            "--rules",
            toml_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let findings: Vec<serde_json::Value> = serde_json::from_str(&stdout).unwrap_or_default();

    let cloud =
        find_by_name(&findings, "CLOUD_KEY").expect("Gitleaks TOML rule should match CLOUD_KEY");
    assert!(detection_rule_ids(cloud).contains(&"fake-cloud-key".to_string()));

    let svc =
        find_by_name(&findings, "SVC_TOKEN").expect("Gitleaks TOML rule should match SVC_TOKEN");
    assert!(detection_rule_ids(svc).contains(&"internal-token".to_string()));

    assert!(
        find_by_name(&findings, "NORMAL").is_none(),
        "NORMAL should not match"
    );
}

// ===========================================================================
// Kingfisher YAML rules loading
// ===========================================================================

#[test]
fn kingfisher_yaml_rules() {
    let dir = tempfile::tempdir().expect("failed to create temp dir");
    let yaml_path = dir.path().join("kingfisher.yaml");
    std::fs::write(
        &yaml_path,
        r#"
rules:
  - id: acme-api-key
    description: "ACME Corp API key"
    pattern: "acme_key_[A-Za-z0-9]{20,}"
    severity: high
    keywords: ["acme_key_"]

  - id: internal-jwt
    description: "Internal JWT"
    regex: "intjwt_[A-Za-z0-9._-]{30,}"
    severity: medium
"#,
    )
    .unwrap();

    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("KEY1", "acme_key_ABCDEFGHIJKLMNOPQRSTUvwxyz");
    cmd.env("KEY2", "intjwt_aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args([
            "--pid",
            &pid.to_string(),
            "--format",
            "json",
            "--no-entropy",
            "--rules",
            yaml_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let findings: Vec<serde_json::Value> = serde_json::from_str(&stdout).unwrap_or_default();

    let k1 = find_by_name(&findings, "KEY1").expect("Kingfisher rule should match KEY1");
    assert!(detection_rule_ids(k1).contains(&"acme-api-key".to_string()));
    assert_eq!(k1["confidence"].as_str(), Some("High"));

    let k2 = find_by_name(&findings, "KEY2").expect("Kingfisher rule should match KEY2");
    assert!(detection_rule_ids(k2).contains(&"internal-jwt".to_string()));
}

// ===========================================================================
// --no-color output
// ===========================================================================

#[test]
fn no_color_strips_ansi() {
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("DB_PASSWORD", "hunter2");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args(["--pid", &pid.to_string(), "--no-banner", "--no-color"])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);
    // ANSI escape sequences start with \x1b[
    assert!(
        !stdout.contains('\x1b'),
        "Output should have no ANSI escape codes with --no-color"
    );
    assert!(
        stdout.contains("DB_PASSWORD"),
        "Variable name should still appear"
    );
}

// ===========================================================================
// --dump mode
// ===========================================================================

#[test]
fn dump_mode_lists_env_vars() {
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("SECRET_KEY", "mysecret");
    cmd.env("EDITOR", "vim");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args(["--pid", &pid.to_string(), "--dump"])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);
    // Dump shows all env vars, not just secrets
    assert!(stdout.contains("HOME"), "Dump should include HOME");
    assert!(stdout.contains("PATH"), "Dump should include PATH");
    assert!(
        stdout.contains("SECRET_KEY"),
        "Dump should include SECRET_KEY"
    );
    assert!(stdout.contains("EDITOR"), "Dump should include EDITOR");
    // Values shown by default (no --redact)
    assert!(
        stdout.contains("mysecret"),
        "Dump should show values by default"
    );
}

#[test]
fn dump_mode_redacts_with_flag() {
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("SECRET_KEY", "a]very-long-secret-value-here");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args(["--pid", &pid.to_string(), "--dump", "--redact"])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("a]very-long-secret-value-here"),
        "Dump with --redact should not show full values"
    );
    assert!(
        stdout.contains("SECRET_KEY"),
        "Variable name should still appear"
    );
}

// ===========================================================================
// Dump + format integration
// ===========================================================================

#[test]
fn dump_json_format() {
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("MY_TOKEN", "secret123");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args(["--pid", &pid.to_string(), "--dump", "--format", "json"])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: Vec<serde_json::Value> =
        serde_json::from_str(&stdout).expect("dump --format json should produce valid JSON array");
    assert!(!parsed.is_empty(), "JSON dump should have entries");
    // Each entry has name, value, pids
    let entry = &parsed[0];
    assert!(entry["name"].is_string(), "entry should have 'name'");
    assert!(entry["value"].is_string(), "entry should have 'value'");
    assert!(entry["pids"].is_array(), "entry should have 'pids' array");
}

#[test]
fn dump_csv_format() {
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("DB_HOST", "localhost");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args(["--pid", &pid.to_string(), "--dump", "--format", "csv"])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(lines.len() >= 2, "CSV dump should have header + data rows");
    assert_eq!(
        lines[0], "name,value,pids",
        "CSV header should be name,value,pids"
    );
}

// ===========================================================================
// Output to file
// ===========================================================================

#[test]
fn output_to_file_json() {
    let dir = tempfile::tempdir().unwrap();
    let out_path = dir.path().join("results.json");

    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("DB_PASSWORD", "hunter2");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args([
            "--pid",
            &pid.to_string(),
            "--format",
            "json",
            "--output",
            out_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    // Stdout should be empty (output went to file)
    assert!(
        output.stdout.is_empty(),
        "stdout should be empty when --output is used"
    );

    // File should contain valid JSON
    let contents = std::fs::read_to_string(&out_path).expect("output file should exist");
    let parsed: Vec<serde_json::Value> =
        serde_json::from_str(&contents).expect("output file should contain valid JSON");
    assert!(
        find_by_name(&parsed, "DB_PASSWORD").is_some(),
        "findings should include DB_PASSWORD"
    );
}

#[test]
fn output_to_file_dump() {
    let dir = tempfile::tempdir().unwrap();
    let out_path = dir.path().join("dump.txt");

    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("FOOBAR", "baz");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args([
            "--pid",
            &pid.to_string(),
            "--dump",
            "--output",
            out_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    assert!(
        output.stdout.is_empty(),
        "stdout should be empty when --output is used"
    );

    let contents = std::fs::read_to_string(&out_path).expect("dump output file should exist");
    assert!(
        contents.contains("FOOBAR"),
        "dump file should contain FOOBAR"
    );
}

// ===========================================================================
// Exit codes
// ===========================================================================

#[test]
fn exit_code_1_when_secrets_found() {
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("DB_PASSWORD", "hunter2");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args(["--pid", &pid.to_string(), "--format", "json"])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    assert_eq!(
        output.status.code(),
        Some(1),
        "should exit 1 when secrets found"
    );
}

#[test]
fn exit_code_0_when_clean() {
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args(["--pid", &pid.to_string(), "--format", "json"])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    assert_eq!(
        output.status.code(),
        Some(0),
        "should exit 0 when no secrets"
    );
}

// ===========================================================================
// Exclude filters
// ===========================================================================

#[test]
fn exclude_pid_skips_process() {
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("DB_PASSWORD", "hunter2");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    // Scan the exact PID but also exclude it — should find nothing
    let output = Command::new(envex_bin())
        .args([
            "--pid",
            &pid.to_string(),
            "--exclude-pid",
            &pid.to_string(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.trim().is_empty() || stdout.trim() == "[]",
        "excluding the PID should yield no findings"
    );
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn exclude_name_skips_process() {
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("DB_PASSWORD", "hunter2");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args([
            "--pid",
            &pid.to_string(),
            "--exclude-name",
            "demo_target",
            "--format",
            "json",
        ])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.trim().is_empty() || stdout.trim() == "[]",
        "excluding by name should yield no findings"
    );
}

#[test]
fn exclude_var_skips_variable() {
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("DB_PASSWORD", "hunter2");
    cmd.env("API_SECRET", "mysecretvalue");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args([
            "--pid",
            &pid.to_string(),
            "--exclude-var",
            "PASSWORD",
            "--format",
            "json",
        ])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let findings: Vec<serde_json::Value> = serde_json::from_str(&stdout).unwrap_or_default();
    // DB_PASSWORD should be excluded, but API_SECRET should remain
    assert!(
        find_by_name(&findings, "DB_PASSWORD").is_none(),
        "DB_PASSWORD should be excluded by --exclude-var PASSWORD"
    );
    assert!(
        find_by_name(&findings, "API_SECRET").is_some(),
        "API_SECRET should still be detected"
    );
}

// ===========================================================================
// Quiet mode
// ===========================================================================

#[test]
fn quiet_mode_no_output() {
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("DB_PASSWORD", "hunter2");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args(["--pid", &pid.to_string(), "--quiet"])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    assert!(
        output.stdout.is_empty(),
        "quiet mode should produce no stdout"
    );
    assert_eq!(
        output.status.code(),
        Some(1),
        "should still exit 1 when secrets found"
    );
}

#[test]
fn quiet_mode_clean_exit_0() {
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args(["--pid", &pid.to_string(), "--quiet"])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    assert!(
        output.stdout.is_empty(),
        "quiet mode should produce no stdout"
    );
    assert_eq!(output.status.code(), Some(0), "clean scan should exit 0");
}

// ===========================================================================
// Shell completions
// ===========================================================================

#[test]
fn completions_bash_produces_output() {
    let output = Command::new(envex_bin())
        .args(["--completions", "bash"])
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.is_empty(), "bash completions should produce output");
    assert!(
        stdout.contains("envex"),
        "completions should reference envex"
    );
    assert!(output.status.success(), "completions should exit 0");
}

#[test]
fn completions_zsh_produces_output() {
    let output = Command::new(envex_bin())
        .args(["--completions", "zsh"])
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.is_empty(), "zsh completions should produce output");
    assert!(output.status.success());
}

#[test]
fn completions_fish_produces_output() {
    let output = Command::new(envex_bin())
        .args(["--completions", "fish"])
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.is_empty(), "fish completions should produce output");
    assert!(output.status.success());
}

// ===========================================================================
// Container ID in findings
// ===========================================================================

#[test]
fn json_output_includes_container_id_field() {
    // container_id will be None for non-containerized processes but the
    // field should be omitted (skip_serializing_if), not cause errors.
    let findings = scan_env_vars(&[("DB_PASSWORD", "hunter2")]);
    let f = find_by_name(&findings, "DB_PASSWORD").expect("should detect DB_PASSWORD");
    // container_id should either be absent (null) or a string — just ensure
    // it doesn't break serialization
    assert!(
        f.get("container_id").is_none() || f["container_id"].is_string(),
        "container_id should be null/absent or a string"
    );
}

// ===========================================================================
// Dedup mode
// ===========================================================================

/// Helper: spawn two demo_target processes with the same secret, scan with default dedup
/// --format json, and return parsed JSON array.
fn scan_dedup_two_procs(vars: &[(&str, &str)]) -> Vec<serde_json::Value> {
    // Spawn two identical processes
    let spawn = |env_vars: &[(&str, &str)]| -> std::process::Child {
        let mut cmd = Command::new(demo_bin());
        cmd.env_clear();
        cmd.env("HOME", "/tmp");
        cmd.env("PATH", "/usr/bin:/bin");
        for (k, v) in env_vars {
            cmd.env(k, v);
        }
        cmd.stdin(Stdio::piped());
        cmd.stdout(Stdio::null());
        cmd.stderr(Stdio::null());
        cmd.spawn().expect("failed to spawn demo_target")
    };

    let mut child1 = spawn(vars);
    let mut child2 = spawn(vars);
    let _pid1 = child1.id();
    let _pid2 = child2.id();

    std::thread::sleep(std::time::Duration::from_millis(100));

    // Scan both PIDs — we run envex once scanning by process name to pick up both
    // We use two separate --pid scans combined isn't supported, so we scan by name
    // Actually, let's just scan both by running envex targeting each PID separately
    // and compare. Instead, let's use --process-name which scans by substring.
    // But demo_target is the process name for both. Let's scan by name.
    let output = Command::new(envex_bin())
        .args(["--process-name", "demo_target", "--format", "json"])
        .output()
        .expect("failed to run envex");

    let _ = child1.stdin.take().unwrap().write_all(b"\n");
    let _ = child1.wait();
    let _ = child2.stdin.take().unwrap().write_all(b"\n");
    let _ = child2.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);
    if stdout.trim().is_empty() {
        return vec![];
    }
    serde_json::from_str::<Vec<serde_json::Value>>(&stdout).unwrap_or_default()
}

#[test]
fn dedup_json_groups_identical_secrets() {
    let findings = scan_dedup_two_procs(&[("DEDUP_TEST_PASSWORD", "supersecret123")]);
    // Should have exactly one deduped entry for DEDUP_TEST_PASSWORD
    let matching: Vec<_> = findings
        .iter()
        .filter(|f| f["name"].as_str() == Some("DEDUP_TEST_PASSWORD"))
        .collect();
    assert_eq!(
        matching.len(),
        1,
        "dedup should merge DEDUP_TEST_PASSWORD into one entry"
    );

    let entry = matching[0];
    let procs = entry["processes"]
        .as_array()
        .expect("should have processes array");
    assert!(
        procs.len() >= 2,
        "should reference at least 2 processes, got {}",
        procs.len()
    );

    // Each process ref should have pid and process fields
    for p in procs {
        assert!(p["pid"].is_number(), "process ref should have numeric pid");
        assert!(
            p["process"].is_string(),
            "process ref should have process name"
        );
    }
}

#[test]
fn dedup_json_has_correct_structure() {
    let findings = scan_dedup_two_procs(&[(
        "AWS_SECRET_ACCESS_KEY",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    )]);
    let matching: Vec<_> = findings
        .iter()
        .filter(|f| f["name"].as_str() == Some("AWS_SECRET_ACCESS_KEY"))
        .collect();
    assert!(!matching.is_empty(), "should detect AWS_SECRET_ACCESS_KEY");

    let entry = matching[0];
    assert!(entry["confidence"].is_string(), "should have confidence");
    assert!(
        entry["detections"].is_array(),
        "should have detections array"
    );
    assert!(entry["processes"].is_array(), "should have processes array");
    assert!(entry["value"].is_string(), "should have value");
}

#[test]
fn dedup_text_output_contains_seen_in() {
    let mut child1 = {
        let mut cmd = Command::new(demo_bin());
        cmd.env_clear();
        cmd.env("HOME", "/tmp");
        cmd.env("PATH", "/usr/bin:/bin");
        cmd.env("DB_PASSWORD", "mysecretpassword123");
        cmd.stdin(Stdio::piped());
        cmd.stdout(Stdio::null());
        cmd.stderr(Stdio::null());
        cmd.spawn().unwrap()
    };
    let mut child2 = {
        let mut cmd = Command::new(demo_bin());
        cmd.env_clear();
        cmd.env("HOME", "/tmp");
        cmd.env("PATH", "/usr/bin:/bin");
        cmd.env("DB_PASSWORD", "mysecretpassword123");
        cmd.stdin(Stdio::piped());
        cmd.stdout(Stdio::null());
        cmd.stderr(Stdio::null());
        cmd.spawn().unwrap()
    };

    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args(["--process-name", "demo_target", "--no-color"])
        .output()
        .unwrap();

    let _ = child1.stdin.take().unwrap().write_all(b"\n");
    let _ = child1.wait();
    let _ = child2.stdin.take().unwrap().write_all(b"\n");
    let _ = child2.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("seen in"),
        "dedup text output should contain 'seen in'"
    );
    assert!(
        stdout.contains("Unique secrets:"),
        "dedup text should show unique secrets count"
    );
}

#[test]
fn dedup_csv_has_correct_header() {
    let mut child = {
        let mut cmd = Command::new(demo_bin());
        cmd.env_clear();
        cmd.env("HOME", "/tmp");
        cmd.env("PATH", "/usr/bin:/bin");
        cmd.env("DB_PASSWORD", "hunter2");
        cmd.stdin(Stdio::piped());
        cmd.stdout(Stdio::null());
        cmd.stderr(Stdio::null());
        cmd.spawn().unwrap()
    };
    let pid = child.id();

    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args(["--pid", &pid.to_string(), "--format", "csv"])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let first_line = stdout.lines().next().unwrap_or("");
    assert_eq!(
        first_line, "name,value,confidence,rules,process_count,pids",
        "dedup CSV header should match expected columns"
    );
}

#[test]
fn dedup_with_redact_hides_values() {
    let findings = {
        let mut child1 = {
            let mut cmd = Command::new(demo_bin());
            cmd.env_clear();
            cmd.env("HOME", "/tmp");
            cmd.env("PATH", "/usr/bin:/bin");
            cmd.env("DB_PASSWORD", "mysuperlongsecret123");
            cmd.stdin(Stdio::piped());
            cmd.stdout(Stdio::null());
            cmd.stderr(Stdio::null());
            cmd.spawn().unwrap()
        };
        let pid = child1.id();

        std::thread::sleep(std::time::Duration::from_millis(100));

        let output = Command::new(envex_bin())
            .args(["--pid", &pid.to_string(), "--redact", "--format", "json"])
            .output()
            .unwrap();

        let _ = child1.stdin.take().unwrap().write_all(b"\n");
        let _ = child1.wait();

        let stdout = String::from_utf8_lossy(&output.stdout);
        serde_json::from_str::<Vec<serde_json::Value>>(&stdout).unwrap_or_default()
    };

    let matching: Vec<_> = findings
        .iter()
        .filter(|f| f["name"].as_str() == Some("DB_PASSWORD"))
        .collect();
    assert!(!matching.is_empty(), "should detect DB_PASSWORD");
    let val = matching[0]["value"].as_str().unwrap();
    assert!(val.contains('*'), "redacted value should contain asterisks");
    assert!(
        !val.contains("mysuperlongsecret123"),
        "redacted value should not contain full secret"
    );
}

// ===========================================================================
// Feature: exe and cmdline fields in JSON output
// ===========================================================================

#[test]
fn json_output_includes_exe_field() {
    let findings = scan_env_vars(&[(
        "ITEST_EXE_TOKEN",
        "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij",
    )]);
    let f = find_by_name(&findings, "ITEST_EXE_TOKEN");
    assert!(f.is_some(), "should detect ITEST_EXE_TOKEN");
    let val = f.unwrap();
    // exe should be present and point to the demo_target binary
    let exe = val["exe"].as_str();
    assert!(exe.is_some(), "exe field should be present");
    assert!(
        exe.unwrap().contains("demo_target"),
        "exe should point to demo_target binary"
    );
}

#[test]
fn json_output_includes_cmdline_field() {
    let findings = scan_env_vars(&[(
        "ITEST_CMD_TOKEN",
        "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij",
    )]);
    let f = find_by_name(&findings, "ITEST_CMD_TOKEN");
    assert!(f.is_some(), "should detect ITEST_CMD_TOKEN");
    let val = f.unwrap();
    // cmdline should be present and contain the demo_target path
    let cmdline = val["cmdline"].as_str();
    assert!(cmdline.is_some(), "cmdline field should be present");
    assert!(
        cmdline.unwrap().contains("demo_target"),
        "cmdline should contain demo_target"
    );
}

// ===========================================================================
// Feature: self-exclusion (envex does not report its own PID)
// ===========================================================================

#[test]
fn self_exclusion_hides_own_pid() {
    // Set a secret on envex itself — it should still not appear in findings
    let output = Command::new(envex_bin())
        .env(
            "ITEST_SELF_SECRET",
            "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij",
        )
        .args(["--show-all", "--format", "json"])
        .output()
        .expect("failed to run envex");

    let stdout = String::from_utf8_lossy(&output.stdout);
    if stdout.trim().is_empty() {
        return; // No findings at all — self was excluded, pass
    }
    let findings: Vec<serde_json::Value> = serde_json::from_str(&stdout).unwrap_or_default();

    // No finding should have envex's own PID as the process name
    let envex_pid_findings: Vec<_> = findings
        .iter()
        .filter(|f| {
            f["name"].as_str() == Some("ITEST_SELF_SECRET")
                && f["process"].as_str() == Some("envex")
        })
        .collect();
    assert!(
        envex_pid_findings.is_empty(),
        "envex should not report findings from its own process"
    );
}

// ===========================================================================
// Feature: tunable entropy threshold (--min-entropy)
// ===========================================================================

#[test]
fn min_entropy_flag_raises_threshold() {
    // A random-ish string that passes at 4.5 but should fail at a very high threshold
    let random_val = "aB3xK9mQ2wR7jL5nP1vT6cY8hD4fG0s";
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("ITEST_ENTROPY_TUNABLE", random_val);
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    // With default threshold (4.5), entropy should catch it
    let out_default = Command::new(envex_bin())
        .args(["--pid", &pid.to_string(), "--show-all", "--format", "json"])
        .output()
        .unwrap();
    let stdout_default = String::from_utf8_lossy(&out_default.stdout);
    let default_findings: Vec<serde_json::Value> =
        serde_json::from_str(&stdout_default).unwrap_or_default();
    let found_default = default_findings
        .iter()
        .any(|f| f["name"].as_str() == Some("ITEST_ENTROPY_TUNABLE"));

    // With very high threshold (6.0), entropy should NOT catch it
    let out_high = Command::new(envex_bin())
        .args([
            "--pid",
            &pid.to_string(),
            "--show-all",
            "--format",
            "json",
            "--min-entropy",
            "6.0",
        ])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    let stdout_high = String::from_utf8_lossy(&out_high.stdout);
    let high_findings: Vec<serde_json::Value> =
        serde_json::from_str(&stdout_high).unwrap_or_default();
    let found_high = high_findings
        .iter()
        .any(|f| f["name"].as_str() == Some("ITEST_ENTROPY_TUNABLE"));

    assert!(
        found_default,
        "default entropy threshold should catch the random string"
    );
    assert!(
        !found_high,
        "high entropy threshold (6.0) should filter it out"
    );
}

// ===========================================================================
// Feature: JSONL output format
// ===========================================================================

#[test]
fn jsonl_format_outputs_one_json_per_line() {
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("ITEST_JSONL_PASSWORD", "hunter2");
    cmd.env(
        "ITEST_JSONL_TOKEN",
        "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij",
    );
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args(["--pid", &pid.to_string(), "--show-all", "--format", "jsonl"])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.trim().lines().collect();
    assert!(
        lines.len() >= 2,
        "should have at least 2 JSONL lines, got {}",
        lines.len()
    );

    // Each line should be valid JSON
    for line in &lines {
        let parsed: Result<serde_json::Value, _> = serde_json::from_str(line);
        assert!(
            parsed.is_ok(),
            "each JSONL line should be valid JSON, got: {}",
            line
        );
    }

    // Should contain our test findings
    let all_names: Vec<String> = lines
        .iter()
        .filter_map(|line| {
            let v: serde_json::Value = serde_json::from_str(line).ok()?;
            v["name"].as_str().map(String::from)
        })
        .collect();
    assert!(
        all_names.contains(&"ITEST_JSONL_PASSWORD".to_string()),
        "should contain ITEST_JSONL_PASSWORD"
    );
    assert!(
        all_names.contains(&"ITEST_JSONL_TOKEN".to_string()),
        "should contain ITEST_JSONL_TOKEN"
    );
}

#[test]
fn jsonl_dedup_format_outputs_one_json_per_line() {
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("ITEST_JSONLD_PASSWORD", "hunter2");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args(["--pid", &pid.to_string(), "--format", "jsonl"])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.trim().lines().collect();
    assert!(!lines.is_empty(), "should have at least 1 JSONL line");

    // Each line should be valid JSON with "processes" array (dedup format)
    for line in &lines {
        let parsed: serde_json::Value =
            serde_json::from_str(line).expect("each line should be valid JSON");
        assert!(
            parsed["processes"].is_array(),
            "dedup JSONL should have processes array"
        );
    }
}

// ===========================================================================
// Feature: UID filter
// ===========================================================================

#[test]
fn uid_filter_includes_matching_process() {
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("ITEST_UID_PASSWORD", "hunter2");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    // Get our own UID — the child runs as the same user
    let my_uid = unsafe { libc::getuid() };

    let output = Command::new(envex_bin())
        .args([
            "--pid",
            &pid.to_string(),
            "--uid",
            &my_uid.to_string(),
            "--show-all",
            "--format",
            "json",
        ])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let findings: Vec<serde_json::Value> = serde_json::from_str(&stdout).unwrap_or_default();
    assert!(
        find_by_name(&findings, "ITEST_UID_PASSWORD").is_some(),
        "should find secret when UID matches"
    );
}

#[test]
fn uid_filter_excludes_non_matching_process() {
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("ITEST_UID2_PASSWORD", "hunter2");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    // Use UID 99999 which our process definitely isn't
    let output = Command::new(envex_bin())
        .args([
            "--pid",
            &pid.to_string(),
            "--uid",
            "99999",
            "--show-all",
            "--format",
            "json",
        ])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.trim().is_empty() || stdout.trim() == "[]",
        "should find nothing when UID doesn't match"
    );
}

// ===========================================================================
// Feature: Allowlist (--allow-name, --allow-value)
// ===========================================================================

#[test]
fn allow_name_suppresses_finding() {
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("ITEST_ALLOW_PASSWORD", "hunter2");
    cmd.env("ITEST_ALLOW_API_KEY", "somekey123");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args([
            "--pid",
            &pid.to_string(),
            "--show-all",
            "--format",
            "json",
            "--allow-name",
            "ITEST_ALLOW_PASSWORD",
        ])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let findings: Vec<serde_json::Value> = serde_json::from_str(&stdout).unwrap_or_default();
    assert!(
        find_by_name(&findings, "ITEST_ALLOW_PASSWORD").is_none(),
        "allowlisted name should be suppressed"
    );
    assert!(
        find_by_name(&findings, "ITEST_ALLOW_API_KEY").is_some(),
        "non-allowlisted name should still be found"
    );
}

#[test]
fn allow_value_suppresses_finding() {
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("ITEST_ALV_PASSWORD", "known-safe-value-123");
    cmd.env("ITEST_ALV_SECRET", "actual-secret-456");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args([
            "--pid",
            &pid.to_string(),
            "--show-all",
            "--format",
            "json",
            "--allow-value",
            "known-safe-value",
        ])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let findings: Vec<serde_json::Value> = serde_json::from_str(&stdout).unwrap_or_default();
    assert!(
        find_by_name(&findings, "ITEST_ALV_PASSWORD").is_none(),
        "allowlisted value should be suppressed"
    );
    assert!(
        find_by_name(&findings, "ITEST_ALV_SECRET").is_some(),
        "non-allowlisted value should still be found"
    );
}

// ===========================================================================
// Feature: SARIF output format
// ===========================================================================

#[test]
fn sarif_format_valid_structure() {
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("ITEST_SARIF_PASSWORD", "hunter2");
    cmd.env(
        "ITEST_SARIF_TOKEN",
        "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij",
    );
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args(["--pid", &pid.to_string(), "--show-all", "--format", "sarif"])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let sarif: serde_json::Value =
        serde_json::from_str(&stdout).expect("SARIF output should be valid JSON");

    // Check SARIF envelope
    assert_eq!(sarif["version"].as_str(), Some("2.1.0"));
    assert!(sarif["$schema"].as_str().unwrap().contains("sarif"));

    // Check runs array
    let runs = sarif["runs"].as_array().expect("should have runs array");
    assert_eq!(runs.len(), 1);

    // Check tool driver
    let driver = &runs[0]["tool"]["driver"];
    assert_eq!(driver["name"].as_str(), Some("envex"));
    assert!(!driver["rules"].as_array().unwrap().is_empty());

    // Check results
    let results = runs[0]["results"]
        .as_array()
        .expect("should have results array");
    assert!(results.len() >= 2, "should have at least 2 results");

    // Each result should have required SARIF fields
    for r in results {
        assert!(r["ruleId"].as_str().is_some(), "result needs ruleId");
        assert!(r["level"].as_str().is_some(), "result needs level");
        assert!(
            r["message"]["text"].as_str().is_some(),
            "result needs message"
        );
        assert!(
            r["locations"].as_array().is_some(),
            "result needs locations"
        );
    }
}

#[test]
fn sarif_format_respects_redact() {
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("ITEST_SARIF_REDACT_PASSWORD", "my-super-secret-password");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args([
            "--pid",
            &pid.to_string(),
            "--show-all",
            "--format",
            "sarif",
            "--redact",
        ])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("my-super-secret-password"),
        "redacted SARIF should not contain raw secret"
    );
    assert!(
        stdout.contains("****"),
        "redacted SARIF should contain asterisks"
    );
}

// ===========================================================================
// Feature: Watch mode --timeout
// ===========================================================================

#[test]
fn watch_timeout_exits_cleanly() {
    let mut cmd = Command::new(demo_bin());
    cmd.env_clear();
    cmd.env("HOME", "/tmp");
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("ITEST_TIMEOUT_PASSWORD", "hunter2");
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    std::thread::sleep(std::time::Duration::from_millis(100));

    let output = Command::new(envex_bin())
        .args([
            "--pid",
            &pid.to_string(),
            "--show-all",
            "--format",
            "json",
            "--watch",
            "1",
            "--timeout",
            "2",
        ])
        .output()
        .unwrap();

    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let _ = child.wait();

    // The process should have exited (not hung forever)
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("[watch] Done"),
        "should print final summary on timeout exit, got: {}",
        stderr,
    );
}
