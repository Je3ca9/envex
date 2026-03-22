use std::collections::HashMap;
use std::fs;
use std::path::Path;

use regex::Regex;

// External rule format loaders support:
// - Gitleaks TOML   https://github.com/gitleaks/gitleaks
// - Kingfisher YAML https://github.com/trufflesecurity/kingfisher

use crate::rules::{
    self, Confidence, ExternalRuleFile, GitleaksConfig, KingfisherConfig, MatchSource, NAME_RULES,
    NameMatch, VALUE_RULES,
};

// ---------------------------------------------------------------------------
// A single detection hit
// ---------------------------------------------------------------------------

/// One reason a variable was flagged.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Detection {
    pub rule_id: String,
    pub description: String,
    pub confidence: Confidence,
    pub source: MatchSource,
}

// ---------------------------------------------------------------------------
// Internal compiled rule types
// ---------------------------------------------------------------------------

struct CompiledNameRule {
    id: String,
    description: String,
    pattern: String, // uppercase
    match_kind: NameMatch,
    confidence: Confidence,
}

struct CompiledValueRule {
    id: String,
    description: String,
    regex: Regex,
    confidence: Confidence,
}

// ---------------------------------------------------------------------------
// Detection engine
// ---------------------------------------------------------------------------

pub struct Engine {
    name_rules: Vec<CompiledNameRule>,
    value_rules: Vec<CompiledValueRule>,
    pub entropy_enabled: bool,
    pub entropy_threshold: f64,
    pub entropy_min_len: usize,
}

impl Engine {
    /// Create a new engine with all built-in rules compiled.
    pub fn new() -> Self {
        let name_rules: Vec<CompiledNameRule> = NAME_RULES
            .iter()
            .map(|r| CompiledNameRule {
                id: r.id.to_string(),
                description: r.description.to_string(),
                pattern: r.pattern.to_string(),
                match_kind: r.match_kind.clone(),
                confidence: r.confidence,
            })
            .collect();

        let value_rules: Vec<CompiledValueRule> = VALUE_RULES
            .iter()
            .filter_map(|r| match Regex::new(r.pattern) {
                Ok(regex) => Some(CompiledValueRule {
                    id: r.id.to_string(),
                    description: r.description.to_string(),
                    regex,
                    confidence: r.confidence,
                }),
                Err(e) => {
                    eprintln!("warning: built-in rule '{}': bad regex: {}", r.id, e);
                    None
                }
            })
            .collect();

        Engine {
            name_rules,
            value_rules,
            entropy_enabled: true,
            entropy_threshold: 4.5,
            entropy_min_len: 16,
        }
    }

    /// Load additional rules from a file.
    /// Auto-detects format: .toml → Gitleaks/Betterleaks, .yaml/.yml → envex or Kingfisher.
    pub fn load_rules_file(&mut self, path: &Path) -> Result<usize, String> {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase();
        let content = fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {}", path.display(), e))?;

        match ext.as_str() {
            "toml" => self.load_gitleaks_toml(&content, path),
            _ => self.load_yaml(&content, path),
        }
    }

    /// Load rules from Gitleaks / Betterleaks TOML format.
    fn load_gitleaks_toml(&mut self, content: &str, path: &Path) -> Result<usize, String> {
        let config: GitleaksConfig = toml::from_str(content)
            .map_err(|e| format!("cannot parse TOML {}: {}", path.display(), e))?;

        let mut count = 0;
        for r in &config.rules {
            if let Some(ref pattern) = r.regex {
                if pattern.is_empty() {
                    continue;
                }
                match Regex::new(pattern) {
                    Ok(regex) => {
                        self.value_rules.push(CompiledValueRule {
                            id: r.id.clone(),
                            description: if r.description.is_empty() {
                                r.id.replace('-', " ")
                            } else {
                                r.description.clone()
                            },
                            regex,
                            confidence: Confidence::High,
                        });
                        count += 1;
                    }
                    Err(e) => {
                        eprintln!(
                            "warning: skipping gitleaks rule '{}': bad regex: {}",
                            r.id, e
                        );
                    }
                }
            }
        }
        Ok(count)
    }

    /// Load rules from a YAML file (tries envex native format, then Kingfisher).
    fn load_yaml(&mut self, content: &str, path: &Path) -> Result<usize, String> {
        // Try envex native format first
        if let Ok(file) = serde_yaml::from_str::<ExternalRuleFile>(content)
            && (!file.name_rules.is_empty() || !file.value_rules.is_empty())
        {
            return self.load_envex_yaml(&file);
        }
        // Fall back to Kingfisher format
        if let Ok(config) = serde_yaml::from_str::<KingfisherConfig>(content)
            && !config.rules.is_empty()
        {
            return self.load_kingfisher_yaml(&config, path);
        }
        Err(format!(
            "cannot parse {}: unrecognized YAML format",
            path.display()
        ))
    }

    /// Load envex-native YAML rules.
    fn load_envex_yaml(&mut self, file: &ExternalRuleFile) -> Result<usize, String> {
        let mut count = 0;

        for r in &file.name_rules {
            self.name_rules.push(CompiledNameRule {
                id: r.id.clone(),
                description: r.description.clone(),
                pattern: r.pattern.to_uppercase(),
                match_kind: rules::parse_match_kind(&r.match_kind),
                confidence: rules::parse_confidence(&r.confidence),
            });
            count += 1;
        }

        for r in &file.value_rules {
            match Regex::new(&r.pattern) {
                Ok(regex) => {
                    self.value_rules.push(CompiledValueRule {
                        id: r.id.clone(),
                        description: r.description.clone(),
                        regex,
                        confidence: rules::parse_confidence(&r.confidence),
                    });
                    count += 1;
                }
                Err(e) => {
                    eprintln!("warning: skipping rule '{}': bad regex: {}", r.id, e);
                }
            }
        }

        Ok(count)
    }

    /// Load rules from Kingfisher YAML format.
    fn load_kingfisher_yaml(
        &mut self,
        config: &KingfisherConfig,
        path: &Path,
    ) -> Result<usize, String> {
        let mut count = 0;
        for r in &config.rules {
            // Use "pattern" or "regex" field, whichever is present
            let pat = r.pattern.as_deref().or(r.regex.as_deref());
            if let Some(pattern) = pat {
                if pattern.is_empty() {
                    continue;
                }
                match Regex::new(pattern) {
                    Ok(regex) => {
                        self.value_rules.push(CompiledValueRule {
                            id: r.id.clone(),
                            description: if r.description.is_empty() {
                                r.id.replace('-', " ")
                            } else {
                                r.description.clone()
                            },
                            regex,
                            confidence: rules::parse_confidence(&r.severity),
                        });
                        count += 1;
                    }
                    Err(e) => {
                        eprintln!(
                            "warning: skipping kingfisher rule '{}': bad regex: {}",
                            r.id, e
                        );
                    }
                }
            } else {
                eprintln!(
                    "warning: skipping kingfisher rule '{}': no pattern/regex in {}",
                    r.id,
                    path.display()
                );
            }
        }
        Ok(count)
    }

    /// Return the total number of loaded rules.
    pub fn rule_count(&self) -> usize {
        self.name_rules.len() + self.value_rules.len()
    }

    /// List all loaded rules (for --list-rules).
    pub fn list_rules(&self) -> Vec<(String, String, String)> {
        let mut out = Vec::new();
        for r in &self.name_rules {
            out.push((r.id.clone(), "name".to_string(), r.description.clone()));
        }
        for r in &self.value_rules {
            out.push((r.id.clone(), "value".to_string(), r.description.clone()));
        }
        out
    }

    /// Analyze a single environment variable (name + value).
    /// Returns all detections, which may be empty.
    pub fn analyze(&self, name: &str, value: &str) -> Vec<Detection> {
        let mut detections = Vec::new();

        // --- Layer 1: Name-based matching (take best match) ---
        let upper_name = name.to_uppercase();
        let mut best_name: Option<&CompiledNameRule> = None;

        for rule in &self.name_rules {
            let matched = match &rule.match_kind {
                NameMatch::Exact => upper_name == rule.pattern,
                NameMatch::Prefix => upper_name.starts_with(&rule.pattern),
                NameMatch::Suffix => upper_name.ends_with(&rule.pattern),
                NameMatch::Contains => upper_name.contains(&rule.pattern),
            };
            if matched {
                match &best_name {
                    None => best_name = Some(rule),
                    Some(prev) => {
                        // Prefer higher confidence, then more specific match kinds
                        if rule.confidence > prev.confidence
                            || (rule.confidence == prev.confidence
                                && specificity(&rule.match_kind) > specificity(&prev.match_kind))
                        {
                            best_name = Some(rule);
                        }
                    }
                }
            }
        }

        if let Some(rule) = best_name {
            detections.push(Detection {
                rule_id: rule.id.clone(),
                description: rule.description.clone(),
                confidence: rule.confidence,
                source: MatchSource::Name,
            });
        }

        // --- Layer 2: Value pattern matching (collect all hits) ---
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            for rule in &self.value_rules {
                if rule.regex.is_match(trimmed) {
                    detections.push(Detection {
                        rule_id: rule.id.clone(),
                        description: rule.description.clone(),
                        confidence: rule.confidence,
                        source: MatchSource::Value,
                    });
                }
            }
        }

        // --- Layer 3: Entropy (only if no other detections) ---
        if self.entropy_enabled && detections.is_empty() && trimmed.len() >= self.entropy_min_len {
            let ent = shannon_entropy(trimmed);
            if ent >= self.entropy_threshold {
                detections.push(Detection {
                    rule_id: "entropy".to_string(),
                    description: format!("High entropy value ({:.2} bits)", ent),
                    confidence: Confidence::Low,
                    source: MatchSource::Entropy,
                });
            }
        }

        detections
    }
}

/// Rank match specificity: exact > prefix/suffix > contains.
fn specificity(kind: &NameMatch) -> u8 {
    match kind {
        NameMatch::Exact => 3,
        NameMatch::Prefix | NameMatch::Suffix => 2,
        NameMatch::Contains => 1,
    }
}

/// Calculate Shannon entropy of a string (bits per character).
fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let len = s.len() as f64;
    let mut freq: HashMap<u8, usize> = HashMap::new();
    for &b in s.as_bytes() {
        *freq.entry(b).or_insert(0) += 1;
    }
    freq.values().fold(0.0_f64, |acc, &count| {
        let p = count as f64 / len;
        acc - p * p.log2()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_entropy_random() {
        // High-entropy string
        let e = shannon_entropy("aB3$kL9!mN2@pQ5#");
        assert!(e > 3.5, "expected high entropy, got {}", e);
    }

    #[test]
    fn test_entropy_low() {
        let e = shannon_entropy("aaaaaaaaaaaaaaaa");
        assert!(e < 0.1, "expected near-zero entropy, got {}", e);
    }

    #[test]
    fn test_name_detection() {
        let engine = Engine::new();
        let hits = engine.analyze("DATABASE_PASSWORD", "hunter2");
        assert!(!hits.is_empty());
        assert_eq!(hits[0].source.to_string(), "name");
        assert_eq!(hits[0].confidence, Confidence::High);
    }

    #[test]
    fn test_value_detection_github_pat() {
        let engine = Engine::new();
        let hits = engine.analyze("RANDOM_VAR", "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij");
        assert!(!hits.is_empty());
        assert_eq!(hits[0].rule_id, "github-pat");
    }

    #[test]
    fn test_no_false_positive() {
        let engine = Engine::new();
        let hits = engine.analyze("HOME", "/home/user");
        assert!(hits.is_empty());
    }

    #[test]
    fn test_entropy_fallback() {
        let engine = Engine::new();
        // Random-looking string that doesn't match any value rule
        let hits = engine.analyze("CUSTOM_DATA", "xK9mQ2pL7nR4wE6yH8jF3aT5bV0cU1dGiOsSzW");
        assert!(!hits.is_empty());
        assert_eq!(hits[0].rule_id, "entropy");
    }
}
