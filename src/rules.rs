use serde::Deserialize;

// ---------------------------------------------------------------------------
// Rule sources and attribution
// ---------------------------------------------------------------------------
//
// The built-in detection rules in this file were written for envex but draw on
// publicly documented token formats from service providers and on pattern
// libraries published by the following open-source projects:
//
// - Gitleaks         MIT       https://github.com/gitleaks/gitleaks
// - Betterleaks      MIT       https://github.com/chrisandoryan/Betterleaks
// - Kingfisher       Apache-2  https://github.com/trufflesecurity/kingfisher
//
// Provider token format references:
//   AWS      https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html
//   GitHub   https://github.blog/changelog/2021-03-31-authentication-token-format-updates-are-generally-available/
//   GitLab   https://docs.gitlab.com/ee/security/token_overview.html
//   Slack    https://api.slack.com/authentication/token-types
//   Stripe   https://docs.stripe.com/keys
//   Google   https://cloud.google.com/docs/authentication/api-keys
//   Vault    https://developer.hashicorp.com/vault/docs/concepts/tokens
//
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Confidence levels
// ---------------------------------------------------------------------------

/// How confident we are that a detection is a real secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl std::fmt::Display for Confidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Confidence::High => write!(f, "HIGH"),
            Confidence::Medium => write!(f, "MED"),
            Confidence::Low => write!(f, "LOW"),
        }
    }
}

// ---------------------------------------------------------------------------
// How a detection was triggered
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, serde::Serialize)]
pub enum MatchSource {
    Name,
    Value,
    Entropy,
}

impl std::fmt::Display for MatchSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MatchSource::Name => write!(f, "name"),
            MatchSource::Value => write!(f, "value"),
            MatchSource::Entropy => write!(f, "entropy"),
        }
    }
}

// ---------------------------------------------------------------------------
// Name-matching strategy
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum NameMatch {
    Exact,
    Prefix,
    Suffix,
    Contains,
}

// ---------------------------------------------------------------------------
// Built-in name-based rules
// ---------------------------------------------------------------------------

/// A static rule that matches environment variable names.
pub struct NameEntry {
    pub id: &'static str,
    pub description: &'static str,
    pub pattern: &'static str,
    pub match_kind: NameMatch,
    pub confidence: Confidence,
}

/// All built-in name-based rules, ordered from most to least specific.
/// Patterns are UPPERCASE — comparison is case-insensitive.
pub static NAME_RULES: &[NameEntry] = &[
    // ----- Passwords (high) -----
    NameEntry {
        id: "password",
        description: "Password",
        pattern: "PASSWORD",
        match_kind: NameMatch::Contains,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "passwd",
        description: "Password",
        pattern: "PASSWD",
        match_kind: NameMatch::Contains,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "pass-suffix",
        description: "Password",
        pattern: "_PASS",
        match_kind: NameMatch::Suffix,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "pwd-suffix",
        description: "Password",
        pattern: "_PWD",
        match_kind: NameMatch::Suffix,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "pass-exact",
        description: "Password",
        pattern: "PASS",
        match_kind: NameMatch::Exact,
        confidence: Confidence::High,
    },
    // ----- Secrets (high) -----
    NameEntry {
        id: "secret",
        description: "Secret",
        pattern: "SECRET",
        match_kind: NameMatch::Contains,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "private-key",
        description: "Private key",
        pattern: "PRIVATE_KEY",
        match_kind: NameMatch::Contains,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "privkey",
        description: "Private key",
        pattern: "PRIVKEY",
        match_kind: NameMatch::Contains,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "signing-key",
        description: "Signing key",
        pattern: "SIGNING_KEY",
        match_kind: NameMatch::Contains,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "encryption-key",
        description: "Encryption key",
        pattern: "ENCRYPTION_KEY",
        match_kind: NameMatch::Contains,
        confidence: Confidence::High,
    },
    // ----- API keys (high) -----
    NameEntry {
        id: "api-key",
        description: "API key",
        pattern: "API_KEY",
        match_kind: NameMatch::Contains,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "apikey",
        description: "API key",
        pattern: "APIKEY",
        match_kind: NameMatch::Contains,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "api-secret",
        description: "API secret",
        pattern: "API_SECRET",
        match_kind: NameMatch::Contains,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "api-token",
        description: "API token",
        pattern: "API_TOKEN",
        match_kind: NameMatch::Contains,
        confidence: Confidence::High,
    },
    // ----- Tokens (high) -----
    NameEntry {
        id: "access-token",
        description: "Access token",
        pattern: "ACCESS_TOKEN",
        match_kind: NameMatch::Contains,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "auth-token",
        description: "Auth token",
        pattern: "AUTH_TOKEN",
        match_kind: NameMatch::Contains,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "refresh-token",
        description: "Refresh token",
        pattern: "REFRESH_TOKEN",
        match_kind: NameMatch::Contains,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "bearer-token",
        description: "Bearer token",
        pattern: "BEARER",
        match_kind: NameMatch::Contains,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "jwt",
        description: "JSON Web Token",
        pattern: "JWT",
        match_kind: NameMatch::Contains,
        confidence: Confidence::High,
    },
    // ----- Credentials / auth (high) -----
    NameEntry {
        id: "credential",
        description: "Credential",
        pattern: "CREDENTIAL",
        match_kind: NameMatch::Contains,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "auth",
        description: "Auth secret",
        pattern: "_AUTH",
        match_kind: NameMatch::Suffix,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "oauth",
        description: "OAuth secret",
        pattern: "OAUTH",
        match_kind: NameMatch::Contains,
        confidence: Confidence::High,
    },
    // ----- Connection strings (high) -----
    NameEntry {
        id: "connection-string",
        description: "Connection string",
        pattern: "CONNECTION_STRING",
        match_kind: NameMatch::Contains,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "conn-str",
        description: "Connection string",
        pattern: "CONN_STR",
        match_kind: NameMatch::Contains,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "database-url",
        description: "Database URL",
        pattern: "DATABASE_URL",
        match_kind: NameMatch::Contains,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "dsn",
        description: "DSN",
        pattern: "DSN",
        match_kind: NameMatch::Contains,
        confidence: Confidence::High,
    },
    // ----- Provider-specific (high) -----
    NameEntry {
        id: "aws-secret",
        description: "AWS secret key",
        pattern: "AWS_SECRET_ACCESS_KEY",
        match_kind: NameMatch::Exact,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "aws-session",
        description: "AWS session token",
        pattern: "AWS_SESSION_TOKEN",
        match_kind: NameMatch::Exact,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "github-token",
        description: "GitHub token",
        pattern: "GITHUB_TOKEN",
        match_kind: NameMatch::Exact,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "gitlab-token",
        description: "GitLab token",
        pattern: "GITLAB_TOKEN",
        match_kind: NameMatch::Exact,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "slack-token",
        description: "Slack token",
        pattern: "SLACK_TOKEN",
        match_kind: NameMatch::Exact,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "stripe-key",
        description: "Stripe key",
        pattern: "STRIPE_SECRET_KEY",
        match_kind: NameMatch::Exact,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "openai-key",
        description: "OpenAI API key",
        pattern: "OPENAI_API_KEY",
        match_kind: NameMatch::Exact,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "anthropic-key",
        description: "Anthropic API key",
        pattern: "ANTHROPIC_API_KEY",
        match_kind: NameMatch::Exact,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "sendgrid-key",
        description: "SendGrid API key",
        pattern: "SENDGRID_API_KEY",
        match_kind: NameMatch::Exact,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "twilio-token",
        description: "Twilio auth token",
        pattern: "TWILIO_AUTH_TOKEN",
        match_kind: NameMatch::Exact,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "docker-password",
        description: "Docker password",
        pattern: "DOCKER_PASSWORD",
        match_kind: NameMatch::Exact,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "npm-token",
        description: "NPM token",
        pattern: "NPM_TOKEN",
        match_kind: NameMatch::Exact,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "pypi-token",
        description: "PyPI token",
        pattern: "PYPI_TOKEN",
        match_kind: NameMatch::Exact,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "nuget-key",
        description: "NuGet API key",
        pattern: "NUGET_API_KEY",
        match_kind: NameMatch::Exact,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "gcp-key",
        description: "GCP service account key",
        pattern: "GOOGLE_APPLICATION_CREDENTIALS",
        match_kind: NameMatch::Exact,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "azure-secret",
        description: "Azure secret",
        pattern: "AZURE_CLIENT_SECRET",
        match_kind: NameMatch::Exact,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "vault-token",
        description: "Vault token",
        pattern: "VAULT_TOKEN",
        match_kind: NameMatch::Exact,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "circleci-token",
        description: "CircleCI token",
        pattern: "CIRCLECI_TOKEN",
        match_kind: NameMatch::Exact,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "travis-token",
        description: "Travis CI token",
        pattern: "TRAVIS_TOKEN",
        match_kind: NameMatch::Exact,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "sentry-dsn",
        description: "Sentry DSN",
        pattern: "SENTRY_DSN",
        match_kind: NameMatch::Exact,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "datadog-key",
        description: "Datadog API key",
        pattern: "DD_API_KEY",
        match_kind: NameMatch::Exact,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "heroku-key",
        description: "Heroku API key",
        pattern: "HEROKU_API_KEY",
        match_kind: NameMatch::Exact,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "netlify-token",
        description: "Netlify auth token",
        pattern: "NETLIFY_AUTH_TOKEN",
        match_kind: NameMatch::Exact,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "vercel-token",
        description: "Vercel token",
        pattern: "VERCEL_TOKEN",
        match_kind: NameMatch::Exact,
        confidence: Confidence::High,
    },
    NameEntry {
        id: "codecov-token",
        description: "Codecov token",
        pattern: "CODECOV_TOKEN",
        match_kind: NameMatch::Exact,
        confidence: Confidence::High,
    },
    // ----- Token (medium — generic suffix) -----
    NameEntry {
        id: "token-suffix",
        description: "Token",
        pattern: "_TOKEN",
        match_kind: NameMatch::Suffix,
        confidence: Confidence::Medium,
    },
    NameEntry {
        id: "token-prefix",
        description: "Token",
        pattern: "TOKEN_",
        match_kind: NameMatch::Prefix,
        confidence: Confidence::Medium,
    },
    // ----- Key (medium — generic suffix) -----
    NameEntry {
        id: "key-suffix",
        description: "Key",
        pattern: "_KEY",
        match_kind: NameMatch::Suffix,
        confidence: Confidence::Medium,
    },
    NameEntry {
        id: "secret-suffix",
        description: "Secret",
        pattern: "_SECRET",
        match_kind: NameMatch::Suffix,
        confidence: Confidence::Medium,
    },
    // ----- Certificates (medium) -----
    NameEntry {
        id: "certificate",
        description: "Certificate",
        pattern: "CERTIFICATE",
        match_kind: NameMatch::Contains,
        confidence: Confidence::Medium,
    },
    NameEntry {
        id: "cert-suffix",
        description: "Certificate",
        pattern: "_CERT",
        match_kind: NameMatch::Suffix,
        confidence: Confidence::Medium,
    },
    NameEntry {
        id: "ssl-key",
        description: "SSL key",
        pattern: "SSL_KEY",
        match_kind: NameMatch::Contains,
        confidence: Confidence::Medium,
    },
    NameEntry {
        id: "tls-key",
        description: "TLS key",
        pattern: "TLS_KEY",
        match_kind: NameMatch::Contains,
        confidence: Confidence::Medium,
    },
];

// ---------------------------------------------------------------------------
// Built-in value-based rules (regex patterns for known secret formats)
// ---------------------------------------------------------------------------

/// A static rule that matches environment variable values via regex.
pub struct ValueEntry {
    pub id: &'static str,
    pub description: &'static str,
    pub pattern: &'static str,
    pub confidence: Confidence,
}

/// Value rules: regex patterns matching known secret token formats.
/// These are compiled into Regex objects by the detection engine at startup.
pub static VALUE_RULES: &[ValueEntry] = &[
    // ----- AWS -----
    ValueEntry {
        id: "aws-access-key",
        description: "AWS access key ID",
        pattern: r"(?:^|[^A-Z0-9])AKIA[0-9A-Z]{16}(?:$|[^A-Z0-9])",
        confidence: Confidence::High,
    },
    ValueEntry {
        id: "aws-secret-key",
        description: "AWS secret access key",
        pattern: r"(?:^|[^A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?:$|[^A-Za-z0-9/+=])",
        confidence: Confidence::Low,
    },
    // ----- GitHub -----
    ValueEntry {
        id: "github-pat",
        description: "GitHub personal access token",
        pattern: r"ghp_[A-Za-z0-9]{36}",
        confidence: Confidence::High,
    },
    ValueEntry {
        id: "github-oauth",
        description: "GitHub OAuth token",
        pattern: r"gho_[A-Za-z0-9]{36}",
        confidence: Confidence::High,
    },
    ValueEntry {
        id: "github-app",
        description: "GitHub App token",
        pattern: r"ghu_[A-Za-z0-9]{36}",
        confidence: Confidence::High,
    },
    ValueEntry {
        id: "github-app-install",
        description: "GitHub App install token",
        pattern: r"ghs_[A-Za-z0-9]{36}",
        confidence: Confidence::High,
    },
    ValueEntry {
        id: "github-fine-pat",
        description: "GitHub fine-grained PAT",
        pattern: r"github_pat_[A-Za-z0-9_]{82}",
        confidence: Confidence::High,
    },
    // ----- GitLab -----
    ValueEntry {
        id: "gitlab-pat",
        description: "GitLab personal access token",
        pattern: r"glpat-[A-Za-z0-9\-_]{20,}",
        confidence: Confidence::High,
    },
    ValueEntry {
        id: "gitlab-pipeline",
        description: "GitLab pipeline token",
        pattern: r"glptt-[A-Za-z0-9\-_]{20,}",
        confidence: Confidence::High,
    },
    ValueEntry {
        id: "gitlab-runner",
        description: "GitLab runner token",
        pattern: r"glrt-[A-Za-z0-9\-_]{20,}",
        confidence: Confidence::High,
    },
    // ----- Slack -----
    ValueEntry {
        id: "slack-bot",
        description: "Slack bot token",
        pattern: r"xoxb-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}",
        confidence: Confidence::High,
    },
    ValueEntry {
        id: "slack-user",
        description: "Slack user token",
        pattern: r"xoxp-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24,}",
        confidence: Confidence::High,
    },
    ValueEntry {
        id: "slack-app",
        description: "Slack app token",
        pattern: r"xapp-[0-9]-[A-Z0-9]{10,13}-[0-9]{12,14}-[a-z0-9]{64}",
        confidence: Confidence::High,
    },
    ValueEntry {
        id: "slack-webhook",
        description: "Slack webhook URL",
        pattern: r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[a-zA-Z0-9]{24}",
        confidence: Confidence::High,
    },
    // ----- Stripe -----
    ValueEntry {
        id: "stripe-secret",
        description: "Stripe secret key",
        pattern: r"sk_live_[A-Za-z0-9]{24,}",
        confidence: Confidence::High,
    },
    ValueEntry {
        id: "stripe-restricted",
        description: "Stripe restricted key",
        pattern: r"rk_live_[A-Za-z0-9]{24,}",
        confidence: Confidence::High,
    },
    ValueEntry {
        id: "stripe-test",
        description: "Stripe test key",
        pattern: r"sk_test_[A-Za-z0-9]{24,}",
        confidence: Confidence::Medium,
    },
    // ----- OpenAI -----
    ValueEntry {
        id: "openai-key",
        description: "OpenAI API key",
        pattern: r"sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}",
        confidence: Confidence::High,
    },
    ValueEntry {
        id: "openai-key-v2",
        description: "OpenAI API key (new)",
        pattern: r"sk-proj-[A-Za-z0-9\-_]{40,}",
        confidence: Confidence::High,
    },
    ValueEntry {
        id: "openai-key-svc",
        description: "OpenAI service key",
        pattern: r"sk-svcacct-[A-Za-z0-9\-_]{40,}",
        confidence: Confidence::High,
    },
    // ----- Anthropic -----
    ValueEntry {
        id: "anthropic-key",
        description: "Anthropic API key",
        pattern: r"sk-ant-api03-[A-Za-z0-9\-_]{93}",
        confidence: Confidence::High,
    },
    // ----- Google -----
    ValueEntry {
        id: "google-api-key",
        description: "Google API key",
        pattern: r"AIza[A-Za-z0-9\-_]{35}",
        confidence: Confidence::High,
    },
    ValueEntry {
        id: "google-oauth",
        description: "Google OAuth secret",
        pattern: r"GOCSPX-[A-Za-z0-9\-_]{28}",
        confidence: Confidence::High,
    },
    // ----- Hugging Face -----
    ValueEntry {
        id: "huggingface-token",
        description: "Hugging Face token",
        pattern: r"hf_[A-Za-z0-9]{34}",
        confidence: Confidence::High,
    },
    // ----- Twilio -----
    ValueEntry {
        id: "twilio-api-key",
        description: "Twilio API key",
        pattern: r"SK[0-9a-fA-F]{32}",
        confidence: Confidence::Medium,
    },
    // ----- SendGrid -----
    ValueEntry {
        id: "sendgrid-key",
        description: "SendGrid API key",
        pattern: r"SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}",
        confidence: Confidence::High,
    },
    // ----- NPM -----
    ValueEntry {
        id: "npm-token",
        description: "NPM access token",
        pattern: r"npm_[A-Za-z0-9]{36}",
        confidence: Confidence::High,
    },
    // ----- PyPI -----
    ValueEntry {
        id: "pypi-token",
        description: "PyPI API token",
        pattern: r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{50,}",
        confidence: Confidence::High,
    },
    // ----- HashiCorp Vault -----
    ValueEntry {
        id: "vault-token",
        description: "HashiCorp Vault token",
        pattern: r"hvs\.[A-Za-z0-9]{24,}",
        confidence: Confidence::High,
    },
    ValueEntry {
        id: "vault-batch",
        description: "Vault batch token",
        pattern: r"hvb\.[A-Za-z0-9]{24,}",
        confidence: Confidence::High,
    },
    // ----- DigitalOcean -----
    ValueEntry {
        id: "digitalocean-pat",
        description: "DigitalOcean PAT",
        pattern: r"dop_v1_[a-f0-9]{64}",
        confidence: Confidence::High,
    },
    ValueEntry {
        id: "digitalocean-oauth",
        description: "DigitalOcean OAuth",
        pattern: r"doo_v1_[a-f0-9]{64}",
        confidence: Confidence::High,
    },
    ValueEntry {
        id: "digitalocean-refresh",
        description: "DigitalOcean refresh",
        pattern: r"dor_v1_[a-f0-9]{64}",
        confidence: Confidence::High,
    },
    // ----- Shopify -----
    ValueEntry {
        id: "shopify-shared",
        description: "Shopify shared secret",
        pattern: r"shpss_[a-fA-F0-9]{32}",
        confidence: Confidence::High,
    },
    ValueEntry {
        id: "shopify-access",
        description: "Shopify access token",
        pattern: r"shpat_[a-fA-F0-9]{32}",
        confidence: Confidence::High,
    },
    ValueEntry {
        id: "shopify-custom",
        description: "Shopify custom app",
        pattern: r"shpca_[a-fA-F0-9]{32}",
        confidence: Confidence::High,
    },
    ValueEntry {
        id: "shopify-private",
        description: "Shopify private app",
        pattern: r"shppa_[a-fA-F0-9]{32}",
        confidence: Confidence::High,
    },
    // ----- Mailchimp -----
    ValueEntry {
        id: "mailchimp-key",
        description: "Mailchimp API key",
        pattern: r"[a-f0-9]{32}-us[0-9]{1,2}",
        confidence: Confidence::Medium,
    },
    // ----- Discord -----
    ValueEntry {
        id: "discord-bot",
        description: "Discord bot token",
        pattern: r"[MN][A-Za-z\d]{23,}\.[\w-]{6}\.[\w-]{27,}",
        confidence: Confidence::Medium,
    },
    // ----- Telegram -----
    ValueEntry {
        id: "telegram-bot",
        description: "Telegram bot token",
        pattern: r"[0-9]{5,15}:[A-Za-z0-9_\-]{35}",
        confidence: Confidence::Medium,
    },
    // ----- Generic patterns -----
    ValueEntry {
        id: "pem-private-key",
        description: "PEM private key",
        pattern: r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ED25519 )?PRIVATE KEY-----",
        confidence: Confidence::High,
    },
    ValueEntry {
        id: "jwt",
        description: "JSON Web Token",
        pattern: r"eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_.+/=]+",
        confidence: Confidence::Medium,
    },
    ValueEntry {
        id: "url-credentials",
        description: "URL with credentials",
        pattern: r"[a-z]{2,10}://[^:@/\s]+:[^@/\s]+@[^\s]+",
        confidence: Confidence::Medium,
    },
    ValueEntry {
        id: "bearer-token",
        description: "Bearer token",
        pattern: r"(?i)^Bearer\s+[A-Za-z0-9\-_.~+/]+=*$",
        confidence: Confidence::Medium,
    },
];

// ---------------------------------------------------------------------------
// External rule file (YAML) schema
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct ExternalRuleFile {
    #[serde(default)]
    pub name_rules: Vec<ExternalNameRule>,
    #[serde(default)]
    pub value_rules: Vec<ExternalValueRule>,
}

#[derive(Debug, Deserialize)]
pub struct ExternalNameRule {
    pub id: String,
    #[serde(default)]
    pub description: String,
    pub pattern: String,
    #[serde(default = "default_match_kind")]
    pub match_kind: String,
    #[serde(default = "default_confidence")]
    pub confidence: String,
}

#[derive(Debug, Deserialize)]
pub struct ExternalValueRule {
    pub id: String,
    #[serde(default)]
    pub description: String,
    pub pattern: String,
    #[serde(default = "default_confidence")]
    pub confidence: String,
}

fn default_match_kind() -> String {
    "contains".to_string()
}

fn default_confidence() -> String {
    "high".to_string()
}

/// Parse a confidence string from YAML.
pub fn parse_confidence(s: &str) -> Confidence {
    match s.to_lowercase().as_str() {
        "high" => Confidence::High,
        "medium" | "med" => Confidence::Medium,
        _ => Confidence::Low,
    }
}

/// Parse a match kind string from YAML.
pub fn parse_match_kind(s: &str) -> NameMatch {
    match s.to_lowercase().as_str() {
        "exact" => NameMatch::Exact,
        "prefix" => NameMatch::Prefix,
        "suffix" => NameMatch::Suffix,
        _ => NameMatch::Contains,
    }
}

// ---------------------------------------------------------------------------
// Gitleaks / Betterleaks TOML format
// ---------------------------------------------------------------------------

/// Root of a gitleaks.toml / betterleaks config file.
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct GitleaksConfig {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub rules: Vec<GitleaksRule>,
}

/// A single rule in Gitleaks TOML format.
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct GitleaksRule {
    pub id: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub regex: Option<String>,
    /// Gitleaks calls this "secretGroup" — we don't use capture groups
    /// but we parse it to avoid deserialization errors.
    #[serde(default, rename = "secretGroup")]
    pub secret_group: Option<u32>,
    #[serde(default)]
    pub keywords: Vec<String>,
    /// Gitleaks entropy config (we ignore for now, we have our own)
    #[serde(default)]
    pub entropy: Option<f64>,
    /// Some configs use tags
    #[serde(default)]
    pub tags: Vec<String>,
}

// ---------------------------------------------------------------------------
// Kingfisher YAML format
// ---------------------------------------------------------------------------

/// Root of a Kingfisher rules YAML file.
#[derive(Debug, Deserialize)]
pub struct KingfisherConfig {
    #[serde(default)]
    pub rules: Vec<KingfisherRule>,
}

/// A single rule in Kingfisher YAML format.
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct KingfisherRule {
    pub id: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub pattern: Option<String>,
    #[serde(default)]
    pub regex: Option<String>,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default = "default_confidence")]
    pub severity: String,
}
