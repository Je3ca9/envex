#!/usr/bin/env bash
# -------------------------------------------------------------------
# envex demo
#
# Spawns three simulated services with realistic secrets injected via
# environment variables, then uses envex to extract and analyze them.
#
# envex reads /proc/<pid>/environ — normal file I/O — so it works
# regardless of ptrace restrictions (Yama policies, seccomp filters,
# container confinement, LSM rules).
# -------------------------------------------------------------------
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

cd "$PROJECT_DIR"

# ── Build ─────────────────────────────────────────────────────────
echo "=== Building envex ==="
cargo build --release --bin envex --bin demo_target 2>&1 | tail -1

ENVEX="$PROJECT_DIR/target/release/envex"
DEMO="$PROJECT_DIR/target/release/demo_target"

PIDS=()
cleanup() {
    for pid in "${PIDS[@]}"; do
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
}
trap cleanup EXIT

# ── System security posture ───────────────────────────────────────
echo ""
echo "=== System security posture ==="
echo ""

if [ -r /proc/sys/kernel/yama/ptrace_scope ]; then
    PTRACE_SCOPE=$(cat /proc/sys/kernel/yama/ptrace_scope)
    case "$PTRACE_SCOPE" in
        0) echo "  Yama ptrace_scope = 0 (unrestricted)" ;;
        1) echo "  Yama ptrace_scope = 1 (restricted — ptrace limited to child processes)" ;;
        2) echo "  Yama ptrace_scope = 2 (admin-only — only CAP_SYS_PTRACE can ptrace)" ;;
        3) echo "  Yama ptrace_scope = 3 (disabled — no process can ptrace)" ;;
    esac
else
    echo "  Yama ptrace_scope: not available"
fi

if [ -r /sys/kernel/security/lsm ]; then
    echo "  Linux Security Modules: $(cat /sys/kernel/security/lsm)"
fi

if [ -f /.dockerenv ] || grep -qsm1 "docker\|containerd\|kubepods" /proc/1/cgroup 2>/dev/null; then
    echo "  Container: yes (default Docker seccomp profile blocks ptrace)"
fi

# ── Launch simulated services ─────────────────────────────────────
echo ""
echo "=== Launching services ==="
echo ""

# Service 1: web API server
env -i \
  HOME="/app" \
  PATH="/usr/local/bin:/usr/bin:/bin" \
  NODE_ENV="production" \
  PORT="8443" \
  HOSTNAME="api-prod-01.internal" \
  \
  DATABASE_URL="postgres://app_svc:xK9#mR2p!wL7@db-primary.prod.internal:5432/myapp_production" \
  REDIS_PASSWORD="r3d!sClust3r-Pr0d-S3cretK3y" \
  AWS_ACCESS_KEY_ID="AKIAIOSFODNN7EXAMPLE" \
  AWS_SECRET_ACCESS_KEY="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" \
  STRIPE_SECRET_KEY="sk_live_51HG4aBcDeFgHiJkLmNoPqRsTuVwXy" \
  JWT_SECRET="aZ9xK3mQ7pL2nR8wE4yH6jF1bV5cU0dG" \
  SENTRY_DSN="https://abc123def456@o123456.ingest.sentry.io/789012" \
  \
  "$DEMO" 60 >/dev/null 2>&1 &
PIDS+=($!)
echo "  PID $! — web API server"

# Service 2: background worker
env -i \
  HOME="/app" \
  PATH="/usr/local/bin:/usr/bin:/bin" \
  WORKER_CONCURRENCY="8" \
  QUEUE_NAME="jobs.production" \
  \
  OPENAI_API_KEY="sk-proj-aBcDeFgHiJkLmNoPqRsTuVwXyZaBcDeFgHiJkLmNoPqRsTuVwXyZ" \
  ANTHROPIC_API_KEY="sk-ant-api03-aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789ABCDEF" \
  SLACK_TOKEN="xoxb-1234567890-9876543210987-AbCdEfGhIjKlMnOpQrStUvWx" \
  SENDGRID_API_KEY="SG.aBcDeFgHiJkLmNoPqRsTuV.WxYzAbCdEfGhIjKlMnOpQrStUvWxYzAbCdEfGhIjKlMnO" \
  TWILIO_AUTH_TOKEN="a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6" \
  RABBITMQ_URL="amqp://worker:Pr0dW0rk3r!Pass@mq.prod.internal:5672/production" \
  \
  "$DEMO" 60 >/dev/null 2>&1 &
PIDS+=($!)
echo "  PID $! — background worker"

# Service 3: deploy agent
env -i \
  HOME="/opt/deploy" \
  PATH="/usr/local/bin:/usr/bin:/bin" \
  DEPLOY_ENV="production" \
  \
  GITHUB_TOKEN="ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij" \
  GITLAB_TOKEN="glpat-aBcDeFgHiJkLmNoPqRsT" \
  VAULT_TOKEN="hvs.CAESIFhtQmxfY0FBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZ" \
  NPM_TOKEN="npm_aBcDeFgHiJkLmNoPqRsTuVwXyZaBcDeFgHiJ" \
  DOCKER_PASSWORD="dckr_pat_ABCDeFgHiJkLmNoPqRsTuVwXyZ" \
  HEROKU_API_KEY="hrku-aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789" \
  CODECOV_TOKEN="cc-aBcDeFgHiJkLmNoPqRsTuVwXyZ012345" \
  AZURE_CLIENT_SECRET="azC~xYz.AbCdEfGhIjKlMnOpQrStUvWx" \
  SSH_PRIVATE_KEY="-----BEGIN OPENSSH PRIVATE KEY-----" \
  \
  "$DEMO" 60 >/dev/null 2>&1 &
PIDS+=($!)
echo "  PID $! — deploy agent"

sleep 0.5

# ── Scan ──────────────────────────────────────────────────────────
echo ""
echo "=== envex scan ==="
echo ""

"$ENVEX" -n demo_target 2>&1 || true

# ── Summary ───────────────────────────────────────────────────────
echo ""
echo "=== How it works ==="
echo ""
echo "  envex reads /proc/<pid>/environ — normal file I/O (open + read)."
echo "  It does not use ptrace, process_vm_readv, or any other restricted"
echo "  syscall, so it works regardless of:"
echo ""
echo "    - Yama ptrace_scope (even scope 3)"
echo "    - seccomp filters blocking ptrace"
echo "    - Container seccomp profiles (Docker, Podman, etc.)"
echo "    - SELinux / AppArmor policies denying ptrace"
echo ""
echo "  envex also self-sandboxes with a seccomp filter that blocks"
echo "  dangerous syscalls (ptrace, execve, socket, etc.) to reduce"
echo "  its own attack surface. Run with --no-sandbox to disable."
echo ""
echo "  envex extracted every secret using only standard file reads"
echo "  from /proc/<pid>/environ. No ptrace. No special capabilities."
echo ""
echo "=== Done ==="
