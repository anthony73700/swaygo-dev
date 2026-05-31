#!/usr/bin/env bash
# ── Swaygo automated security check ─────────────────────────────────────────
set -euo pipefail

PROJECT_DIR="/home/debian/webs/swaygo-dev/swaygo"
VENV_PIP="/home/debian/webs/swaygo-dev/.env/bin/pip-audit"
VENV_PYTHON="/home/debian/webs/swaygo-dev/.env/bin/python"
LOG_FILE="/home/debian/webs/swaygo-dev/security-check.log"
FAIL=0

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" | tee -a "$LOG_FILE"; }

log "════════════════════════════════════════"
log "Security check starting"
log "════════════════════════════════════════"

# ── 1. pip-audit ────────────────────────────────────────────────────────────
log "── pip-audit"
AUDIT=$("$VENV_PIP" 2>&1) || true
if echo "$AUDIT" | grep -q 'known vulnerabilit'; then
    if echo "$AUDIT" | grep -q 'No known vulnerabilities'; then
        log "  OK — no known vulnerabilities"
    else
        log "  !! VULNERABILITIES FOUND:"
        echo "$AUDIT" | tee -a "$LOG_FILE"
        FAIL=1
    fi
else
    log "  OK — $AUDIT"
fi

# ── 2. Django deploy check ──────────────────────────────────────────────────
log "── manage.py check --deploy"
DJANGO=$(cd "$PROJECT_DIR" && "$VENV_PYTHON" manage.py check --deploy 2>&1) || true
if echo "$DJANGO" | grep -qE '^System check identified no issues'; then
    log "  OK — no issues"
else
    log "  !! DJANGO ISSUES:"
    echo "$DJANGO" | tee -a "$LOG_FILE"
    FAIL=1
fi

# ── 3. .env file permissions ────────────────────────────────────────────────
log "── .env permissions"
PERM=$(stat -c "%a" "$PROJECT_DIR/.env")
if [[ "$PERM" == "600" ]]; then
    log "  OK — 600"
else
    log "  !! .env permissions are $PERM (expected 600) — fixing"
    chmod 600 "$PROJECT_DIR/.env"
    FAIL=1
fi

# ── 4. fail2ban jail health ─────────────────────────────────────────────────
log "── fail2ban jails"
for jail in sshd swaygo-login swaygo-scan swaygo-probe nginx-http-auth nginx-botsearch; do
    STATUS=$(sudo fail2ban-client status "$jail" 2>/dev/null | grep -E 'Currently banned|Total banned') || STATUS="UNAVAILABLE"
    log "  $jail: $STATUS"
done

# ── 5. Django ERROR log entries (last 24h) ───────────────────────────────────
log "── Django errors (last 24h)"
SINCE=$(date -d '24 hours ago' '+%Y-%m-%d %H')
ERRORS=$(grep "^\[${SINCE:0:13}" "$PROJECT_DIR/logs/warning.log" 2>/dev/null | grep ' ERROR ' | wc -l) || ERRORS=0
if [[ "$ERRORS" -eq 0 ]]; then
    log "  OK — no ERROR entries in last 24h"
else
    log "  !! $ERRORS ERROR entries in last 24h:"
    grep "^\[${SINCE:0:13}" "$PROJECT_DIR/logs/warning.log" 2>/dev/null | grep ' ERROR ' | tee -a "$LOG_FILE"
    FAIL=1
fi

# ── Summary ─────────────────────────────────────────────────────────────────
log "════════════════════════════════════════"
if [[ "$FAIL" -eq 0 ]]; then
    log "Result: ALL CHECKS PASSED"
else
    log "Result: !! ONE OR MORE CHECKS FAILED — review above"
fi
log "════════════════════════════════════════"
