#!/usr/bin/env bash
# hooks/no-secrets.sh — PreToolUse hook: blocks hardcoded secrets in source files.
# exit 2 = hard block (Claude cannot proceed)
# exit 0 = allow

set -euo pipefail

HOOK_INPUT=$(cat)
TOOL_NAME=$(echo "$HOOK_INPUT" | jq -r '.tool_name // ""')

# ── Only inspect file-writing tools ──────────────────────────────────────────
if [[ "$TOOL_NAME" != "Edit" && "$TOOL_NAME" != "Write" ]]; then
  exit 0
fi

# Extract the content being written
if [[ "$TOOL_NAME" == "Write" ]]; then
  CONTENT=$(echo "$HOOK_INPUT" | jq -r '.tool_input.content // ""')
  FILE_PATH=$(echo "$HOOK_INPUT" | jq -r '.tool_input.file_path // ""')
else
  CONTENT=$(echo "$HOOK_INPUT" | jq -r '.tool_input.new_string // ""')
  FILE_PATH=$(echo "$HOOK_INPUT" | jq -r '.tool_input.file_path // ""')
fi

# ── Skip non-source files ─────────────────────────────────────────────────────
case "$FILE_PATH" in
  *.md|*.txt|*.json|*.yaml|*.yml|*.lock|*.sum|*.png|*.jpg|*.svg)
    exit 0 ;;
  *.example|*example*)
    exit 0 ;;
esac

# ── Secret patterns ───────────────────────────────────────────────────────────
SECRET_PATTERNS=(
  # Generic high-confidence patterns
  'password\s*=\s*"[^"]{4,}"'
  'password\s*=\s*'"'"'[^'"'"']{4,}'"'"''
  'api_key\s*=\s*"[^"]{8,}"'
  'api_key\s*=\s*'"'"'[^'"'"']{8,}'"'"''
  'secret\s*=\s*"[^"]{8,}"'
  'secret_key\s*=\s*"[^"]{8,}"'
  'private_key\s*=\s*"[^"]{8,}"'
  # Token patterns
  'token\s*=\s*"[A-Za-z0-9_\-\.]{20,}"'
  # AWS
  'AKIA[0-9A-Z]{16}'
  # Generic base64-looking secrets assigned to a variable
  'key\s*=\s*"[A-Za-z0-9+/]{32,}={0,2}"'
  # Connection strings with embedded passwords
  'password=[^;&\s]{4,}'
  'pwd=[^;&\s]{4,}'
)

MATCHED_PATTERN=""
for pattern in "${SECRET_PATTERNS[@]}"; do
  if echo "$CONTENT" | grep -qiE "$pattern"; then
    MATCHED_PATTERN="$pattern"
    break
  fi
done

if [[ -z "$MATCHED_PATTERN" ]]; then
  exit 0
fi

# ── Audit log ─────────────────────────────────────────────────────────────────
AUDIT_DIR="$HOME/.claude/audit"
mkdir -p "$AUDIT_DIR"
jq -n \
  --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg file "$FILE_PATH" \
  --arg pattern "$MATCHED_PATTERN" \
  '{event:"secret_blocked", timestamp:$ts, file:$file, matched_pattern:$pattern}' \
  >> "$AUDIT_DIR/security-violations.jsonl"

# ── Block with explanation ────────────────────────────────────────────────────
jq -n \
  --arg reason "Hardcoded secret detected in $FILE_PATH — matched pattern: $MATCHED_PATTERN. Use environment variables or a secrets manager instead." \
  '{"decision":"block","reason":$reason}' \
  >&2

exit 2
