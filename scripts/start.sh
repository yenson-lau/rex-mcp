#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

KEEP_FUNNEL=false
for arg in "$@"; do
    case "${arg}" in
        --keep-funnel)
            KEEP_FUNNEL=true
            ;;
        -h|--help)
            cat <<'EOF'
Usage: ./scripts/start.sh [--keep-funnel]

Validates .env, enables Tailscale Funnel on HTTPS :443 -> local rex-mcp,
prints all relevant URLs, and runs rex-mcp in the foreground.

Options:
  --keep-funnel  Keep Tailscale Funnel enabled after stopping this script.
  -h, --help     Show this help message.
EOF
            exit 0
            ;;
        *)
            echo "Unknown option: ${arg}" >&2
            exit 2
            ;;
    esac
done

if [[ ! -f "${REPO_ROOT}/.env" ]]; then
    echo "Error: ${REPO_ROOT}/.env not found." >&2
    echo "Copy .env.example to .env and fill in your Google OAuth credentials first:" >&2
    echo "  cp .env.example .env" >&2
    exit 1
fi

if ! command -v tailscale >/dev/null 2>&1; then
    echo "Error: 'tailscale' CLI not found in PATH." >&2
    exit 1
fi

if ! command -v uv >/dev/null 2>&1; then
    echo "Error: 'uv' CLI not found in PATH." >&2
    exit 1
fi

# Validate .env fail-closed and read normalized runtime settings via RexMCPSettings
eval "$(
    uv run python - <<'PY'
import shlex
import sys
from rex_mcp.config import RexMCPSettings

try:
    cfg = RexMCPSettings()
    cfg.validate_runtime_security(transport="http")
except Exception as exc:
    print(f"echo {shlex.quote(f'Configuration error: {exc}')} >&2; exit 2")
    sys.exit(0)

base_url = cfg.rex_mcp_base_url.rstrip("/")
allowed = ", ".join(sorted(cfg.allowed_emails)) if cfg.allowed_emails else "(n/a)"
values = {
    "REX_HOST": cfg.rex_mcp_host,
    "REX_PORT": str(cfg.rex_mcp_port),
    "REX_BASE_URL": base_url,
    "REX_TARGET_URL": cfg.rex_server_url,
    "REX_AUTH_MODE": cfg.rex_mcp_auth_mode,
    "REX_ALLOWED": allowed,
}
for k, v in values.items():
    print(f"{k}={shlex.quote(v)}")
PY
)"

LOCAL_TARGET="http://${REX_HOST}:${REX_PORT}"

echo "Enabling Tailscale Funnel: https://443 -> ${LOCAL_TARGET} ..."
tailscale funnel --bg --https=443 "${LOCAL_TARGET}"

# Try to detect the live Funnel DNS name from Tailscale; fall back to REX_MCP_BASE_URL
TS_DNS="$(
    tailscale status --json 2>/dev/null | uv run python -c '
import json, sys
try:
    data = json.load(sys.stdin)
    dns = (data.get("Self") or {}).get("DNSName") or ""
    print(dns.rstrip("."))
except Exception:
    pass
' || true
)"
PUBLIC_BASE="${REX_BASE_URL}"
if [[ -n "${TS_DNS}" ]]; then
    FUNNEL_BASE="https://${TS_DNS}"
else
    FUNNEL_BASE="${PUBLIC_BASE}"
fi

cleanup() {
    if [[ "${KEEP_FUNNEL}" == "false" ]]; then
        echo ""
        echo "Disabling Tailscale Funnel on HTTPS :443 ..."
        tailscale funnel --https=443 off >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

cat <<EOF

============================================================
  rex-mcp is starting
============================================================
  MCP Connector URL:     ${PUBLIC_BASE}/mcp
  OAuth Redirect URI:    ${PUBLIC_BASE}/auth/callback
  OAuth Discovery URL:   ${PUBLIC_BASE}/.well-known/oauth-protected-resource
  Local Server URL:      ${LOCAL_TARGET}/mcp
  Default Rex Server:    ${REX_TARGET_URL}
  Auth Mode:             ${REX_AUTH_MODE}
  Allowed Users:         ${REX_ALLOWED}
============================================================
EOF

if [[ "${FUNNEL_BASE}" != "${PUBLIC_BASE}" ]]; then
    echo "  WARNING: Tailscale node URL (${FUNNEL_BASE}) differs from REX_MCP_BASE_URL (${PUBLIC_BASE})."
    echo ""
fi

if [[ "${KEEP_FUNNEL}" == "true" ]]; then
    echo "Press Ctrl+C to stop rex-mcp (Tailscale Funnel will remain enabled)."
else
    echo "Press Ctrl+C to stop rex-mcp and disable Tailscale Funnel."
fi
echo ""

uv run rex-mcp --transport http --host "${REX_HOST}" --port "${REX_PORT}"
