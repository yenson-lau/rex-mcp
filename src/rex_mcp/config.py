"""Configuration and Tailscale host allowlist management for rex-mcp."""

from __future__ import annotations

import json
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit, urlunsplit

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

_DEFAULT_CONTROL_PATH = "/api/control"


def infer_tailnet_suffix(url_or_host: str) -> str | None:
    """Infer `<tailnet>.ts.net` suffix from a Tailscale MagicDNS host or URL."""
    raw = url_or_host.strip()
    if not raw:
        return None
    candidate = raw if "://" in raw else f"https://{raw}"
    parsed = urlsplit(candidate)
    hostname = (parsed.hostname or "").rstrip(".").lower()
    if not hostname.endswith(".ts.net"):
        return None
    parts = hostname.split(".")
    # Expect at least `<node>.<tailnet>.ts.net` (4 labels: node, tailnet, ts, net)
    if len(parts) < 4:
        return None
    return ".".join(parts[1:])


def normalize_rex_ws_url(raw: str) -> str:
    """Normalize a Rex server URL or bare hostname into a `wss://` or `ws://` control URL."""
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError("Rex server address cannot be empty.")

    candidate = cleaned if "://" in cleaned else f"https://{cleaned}"
    parsed = urlsplit(candidate)

    scheme_map = {
        "https": "wss",
        "wss": "wss",
        "http": "ws",
        "ws": "ws",
    }
    ws_scheme = scheme_map.get(parsed.scheme.lower())
    if ws_scheme is None:
        raise ValueError(
            f"Unsupported URL scheme {parsed.scheme!r}; expected https, http, wss, or ws."
        )

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Rex server URL must not contain embedded credentials.")
    if parsed.query or parsed.fragment:
        raise ValueError("Rex server URL must not contain query parameters or fragments.")
    if not parsed.hostname:
        raise ValueError(f"Invalid Rex server address: {raw!r}")

    hostname = parsed.hostname.rstrip(".").lower()
    netloc = f"[{hostname}]" if ":" in hostname else hostname
    if parsed.port is not None:
        netloc = f"{netloc}:{parsed.port}"

    path = parsed.path.rstrip("/")
    if not path:
        path = _DEFAULT_CONTROL_PATH
    elif not path.endswith(_DEFAULT_CONTROL_PATH):
        path = f"{path}{_DEFAULT_CONTROL_PATH}"

    return urlunsplit((ws_scheme, netloc, path, "", ""))


def _parse_str_list(value: Any) -> list[str]:
    """Parse a list of strings from a list, JSON array string, or comma-separated string."""
    if value is None:
        return []
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return []
        if stripped.startswith("["):
            parsed = json.loads(stripped)
            if not isinstance(parsed, list):
                raise ValueError("Expected a JSON list of strings.")
            return [str(item).strip() for item in parsed if str(item).strip()]
        return [part.strip() for part in stripped.split(",") if part.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(item).strip() for item in value if str(item).strip()]
    raise ValueError(f"Expected list or comma-separated string, got {type(value).__name__}.")


class RexMCPSettings(BaseSettings):
    """Runtime settings for rex-mcp loaded from environment variables and `.env`."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Rex Server targets
    rex_server_url: str = Field(
        default="",
        description="Default Rex server URL or Tailscale hostname.",
    )
    rex_hosts: Annotated[dict[str, str], NoDecode] = Field(
        default_factory=dict,
        description="Optional JSON map of short server aliases to Rex server URLs.",
    )
    rex_allowed_tailnet: str | None = Field(
        default=None,
        description="Allowed Tailscale tailnet domain suffix for ad-hoc server overrides.",
    )
    rex_allow_any_host: bool = Field(
        default=False,
        description="Disable the Tailscale host allowlist (not recommended).",
    )
    rex_request_timeout: float = Field(
        default=15.0,
        gt=0,
        description="Default RPC timeout in seconds.",
    )
    rex_proxy_url: str | None = Field(
        default=None,
        description="Optional SOCKS5/HTTP proxy URL (e.g., socks5h://127.0.0.1:1055).",
    )

    # MCP authentication
    rex_mcp_auth_mode: Literal["google", "bearer", "none"] = Field(
        default="google",
        description="Authentication mode: google, bearer, or none.",
    )
    rex_mcp_base_url: str = Field(
        default="",
        description="Public HTTPS base URL exposed via Tailscale Funnel (without trailing /mcp).",
    )
    rex_mcp_google_client_id: str | None = Field(default=None)
    rex_mcp_google_client_secret: str | None = Field(default=None)
    rex_mcp_allowed_users: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description="Allowed Google account emails (required in google auth mode).",
    )
    rex_mcp_bearer_token: str | None = Field(default=None)

    # Transport & local dev
    rex_mcp_transport: Literal["http", "stdio"] = Field(default="http")
    rex_mcp_host: str = Field(default="127.0.0.1")
    rex_mcp_port: int = Field(default=8765, ge=1, le=65535)
    rex_mcp_allow_insecure_local: bool = Field(default=False)

    @field_validator("rex_hosts", mode="before")
    @classmethod
    def _validate_rex_hosts(cls, value: Any) -> dict[str, str]:
        if value is None:
            return {}
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                return {}
            parsed = json.loads(stripped)
            if not isinstance(parsed, dict):
                raise ValueError("REX_HOSTS must be a JSON object mapping aliases to URLs.")
            return {str(k).strip(): str(v).strip() for k, v in parsed.items() if str(k).strip()}
        if isinstance(value, dict):
            return {str(k).strip(): str(v).strip() for k, v in value.items() if str(k).strip()}
        raise ValueError("REX_HOSTS must be a dict or JSON object string.")

    @field_validator("rex_mcp_allowed_users", mode="before")
    @classmethod
    def _validate_allowed_users(cls, value: Any) -> list[str]:
        return [email.lower() for email in _parse_str_list(value)]

    @field_validator("rex_allowed_tailnet", "rex_proxy_url", mode="before")
    @classmethod
    def _empty_str_to_none(cls, value: Any) -> Any:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @property
    def effective_allowed_tailnet(self) -> str | None:
        """Return explicit `REX_ALLOWED_TAILNET` or infer it from `REX_SERVER_URL`."""
        if self.rex_allowed_tailnet:
            return self.rex_allowed_tailnet.strip().lstrip(".").rstrip(".").lower() or None
        return infer_tailnet_suffix(self.rex_server_url)

    @property
    def allowed_emails(self) -> frozenset[str]:
        """Normalized lowercase set of allowed Google user emails."""
        return frozenset(email.strip().lower() for email in self.rex_mcp_allowed_users if email)

    def resolve_server_ws_url(self, server: str | None = None) -> str:
        """Resolve a tool's optional `server` argument to a validated Rex WebSocket URL."""
        if server is None or not server.strip():
            if not self.rex_server_url.strip():
                raise ValueError(
                    "REX_SERVER_URL is not configured. Set REX_SERVER_URL in .env "
                    "or pass a `server` argument."
                )
            return normalize_rex_ws_url(self.rex_server_url)

        requested = server.strip()

        # 1. Explicit alias lookup (exact or case-insensitive)
        if requested in self.rex_hosts:
            return normalize_rex_ws_url(self.rex_hosts[requested])
        lowered = requested.lower()
        for alias, target in self.rex_hosts.items():
            if alias.lower() == lowered:
                return normalize_rex_ws_url(target)

        ws_url = normalize_rex_ws_url(requested)

        # 2. Explicit opt-out
        if self.rex_allow_any_host:
            return ws_url

        # 3. Allow exact matches to configured default or host map values
        configured_urls: set[str] = set()
        if self.rex_server_url.strip():
            configured_urls.add(normalize_rex_ws_url(self.rex_server_url))
        for target in self.rex_hosts.values():
            configured_urls.add(normalize_rex_ws_url(target))
        if ws_url in configured_urls:
            return ws_url

        # 4. Enforce tailnet domain suffix allowlist (SSRF protection)
        hostname = (urlsplit(ws_url).hostname or "").rstrip(".").lower()
        allowed_tailnet = self.effective_allowed_tailnet
        if allowed_tailnet and hostname.endswith(f".{allowed_tailnet}"):
            prefix = hostname[: -(len(allowed_tailnet) + 1)]
            if prefix:
                return ws_url

        allowed_desc = (
            f"*.{allowed_tailnet}" if allowed_tailnet else "configured REX_HOSTS / REX_SERVER_URL"
        )
        raise ValueError(
            f"Server host {hostname!r} is not allowed. "
            f"Allowed targets: {allowed_desc}. "
            "Configure REX_HOSTS or REX_ALLOWED_TAILNET to permit additional hosts."
        )

    def validate_runtime_security(self, transport: str | None = None) -> None:
        """Fail-closed validation of authentication configuration before serving requests."""
        active_transport = transport or self.rex_mcp_transport

        # Local stdio transport is a private process pipe; HTTP OAuth/Bearer auth does not apply.
        if active_transport == "stdio":
            return

        if self.rex_mcp_auth_mode == "google":
            missing: list[str] = []
            if not self.rex_mcp_google_client_id:
                missing.append("REX_MCP_GOOGLE_CLIENT_ID")
            if not self.rex_mcp_google_client_secret:
                missing.append("REX_MCP_GOOGLE_CLIENT_SECRET")
            if not self.rex_mcp_base_url or not self.rex_mcp_base_url.strip():
                missing.append("REX_MCP_BASE_URL")
            if missing:
                raise ValueError(
                    "Google OAuth mode requires environment variable(s): " + ", ".join(missing)
                )
            if not self.allowed_emails:
                raise ValueError(
                    "REX_MCP_ALLOWED_USERS must list at least one Google email address "
                    "when REX_MCP_AUTH_MODE=google (fail-closed protection)."
                )
        elif self.rex_mcp_auth_mode == "bearer":
            if not self.rex_mcp_bearer_token or not self.rex_mcp_bearer_token.strip():
                raise ValueError(
                    "REX_MCP_BEARER_TOKEN must be set when REX_MCP_AUTH_MODE=bearer."
                )
        elif (
            self.rex_mcp_auth_mode == "none"
            and active_transport == "http"
            and not self.rex_mcp_allow_insecure_local
        ):
            raise ValueError(
                "Refusing to start HTTP transport with REX_MCP_AUTH_MODE=none. "
                "Use REX_MCP_AUTH_MODE=google or bearer, or explicitly set "
                "REX_MCP_ALLOW_INSECURE_LOCAL=true for localhost-only development."
            )
