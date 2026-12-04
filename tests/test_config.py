"""Tests for configuration parsing, URL normalization, host allowlist, and auth validation."""

from __future__ import annotations

import pytest

from rex_mcp.config import RexMCPSettings, infer_tailnet_suffix, normalize_rex_ws_url


class TestUrlNormalization:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            (
                "my-mac-rex.example-tailnet.ts.net",
                "wss://my-mac-rex.example-tailnet.ts.net/api/control",
            ),
            (
                "https://my-mac-rex.example-tailnet.ts.net",
                "wss://my-mac-rex.example-tailnet.ts.net/api/control",
            ),
            (
                "https://my-mac-rex.example-tailnet.ts.net/",
                "wss://my-mac-rex.example-tailnet.ts.net/api/control",
            ),
            (
                "wss://my-mac-rex.example-tailnet.ts.net/api/control",
                "wss://my-mac-rex.example-tailnet.ts.net/api/control",
            ),
            (
                "http://127.0.0.1:8080",
                "ws://127.0.0.1:8080/api/control",
            ),
            (
                "ws://127.0.0.1:8080/api/control",
                "ws://127.0.0.1:8080/api/control",
            ),
        ],
    )
    def test_valid_urls(self, raw: str, expected: str) -> None:
        assert normalize_rex_ws_url(raw) == expected

    @pytest.mark.parametrize(
        "bad",
        [
            "",
            "   ",
            "ftp://example.com",
            "https://user:pass@host.ts.net",
            "https://host.ts.net/api/control?foo=1",
            "https://host.ts.net/api/control#frag",
        ],
    )
    def test_invalid_urls_rejected(self, bad: str) -> None:
        with pytest.raises(ValueError):
            normalize_rex_ws_url(bad)

    def test_infer_tailnet_suffix(self) -> None:
        assert infer_tailnet_suffix("https://my-mac-rex.example-tailnet.ts.net") == (
            "example-tailnet.ts.net"
        )
        assert infer_tailnet_suffix("localhost:8080") is None
        assert infer_tailnet_suffix("https://example.com") is None


class TestHostAllowlist:
    def test_empty_default_server_url_errors_clearly(self) -> None:
        settings = RexMCPSettings(_env_file=None, rex_server_url="")
        with pytest.raises(ValueError, match="REX_SERVER_URL is not configured"):
            settings.resolve_server_ws_url(None)

    def test_default_and_alias_resolution(self) -> None:
        settings = RexMCPSettings(
            _env_file=None,
            rex_server_url="https://my-mac-rex.example-tailnet.ts.net",
            rex_hosts=(
                '{"mac": "https://my-mac-rex.example-tailnet.ts.net",'
                ' "linux": "my-linux-rex.example-tailnet.ts.net"}'
            ),
        )
        assert settings.effective_allowed_tailnet == "example-tailnet.ts.net"
        assert settings.resolve_server_ws_url(None) == (
            "wss://my-mac-rex.example-tailnet.ts.net/api/control"
        )
        assert settings.resolve_server_ws_url("linux") == (
            "wss://my-linux-rex.example-tailnet.ts.net/api/control"
        )
        assert settings.resolve_server_ws_url("MAC") == (
            "wss://my-mac-rex.example-tailnet.ts.net/api/control"
        )
        # Same tailnet ad-hoc host is allowed
        assert settings.resolve_server_ws_url("other-box.example-tailnet.ts.net") == (
            "wss://other-box.example-tailnet.ts.net/api/control"
        )

    def test_ssrf_blocks_external_hosts(self) -> None:
        settings = RexMCPSettings(
            _env_file=None,
            rex_server_url="https://my-mac-rex.example-tailnet.ts.net",
        )
        with pytest.raises(ValueError, match="not allowed"):
            settings.resolve_server_ws_url("https://evil.example.com")
        with pytest.raises(ValueError, match="not allowed"):
            settings.resolve_server_ws_url("https://other.other-tailnet.ts.net")
        with pytest.raises(ValueError, match="not allowed"):
            settings.resolve_server_ws_url("http://169.254.169.254")
        # Bare tailnet suffix without a machine label is also blocked
        with pytest.raises(ValueError, match="not allowed"):
            settings.resolve_server_ws_url("https://example-tailnet.ts.net")

    def test_allow_any_host_opt_out(self) -> None:
        settings = RexMCPSettings(
            _env_file=None,
            rex_server_url="https://my-mac-rex.example-tailnet.ts.net",
            rex_allow_any_host=True,
        )
        assert settings.resolve_server_ws_url("http://127.0.0.1:9999") == (
            "ws://127.0.0.1:9999/api/control"
        )


class TestSecurityValidation:
    def test_allowed_users_parses_csv_and_json(self) -> None:
        s1 = RexMCPSettings(_env_file=None, rex_mcp_allowed_users="Alice@Gmail.com, bob@gmail.com")
        assert s1.allowed_emails == frozenset({"alice@gmail.com", "bob@gmail.com"})

        s2 = RexMCPSettings(_env_file=None, rex_mcp_allowed_users='["Carol@Example.com"]')
        assert s2.allowed_emails == frozenset({"carol@example.com"})

    def test_google_mode_requires_credentials_and_allowlist(self) -> None:
        s_missing_creds = RexMCPSettings(
            _env_file=None,
            rex_mcp_auth_mode="google",
            rex_mcp_allowed_users="me@gmail.com",
        )
        with pytest.raises(ValueError, match="REX_MCP_GOOGLE_CLIENT_ID"):
            s_missing_creds.validate_runtime_security(transport="http")

        s_empty_allowlist = RexMCPSettings(
            _env_file=None,
            rex_mcp_auth_mode="google",
            rex_mcp_google_client_id="cid",
            rex_mcp_google_client_secret="csec",
            rex_mcp_base_url="https://my-mac.example-tailnet.ts.net",
            rex_mcp_allowed_users=[],
        )
        with pytest.raises(ValueError, match="REX_MCP_ALLOWED_USERS"):
            s_empty_allowlist.validate_runtime_security(transport="http")

        s_valid = RexMCPSettings(
            _env_file=None,
            rex_mcp_auth_mode="google",
            rex_mcp_google_client_id="cid",
            rex_mcp_google_client_secret="csec",
            rex_mcp_base_url="https://my-mac.example-tailnet.ts.net",
            rex_mcp_allowed_users="me@gmail.com",
        )
        s_valid.validate_runtime_security(transport="http")

    def test_bearer_mode_requires_token(self) -> None:
        s = RexMCPSettings(_env_file=None, rex_mcp_auth_mode="bearer")
        with pytest.raises(ValueError, match="REX_MCP_BEARER_TOKEN"):
            s.validate_runtime_security(transport="http")

    def test_none_mode_blocked_on_http_by_default(self) -> None:
        s = RexMCPSettings(_env_file=None, rex_mcp_auth_mode="none")
        with pytest.raises(ValueError, match="Refusing to start HTTP"):
            s.validate_runtime_security(transport="http")

        # Allowed on stdio
        s.validate_runtime_security(transport="stdio")

        # Allowed on http when explicitly opted in
        s_dev = RexMCPSettings(
            _env_file=None,
            rex_mcp_auth_mode="none",
            rex_mcp_allow_insecure_local=True,
        )
        s_dev.validate_runtime_security(transport="http")

    def test_build_auth_providers(self) -> None:
        from fastmcp.server.auth.providers.google import GoogleProvider
        from fastmcp.server.auth.providers.jwt import StaticTokenVerifier

        from rex_mcp.auth import build_auth_provider

        s_google = RexMCPSettings(
            _env_file=None,
            rex_mcp_auth_mode="google",
            rex_mcp_google_client_id="cid.apps.googleusercontent.com",
            rex_mcp_google_client_secret="csec",
            rex_mcp_base_url="https://my-mac.example-tailnet.ts.net/",
            rex_mcp_allowed_users="me@gmail.com",
        )
        google_auth = build_auth_provider(s_google, transport="http")
        assert isinstance(google_auth, GoogleProvider)

        s_bearer = RexMCPSettings(
            _env_file=None,
            rex_mcp_auth_mode="bearer",
            rex_mcp_bearer_token="super-secret",
        )
        bearer_auth = build_auth_provider(s_bearer, transport="http")
        assert isinstance(bearer_auth, StaticTokenVerifier)

        # stdio skips HTTP auth even when auth_mode defaults to "google" without credentials
        s_default_google = RexMCPSettings(_env_file=None, rex_mcp_auth_mode="google")
        assert build_auth_provider(s_default_google, transport="stdio") is None
