"""Authentication providers and Google email allowlist middleware for rex-mcp."""

from __future__ import annotations

import logging
from typing import Any

from fastmcp.exceptions import AuthorizationError
from fastmcp.server.auth import AuthProvider
from fastmcp.server.auth.providers.google import GoogleProvider
from fastmcp.server.auth.providers.jwt import StaticTokenVerifier
from fastmcp.server.dependencies import get_access_token
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext

from rex_mcp.config import RexMCPSettings

logger = logging.getLogger(__name__)

GOOGLE_REQUIRED_SCOPES = [
    "openid",
    "https://www.googleapis.com/auth/userinfo.email",
]


def build_auth_provider(
    settings: RexMCPSettings,
    *,
    transport: str | None = None,
) -> AuthProvider | None:
    """Build the FastMCP authentication provider from validated settings."""
    active_transport = transport or settings.rex_mcp_transport
    settings.validate_runtime_security(transport=active_transport)

    if active_transport == "stdio":
        return None

    if settings.rex_mcp_auth_mode == "google":
        assert settings.rex_mcp_google_client_id is not None
        assert settings.rex_mcp_google_client_secret is not None
        return GoogleProvider(
            client_id=settings.rex_mcp_google_client_id,
            client_secret=settings.rex_mcp_google_client_secret,
            base_url=settings.rex_mcp_base_url.rstrip("/"),
            required_scopes=list(GOOGLE_REQUIRED_SCOPES),
        )

    if settings.rex_mcp_auth_mode == "bearer":
        assert settings.rex_mcp_bearer_token is not None
        return StaticTokenVerifier(
            tokens={
                settings.rex_mcp_bearer_token: {
                    "client_id": "rex-mcp-client",
                    "scopes": ["rex:all"],
                }
            }
        )

    return None


def _is_email_verified(raw_value: Any) -> bool:
    """Return False if `email_verified` explicitly marks the email as unverified."""
    if raw_value is None:
        return True
    if isinstance(raw_value, bool):
        return raw_value
    if isinstance(raw_value, str):
        return raw_value.strip().lower() == "true"
    return False


class AllowedUsersMiddleware(Middleware):
    """Fail-closed middleware enforcing `REX_MCP_ALLOWED_USERS` on Google OAuth tokens."""

    def __init__(self, allowed_emails: frozenset[str], *, enabled: bool = True) -> None:
        self.allowed_emails = frozenset(email.strip().lower() for email in allowed_emails if email)
        self.enabled = enabled
        if self.enabled and not self.allowed_emails:
            raise ValueError(
                "AllowedUsersMiddleware requires a non-empty allowlist when enabled."
            )

    def _authorize_current_user(self) -> None:
        if not self.enabled:
            return

        token = get_access_token()
        if token is None:
            raise AuthorizationError("Authentication required: missing access token.")

        claims = token.claims or {}
        email = claims.get("email")
        if not isinstance(email, str) or not email.strip():
            raise AuthorizationError(
                "Access denied: authenticated token does not include a Google email claim."
            )

        if not _is_email_verified(claims.get("email_verified")):
            raise AuthorizationError(
                f"Access denied for {email!r}: Google account email is not verified."
            )

        normalized_email = email.strip().lower()
        if normalized_email not in self.allowed_emails:
            logger.warning("Blocked unauthorized Google account: %s", normalized_email)
            raise AuthorizationError(
                f"Access denied for {normalized_email!r}: account is not in REX_MCP_ALLOWED_USERS."
            )

    async def on_call_tool(self, context: MiddlewareContext[Any], call_next: CallNext[Any, Any]):
        self._authorize_current_user()
        return await call_next(context)

    async def on_list_tools(self, context: MiddlewareContext[Any], call_next: CallNext[Any, Any]):
        self._authorize_current_user()
        return await call_next(context)

    async def on_read_resource(
        self, context: MiddlewareContext[Any], call_next: CallNext[Any, Any]
    ):
        self._authorize_current_user()
        return await call_next(context)

    async def on_list_resources(
        self, context: MiddlewareContext[Any], call_next: CallNext[Any, Any]
    ):
        self._authorize_current_user()
        return await call_next(context)

    async def on_get_prompt(self, context: MiddlewareContext[Any], call_next: CallNext[Any, Any]):
        self._authorize_current_user()
        return await call_next(context)

    async def on_list_prompts(
        self, context: MiddlewareContext[Any], call_next: CallNext[Any, Any]
    ):
        self._authorize_current_user()
        return await call_next(context)
