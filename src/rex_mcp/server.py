"""FastMCP server entrypoint for rex-mcp."""

from __future__ import annotations

import argparse
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastmcp import FastMCP

from rex_mcp import __version__
from rex_mcp.auth import AllowedUsersMiddleware, build_auth_provider
from rex_mcp.config import RexMCPSettings
from rex_mcp.rex_client import RexClientPool
from rex_mcp.tools import register_tools

SERVER_INSTRUCTIONS = (
    "Control Rex terminal multiplexer sessions, windows, and split panes over Tailscale. "
    "Use read-only tools (rex_server_status, rex_list_sessions, rex_inspect_session, "
    "rex_capture_terminal, rex_terminal_info) to inspect state before mutating or closing "
    "existing user panes. Every tool accepts an optional `server` argument naming an alias "
    "in REX_HOSTS or an allowed tailnet host."
)


def create_server(
    settings: RexMCPSettings | None = None,
    *,
    transport: str | None = None,
) -> FastMCP:
    """Create and configure a FastMCP server instance for Rex."""
    cfg = settings or RexMCPSettings()
    active_transport = transport or cfg.rex_mcp_transport
    auth = build_auth_provider(cfg, transport=active_transport)
    pool = RexClientPool(cfg)

    middleware = []
    if active_transport != "stdio" and cfg.rex_mcp_auth_mode == "google":
        middleware.append(AllowedUsersMiddleware(cfg.allowed_emails, enabled=True))

    @asynccontextmanager
    async def lifespan(_app: FastMCP) -> AsyncIterator[None]:
        try:
            yield
        finally:
            await pool.close_all()

    server = FastMCP(
        name="rex-mcp",
        version=__version__,
        instructions=SERVER_INSTRUCTIONS,
        auth=auth,
        middleware=middleware,
        lifespan=lifespan,
    )
    register_tools(server, pool)
    return server


def _build_default_mcp() -> FastMCP:
    """Build module-level `mcp` for `fastmcp run` and `fastmcp inspect`."""
    return create_server()


def __getattr__(name: str) -> object:
    if name == "mcp":
        server = _build_default_mcp()
        globals()["mcp"] = server
        return server
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def main(argv: list[str] | None = None) -> None:
    """CLI entrypoint for `rex-mcp`."""
    cfg = RexMCPSettings()

    parser = argparse.ArgumentParser(
        prog="rex-mcp",
        description="FastMCP server for Rex terminal multiplexer operations over Tailscale.",
    )
    parser.add_argument(
        "--transport",
        choices=["http", "stdio"],
        default=cfg.rex_mcp_transport,
        help=f"MCP transport (default: {cfg.rex_mcp_transport}).",
    )
    parser.add_argument(
        "--host",
        default=cfg.rex_mcp_host,
        help=f"Bind address for HTTP transport (default: {cfg.rex_mcp_host}).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=cfg.rex_mcp_port,
        help=f"Port for HTTP transport (default: {cfg.rex_mcp_port}).",
    )
    args = parser.parse_args(argv)

    try:
        server = create_server(cfg, transport=args.transport)
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc

    if args.transport == "stdio":
        server.run(transport="stdio", show_banner=False)
    else:
        server.run(transport="http", host=args.host, port=args.port)


if __name__ == "__main__":
    main()
