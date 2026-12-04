"""End-to-end FastMCP tool tests and Google email allowlist middleware tests."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import patch

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError
from fastmcp.server.auth import AccessToken

from rex_mcp.auth import AllowedUsersMiddleware
from rex_mcp.config import RexMCPSettings
from rex_mcp.server import create_server

from .mock_rex import MockRexError, MockRexServer


def _make_full_mock_handler() -> Any:
    """Create a stateful handler mocking all Rex API methods exercised by tools."""
    state: dict[str, Any] = {"written": [], "events": [], "process_polls": 0}

    async def handler(method: str, payload: dict[str, Any]) -> dict[str, Any]:
        if method == "server.status":
            return {"pid": 1234, "session_count": 1}
        if method == "server.version":
            return {"rex_version": "1.0.1", "platform": "darwin_arm64"}
        if method == "server.whoami":
            return {"principal": {"kind": "tailscale", "login": "user@example.com"}}
        if method == "session.list":
            return {"sessions": [{"session_id": "session:aaa", "label": "work"}]}
        if method == "session.view":
            return {
                "session_id": payload["session_id"],
                "label": "work",
                "active_window_id": "window:w1",
                "windows": [{"window_id": "window:w1", "label": "main"}],
            }
        if method == "target.resolve":
            kinds = payload["kinds"]
            query = payload["queries"][0]
            if kinds == ["session"]:
                return {
                    "results": [
                        {
                            "query": query,
                            "status": "resolved",
                            "target": {"kind": "session", "session_id": "session:aaa"},
                        }
                    ]
                }
            if kinds == ["window"]:
                return {
                    "results": [
                        {
                            "query": query,
                            "status": "resolved",
                            "target": {
                                "kind": "window",
                                "session_id": "session:aaa",
                                "window_id": "window:w1",
                            },
                        }
                    ]
                }
            if kinds == ["block"]:
                return {
                    "results": [
                        {
                            "query": query,
                            "status": "resolved",
                            "target": {
                                "kind": "block",
                                "session_id": "session:aaa",
                                "window_id": "window:w1",
                                "block_id": "block:b1",
                            },
                        }
                    ]
                }
            raise MockRexError("bad_request", f"Unsupported kinds: {kinds}")
        if method == "com.superlogical.terminal.format":
            return {"content": "$ echo hi\nhi\n", "eof": True, "total": 13}
        if method == "com.superlogical.terminal.pwd":
            return {"pwd": "/workspace/rex-mcp"}
        if method == "com.superlogical.terminal.title":
            return {"title": "zsh"}
        if method == "com.superlogical.terminal.process":
            state["process_polls"] += 1
            return {"last_exit": {"exit_code": 0}, "child": None}
        if method == "com.superlogical.terminal.ports":
            return {"status": "ok", "ports": [{"port": 8765, "address": "127.0.0.1"}]}
        if method == "com.superlogical.terminal.list_dir":
            return {
                "path": "/workspace/rex-mcp",
                "home": "/home/user",
                "status": "ok",
                "entries": [{"name": "README.md", "file": True, "symlink": False}],
                "truncated": False,
            }
        if method == "help.all":
            return {
                "methods": [
                    {"name": "session.list", "description": "List sessions"},
                    {"name": "server.status", "description": "Server status"},
                ],
                "block_types": [
                    {
                        "creator": "com.superlogical.terminal",
                        "methods": [
                            {
                                "name": "format",
                                "description": "Capture screen",
                                "invoke": {"method": "com.superlogical.terminal.format"},
                            }
                        ],
                    }
                ],
            }
        if method == "session.create":
            return {
                "session_id": "session:new",
                "initial_windows": [
                    {"window_id": "window:new", "block_ids": ["block:new"], "revision": 1}
                ],
            }
        if method == "session.new_window":
            return {"window_id": "window:w2", "block_ids": ["block:b2"], "revision": 2}
        if method == "session.new_split":
            return {"block_ids": ["block:b3"], "revision": 3}
        if method == "com.superlogical.terminal.write":
            data = payload["args"]["data"]
            state["written"].append(data)
            return {"bytes_written": len(data.encode("utf-8"))}
        if method == "block.event":
            state["events"].append(payload["event"])
            return {}
        if method == "com.superlogical.terminal.reset":
            return {}
        if method == "block.close":
            return {"revision": 4}
        if method == "session.close_window":
            return {"revision": 5}
        if method == "session.destroy":
            return {}
        if method == "custom.ping":
            return {"pong": payload}
        raise MockRexError("method_not_found", f"Unexpected method {method}", status=404)

    return handler, state


def _result_json(call_result: Any) -> dict[str, Any]:
    if getattr(call_result, "structured_content", None) is not None:
        return dict(call_result.structured_content)
    text = call_result.content[0].text
    return json.loads(text)


async def test_all_tools_end_to_end() -> None:
    handler, state = _make_full_mock_handler()
    async with MockRexServer(handler) as mock:
        settings = RexMCPSettings(
            _env_file=None,
            rex_server_url=mock.ws_url,
            rex_hosts={"local": mock.ws_url},
            rex_mcp_auth_mode="none",
        )
        mcp = create_server(settings, transport="stdio")

        async with Client(mcp) as client:
            tools = await client.list_tools()
            tool_map = {t.name: t for t in tools}
            assert len(tool_map) == 18

            # Verify ToolAnnotations
            assert tool_map["rex_server_status"].annotations.read_only_hint is True
            assert tool_map["rex_destroy_session"].annotations.destructive_hint is True
            assert tool_map["rex_reset_terminal"].annotations.idempotent_hint is True
            assert tool_map["rex_api_call"].annotations.destructive_hint is True

            # Read-only tools
            status = _result_json(await client.call_tool("rex_server_status", {"server": "local"}))
            assert status["version"]["rex_version"] == "1.0.1"

            sessions = _result_json(await client.call_tool("rex_list_sessions", {}))
            assert sessions["count"] == 1

            inspected = _result_json(
                await client.call_tool("rex_inspect_session", {"session": "work"})
            )
            assert inspected["session_id"] == "session:aaa"

            captured = _result_json(
                await client.call_tool("rex_capture_terminal", {"block": "b1", "session": "work"})
            )
            assert "echo hi" in captured["content"]
            assert captured["truncated"] is False

            info = _result_json(await client.call_tool("rex_terminal_info", {"block": "b1"}))
            assert info["pwd"]["pwd"] == "/workspace/rex-mcp"
            assert info["title"]["title"] == "zsh"
            assert info["ports"]["ports"][0]["port"] == 8765

            listing = _result_json(
                await client.call_tool("rex_list_directory", {"block": "b1", "files": True})
            )
            assert listing["entries"][0]["name"] == "README.md"

            methods = _result_json(
                await client.call_tool("rex_list_api_methods", {"filter": "terminal"})
            )
            assert methods["count"] == 1
            assert methods["methods"][0]["name"] == "com.superlogical.terminal.format"

            # Mutating tools
            created = _result_json(
                await client.call_tool(
                    "rex_create_session", {"label": "dev", "command": "echo ok", "cwd": "/tmp"}
                )
            )
            assert created["session_id"] == "session:new"

            new_win = _result_json(
                await client.call_tool(
                    "rex_new_window", {"session": "work", "window_label": "logs"}
                )
            )
            assert new_win["window_id"] == "window:w2"

            split = _result_json(
                await client.call_tool(
                    "rex_split_pane",
                    {"session": "work", "anchor": "b1", "position": "below", "ratio": 0.4},
                )
            )
            assert split["block_ids"] == ["block:b3"]

            sent = _result_json(
                await client.call_tool("rex_send_text", {"block": "b1", "text": "ls -la"})
            )
            assert sent["bytes_written"] == 7
            assert state["written"][-1] == "ls -la\r"

            keys = _result_json(
                await client.call_tool(
                    "rex_send_keys", {"block": "b1", "keys": ["ctrl+c", "enter"]}
                )
            )
            assert keys["keys_sent"] == 2
            assert state["events"][0]["payload"]["key"] == "c"
            assert state["events"][0]["payload"]["mods"] == ["ctrl"]

            # rex_run_command in new window
            run_new = _result_json(
                await client.call_tool(
                    "rex_run_command",
                    {"command": "echo hi", "session": "work", "wait_seconds": 0.5},
                )
            )
            assert run_new["created_window"] is True
            assert run_new["exited"] is True
            assert run_new["last_exit"]["exit_code"] == 0

            # rex_run_command in existing block
            run_existing = _result_json(
                await client.call_tool(
                    "rex_run_command",
                    {"command": "pwd", "block": "b1", "wait_seconds": 0.0},
                )
            )
            assert run_existing["created_window"] is False
            assert state["written"][-1] == "pwd\r"

            # Reset & destructive tools
            reset = _result_json(await client.call_tool("rex_reset_terminal", {"block": "b1"}))
            assert reset["reset"] is True

            closed_blk = _result_json(await client.call_tool("rex_close_block", {"block": "b1"}))
            assert closed_blk["closed"] is True

            closed_win = _result_json(
                await client.call_tool("rex_close_window", {"session": "work", "window": "w1"})
            )
            assert closed_win["closed"] is True

            destroyed = _result_json(
                await client.call_tool("rex_destroy_session", {"session": "work"})
            )
            assert destroyed["destroyed"] is True

            # Raw API escape hatch
            raw = _result_json(
                await client.call_tool(
                    "rex_api_call", {"method": "custom.ping", "payload": {"x": 42}}
                )
            )
            assert raw == {"pong": {"x": 42}}

            # SSRF guard through tool call
            with pytest.raises(ToolError, match="not allowed"):
                await client.call_tool("rex_list_sessions", {"server": "https://evil.example.com"})


async def test_allowed_users_middleware_enforces_google_email_allowlist() -> None:
    handler, _ = _make_full_mock_handler()
    async with MockRexServer(handler) as mock:
        settings = RexMCPSettings(
            _env_file=None,
            rex_server_url=mock.ws_url,
            rex_mcp_auth_mode="none",
        )
        mcp = create_server(settings, transport="stdio")
        mcp.add_middleware(
            AllowedUsersMiddleware(frozenset({"owner@gmail.com"}), enabled=True)
        )

        # 1. Allowed user (case-insensitive) succeeds
        allowed_token = AccessToken(
            token="tok-ok",
            client_id="sub-1",
            scopes=["openid", "https://www.googleapis.com/auth/userinfo.email"],
            claims={"email": "Owner@Gmail.com", "email_verified": "true"},
        )
        with patch("rex_mcp.auth.get_access_token", return_value=allowed_token):
            async with Client(mcp) as client:
                res = _result_json(await client.call_tool("rex_list_sessions", {}))
                assert res["count"] == 1

        # 2. Disallowed Google account is blocked
        intruder_token = AccessToken(
            token="tok-bad",
            client_id="sub-2",
            scopes=["openid", "https://www.googleapis.com/auth/userinfo.email"],
            claims={"email": "stranger@gmail.com", "email_verified": True},
        )
        with patch("rex_mcp.auth.get_access_token", return_value=intruder_token):
            async with Client(mcp) as client:
                with pytest.raises(Exception, match="not in REX_MCP_ALLOWED_USERS"):
                    await client.call_tool("rex_list_sessions", {})

        # 3. Unverified email is blocked (string "false" from Google tokeninfo)
        unverified_token = AccessToken(
            token="tok-unverified",
            client_id="sub-3",
            scopes=["openid", "https://www.googleapis.com/auth/userinfo.email"],
            claims={"email": "owner@gmail.com", "email_verified": "false"},
        )
        with patch("rex_mcp.auth.get_access_token", return_value=unverified_token):
            async with Client(mcp) as client:
                with pytest.raises(Exception, match="not verified"):
                    await client.call_tool("rex_list_sessions", {})

        # 4. Missing access token is blocked
        with patch("rex_mcp.auth.get_access_token", return_value=None):
            async with Client(mcp) as client:
                with pytest.raises(Exception, match="Authentication required"):
                    await client.call_tool("rex_list_sessions", {})
