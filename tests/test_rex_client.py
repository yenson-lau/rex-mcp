"""Tests for RexConnection and RexClientPool against a mock rex.control.v1 server."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from rex_mcp.config import RexMCPSettings
from rex_mcp.rex_client import RexAPIError, RexClientPool

from .mock_rex import MockRexError, MockRexServer


async def test_handshake_concurrent_rpcs_and_event_ignoring() -> None:
    async def handler(method: str, payload: dict[str, Any]) -> dict[str, Any]:
        if method == "slow":
            await asyncio.sleep(0.05)
            return {"order": "slow", "echo": payload}
        if method == "fast":
            return {"order": "fast", "echo": payload}
        if method == "boom":
            raise MockRexError("method_not_found", "Unknown method", status=404)
        return {"ok": True}

    async with MockRexServer(handler, emit_event_before_reply=True) as mock:
        settings = RexMCPSettings(
            _env_file=None,
            rex_server_url=mock.ws_url,
            rex_mcp_auth_mode="none",
        )
        pool = RexClientPool(settings)
        try:
            slow_res, fast_res = await asyncio.gather(
                pool.call("slow", {"n": 1}),
                pool.call("fast", {"n": 2}),
            )
            assert slow_res == {"order": "slow", "echo": {"n": 1}}
            assert fast_res == {"order": "fast", "echo": {"n": 2}}
            assert mock.connections_seen == 1
            assert mock.hellos[0]["api_revision"] == 31
            assert ("session.attach_all", {"event_scope": "session"}) in mock.requests

            with pytest.raises(RexAPIError) as exc_info:
                await pool.call("boom")
            assert exc_info.value.code == "method_not_found"
            assert exc_info.value.status == 404
            assert exc_info.value.method == "boom"
        finally:
            await pool.close_all()


async def test_auto_reconnect_after_server_drop() -> None:
    async def handler(method: str, payload: dict[str, Any]) -> dict[str, Any]:
        return {"method": method, "payload": payload}

    async with MockRexServer(handler, drop_after_requests=1) as mock:
        settings = RexMCPSettings(
            _env_file=None,
            rex_server_url=mock.ws_url,
            rex_mcp_auth_mode="none",
        )
        pool = RexClientPool(settings)
        try:
            first = await pool.call("server.status")
            assert first["method"] == "server.status"
            # Wait briefly for the server's simulated drop to close the first socket
            await asyncio.sleep(0.05)

            second = await pool.call("session.list")
            assert second["method"] == "session.list"
            assert mock.connections_seen == 2
        finally:
            await pool.close_all()


async def test_resolve_target_statuses_and_scope() -> None:
    async def handler(method: str, payload: dict[str, Any]) -> dict[str, Any]:
        assert method == "target.resolve"
        query = payload["queries"][0]
        if query == "work":
            assert "scope" not in payload  # forbidden when kinds includes "session"
            return {
                "results": [
                    {
                        "query": "work",
                        "status": "resolved",
                        "target": {"kind": "session", "session_id": "session:111"},
                    }
                ]
            }
        if query == "shell":
            assert payload["scope"] == {"session": "session:111", "window": "window:222"}
            return {
                "results": [
                    {
                        "query": "shell",
                        "status": "resolved",
                        "target": {
                            "kind": "block",
                            "session_id": "session:111",
                            "window_id": "window:222",
                            "block_id": "block:333",
                        },
                    }
                ]
            }
        if query == "dup":
            return {"results": [{"query": "dup", "status": "ambiguous", "candidates": ["a", "b"]}]}
        return {"results": [{"query": query, "status": "not_found"}]}

    async with MockRexServer(handler) as mock:
        settings = RexMCPSettings(
            _env_file=None,
            rex_server_url=mock.ws_url,
            rex_mcp_auth_mode="none",
        )
        pool = RexClientPool(settings)
        try:
            sess = await pool.resolve_target(kinds=["session"], query="work", session="ignored")
            assert sess["session_id"] == "session:111"

            blk = await pool.resolve_target(
                kinds=["block"], query="shell", session="session:111", window="window:222"
            )
            assert blk["block_id"] == "block:333"

            with pytest.raises(RexAPIError) as amb:
                await pool.resolve_target(kinds=["block"], query="dup")
            assert amb.value.code == "ambiguous_target"

            with pytest.raises(RexAPIError) as nf:
                await pool.resolve_target(kinds=["block"], query="missing")
            assert nf.value.code == "not_found"
        finally:
            await pool.close_all()
