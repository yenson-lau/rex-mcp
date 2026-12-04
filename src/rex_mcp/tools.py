"""Curated Rex terminal multiplexer MCP tools plus raw Rex control API escape hatch."""

from __future__ import annotations

import asyncio
from typing import Any, Literal

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from mcp.types import ToolAnnotations

from rex_mcp.keys import parse_key_event
from rex_mcp.rex_client import RexAPIError, RexClientPool

TERMINAL_SHELL_FLAVOR = "com.superlogical.terminal.shell"

_READ_ONLY = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=True,
)
_MUTATING_SAFE = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=False,
    openWorldHint=True,
)
_IDEMPOTENT_MUTATING = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=True,
)
_DESTRUCTIVE = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=False,
    openWorldHint=True,
)

_SPLIT_POSITIONS: dict[str, tuple[str, str]] = {
    "right": ("horizontal", "after"),
    "left": ("horizontal", "before"),
    "below": ("vertical", "after"),
    "above": ("vertical", "before"),
}


def _build_shell_block_spec(
    *,
    label: str | None = None,
    command: list[str] | str | None = None,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    shell: str | None = None,
) -> dict[str, Any]:
    """Construct a Rex layout leaf block spec for `com.superlogical.terminal.shell`."""
    block: dict[str, Any] = {"flavor": TERMINAL_SHELL_FLAVOR}
    if label:
        block["label"] = label

    options: dict[str, Any] = {}
    if command is not None:
        if isinstance(command, str):
            if not command.strip():
                raise ValueError("command string cannot be empty.")
            options["command"] = ["/bin/sh", "-lc", command]
        else:
            if not command:
                raise ValueError("command list cannot be empty.")
            options["command"] = list(command)
    if cwd:
        options["cwd"] = cwd
    if env:
        options["env"] = dict(env)
    if shell:
        options["shell"] = shell

    if options:
        block["options"] = options

    return {"block": block}


def _to_tool_error(exc: Exception) -> ToolError:
    if isinstance(exc, ToolError):
        return exc
    if isinstance(exc, RexAPIError):
        return ToolError(str(exc))
    return ToolError(f"{type(exc).__name__}: {exc}")


async def _resolve_block_ids(
    pool: RexClientPool,
    *,
    block: str,
    session: str | None = None,
    window: str | None = None,
    server: str | None = None,
) -> tuple[str, str, str | None]:
    target = await pool.resolve_target(
        kinds=["block"],
        query=block,
        session=session,
        window=window,
        server=server,
    )
    session_id = target.get("session_id")
    block_id = target.get("block_id")
    if not session_id or not block_id:
        raise RexAPIError(
            "invalid_target",
            f"Resolved target for {block!r} is missing session_id or block_id.",
            method="target.resolve",
            details=target,
        )
    return session_id, block_id, target.get("window_id")


def register_tools(mcp: FastMCP, pool: RexClientPool) -> None:
    """Register all Rex MCP tools on the provided FastMCP server."""

    @mcp.tool(annotations=_READ_ONLY)
    async def rex_server_status(server: str | None = None) -> dict[str, Any]:
        """Check Rex server connection status, version, Tailscale identity, and session count."""
        try:
            ws_url = pool.settings.resolve_server_ws_url(server)
            status, version, whoami = await asyncio.gather(
                pool.call("server.status", server=server),
                pool.call("server.version", server=server),
                pool.call("server.whoami", server=server),
            )
            return {
                "server_url": ws_url,
                "status": status,
                "version": version,
                "whoami": whoami,
            }
        except Exception as exc:
            raise _to_tool_error(exc) from exc

    @mcp.tool(annotations=_READ_ONLY)
    async def rex_list_sessions(server: str | None = None) -> dict[str, Any]:
        """List all Rex terminal sessions (session IDs and labels)."""
        try:
            result = await pool.call("session.list", server=server)
            sessions = result.get("sessions") or []
            return {"sessions": sessions, "count": len(sessions)}
        except Exception as exc:
            raise _to_tool_error(exc) from exc

    @mcp.tool(annotations=_READ_ONLY)
    async def rex_inspect_session(
        session: str,
        server: str | None = None,
    ) -> dict[str, Any]:
        """Inspect a Rex session's windows, layouts, active window, and blocks."""
        try:
            target = await pool.resolve_target(kinds=["session"], query=session, server=server)
            session_id = target["session_id"]
            return await pool.call("session.view", {"session_id": session_id}, server=server)
        except Exception as exc:
            raise _to_tool_error(exc) from exc

    @mcp.tool(annotations=_READ_ONLY)
    async def rex_capture_terminal(
        block: str,
        session: str | None = None,
        window: str | None = None,
        format: Literal["text", "html", "vt"] = "text",
        trim: bool = True,
        unwrap: bool = False,
        max_bytes: int = 65536,
        server: str | None = None,
    ) -> dict[str, Any]:
        """Capture a terminal block's visible screen and scrollback buffer."""
        try:
            if max_bytes < 0:
                raise ValueError("max_bytes must be >= 0.")
            session_id, block_id, window_id = await _resolve_block_ids(
                pool, block=block, session=session, window=window, server=server
            )
            args: dict[str, Any] = {
                "format": format,
                "trim": trim,
                "unwrap": unwrap,
            }
            if max_bytes > 0:
                args["max_bytes"] = max_bytes
            result = await pool.call(
                "com.superlogical.terminal.format",
                {"session_id": session_id, "block_id": block_id, "args": args},
                server=server,
            )
            return {
                "session_id": session_id,
                "window_id": window_id,
                "block_id": block_id,
                "content": result.get("content", ""),
                "truncated": "id" in result and result["id"] is not None,
                "blob_id": result.get("id"),
                "total_bytes": result.get("total"),
            }
        except Exception as exc:
            raise _to_tool_error(exc) from exc

    @mcp.tool(annotations=_READ_ONLY)
    async def rex_terminal_info(
        block: str,
        session: str | None = None,
        window: str | None = None,
        server: str | None = None,
    ) -> dict[str, Any]:
        """Get a terminal block's cwd, title, running processes, and listening ports."""
        try:
            session_id, block_id, window_id = await _resolve_block_ids(
                pool, block=block, session=session, window=window, server=server
            )
            base_payload = {"session_id": session_id, "block_id": block_id, "args": {}}
            pwd, title, process, ports = await asyncio.gather(
                pool.call("com.superlogical.terminal.pwd", base_payload, server=server),
                pool.call("com.superlogical.terminal.title", base_payload, server=server),
                pool.call("com.superlogical.terminal.process", base_payload, server=server),
                pool.call("com.superlogical.terminal.ports", base_payload, server=server),
            )
            return {
                "session_id": session_id,
                "window_id": window_id,
                "block_id": block_id,
                "pwd": pwd,
                "title": title,
                "process": process,
                "ports": ports,
            }
        except Exception as exc:
            raise _to_tool_error(exc) from exc

    @mcp.tool(annotations=_READ_ONLY)
    async def rex_list_directory(
        block: str,
        path: str = "",
        prefix: str = "",
        limit: int = 200,
        files: bool = True,
        session: str | None = None,
        window: str | None = None,
        server: str | None = None,
    ) -> dict[str, Any]:
        """List files and subdirectories relative to a terminal block's working directory."""
        try:
            session_id, block_id, _ = await _resolve_block_ids(
                pool, block=block, session=session, window=window, server=server
            )
            args: dict[str, Any] = {
                "path": path,
                "files": files,
                "limit": limit,
            }
            if prefix:
                args["prefix"] = prefix
            return await pool.call(
                "com.superlogical.terminal.list_dir",
                {"session_id": session_id, "block_id": block_id, "args": args},
                server=server,
            )
        except Exception as exc:
            raise _to_tool_error(exc) from exc

    @mcp.tool(annotations=_READ_ONLY)
    async def rex_list_api_methods(
        filter: str | None = None,
        include_schemas: bool = False,
        server: str | None = None,
    ) -> dict[str, Any]:
        """Discover available Rex server control API methods and block-type methods."""
        try:
            help_data = await pool.call("help.all", server=server)
            needle = filter.strip().lower() if filter else None

            entries: list[dict[str, Any]] = []
            for method in help_data.get("methods") or []:
                name = str(method.get("name", ""))
                desc = str(method.get("description", ""))
                if needle and needle not in name.lower() and needle not in desc.lower():
                    continue
                item: dict[str, Any] = {"name": name, "description": desc}
                if include_schemas:
                    item["input_schema"] = method.get("input_schema")
                    item["output_schema"] = method.get("output_schema")
                entries.append(item)

            for bt in help_data.get("block_types") or []:
                creator = str(bt.get("creator", ""))
                for method in bt.get("methods") or []:
                    invoke = method.get("invoke") or {}
                    full_name = str(invoke.get("method") or f"{creator}.{method.get('name', '')}")
                    desc = str(method.get("description", ""))
                    if (
                        needle
                        and needle not in full_name.lower()
                        and needle not in desc.lower()
                        and needle not in creator.lower()
                    ):
                        continue
                    item = {
                        "name": full_name,
                        "description": desc,
                        "block_type": creator,
                    }
                    if include_schemas:
                        item["args_schema"] = method.get("args_schema")
                        item["output_schema"] = method.get("output_schema")
                    entries.append(item)

            return {"count": len(entries), "methods": entries}
        except Exception as exc:
            raise _to_tool_error(exc) from exc

    @mcp.tool(annotations=_MUTATING_SAFE)
    async def rex_create_session(
        label: str | None = None,
        window_label: str | None = None,
        block_label: str | None = None,
        command: list[str] | str | None = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        shell: str | None = None,
        server: str | None = None,
    ) -> dict[str, Any]:
        """Create a new Rex session with an initial terminal window.

        If `command` is a string it runs via `/bin/sh -lc <command>`; if it is a list
        of argv strings it is executed directly.
        """
        try:
            initial_window: dict[str, Any] = {
                "layout": _build_shell_block_spec(
                    label=block_label,
                    command=command,
                    cwd=cwd,
                    env=env,
                    shell=shell,
                )
            }
            if window_label:
                initial_window["window_label"] = window_label

            payload: dict[str, Any] = {"initial_windows": [initial_window]}
            if label:
                payload["label"] = label

            return await pool.call("session.create", payload, server=server)
        except Exception as exc:
            raise _to_tool_error(exc) from exc

    @mcp.tool(annotations=_MUTATING_SAFE)
    async def rex_new_window(
        session: str,
        window_label: str | None = None,
        block_label: str | None = None,
        command: list[str] | str | None = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        shell: str | None = None,
        focus: bool = True,
        server: str | None = None,
    ) -> dict[str, Any]:
        """Open a new terminal window/tab inside an existing Rex session."""
        try:
            target = await pool.resolve_target(kinds=["session"], query=session, server=server)
            session_id = target["session_id"]

            payload: dict[str, Any] = {
                "session_id": session_id,
                "layout": _build_shell_block_spec(
                    label=block_label,
                    command=command,
                    cwd=cwd,
                    env=env,
                    shell=shell,
                ),
                "focus": focus,
            }
            if window_label:
                payload["window_label"] = window_label

            result = await pool.call("session.new_window", payload, server=server)
            return {"session_id": session_id, **result}
        except Exception as exc:
            raise _to_tool_error(exc) from exc

    @mcp.tool(annotations=_MUTATING_SAFE)
    async def rex_split_pane(
        session: str,
        anchor: str | None = None,
        window: str | None = None,
        position: Literal["right", "left", "below", "above"] = "right",
        ratio: float = 0.5,
        block_label: str | None = None,
        command: list[str] | str | None = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        shell: str | None = None,
        focus: bool = False,
        server: str | None = None,
    ) -> dict[str, Any]:
        """Split a pane inside a Rex session (`right`, `left`, `below`, or `above`)."""
        try:
            if anchor and window:
                raise ValueError("Specify either `anchor` or `window`, not both.")
            if not (0.0 < ratio < 1.0):
                raise ValueError("ratio must be strictly between 0 and 1.")

            direction, side = _SPLIT_POSITIONS[position]
            session_target = await pool.resolve_target(
                kinds=["session"], query=session, server=server
            )
            session_id = session_target["session_id"]

            payload: dict[str, Any] = {
                "session_id": session_id,
                "direction": direction,
                "side": side,
                "ratio": ratio,
                "layout": _build_shell_block_spec(
                    label=block_label,
                    command=command,
                    cwd=cwd,
                    env=env,
                    shell=shell,
                ),
                "focus": focus,
            }
            if anchor:
                anchor_target = await pool.resolve_target(
                    kinds=["block"], query=anchor, session=session_id, server=server
                )
                payload["anchor_id"] = anchor_target["block_id"]
            elif window:
                window_target = await pool.resolve_target(
                    kinds=["window"], query=window, session=session_id, server=server
                )
                payload["window_id"] = window_target["window_id"]

            result = await pool.call("session.new_split", payload, server=server)
            return {"session_id": session_id, **result}
        except Exception as exc:
            raise _to_tool_error(exc) from exc

    @mcp.tool(annotations=_MUTATING_SAFE)
    async def rex_send_text(
        block: str,
        text: str,
        press_enter: bool = True,
        session: str | None = None,
        window: str | None = None,
        server: str | None = None,
    ) -> dict[str, Any]:
        """Type text into a terminal block, optionally pressing Enter."""
        try:
            session_id, block_id, _ = await _resolve_block_ids(
                pool, block=block, session=session, window=window, server=server
            )
            data = text
            if press_enter and not data.endswith(("\r", "\n")):
                data = f"{data}\r"
            result = await pool.call(
                "com.superlogical.terminal.write",
                {"session_id": session_id, "block_id": block_id, "args": {"data": data}},
                server=server,
            )
            return {"session_id": session_id, "block_id": block_id, **result}
        except Exception as exc:
            raise _to_tool_error(exc) from exc

    @mcp.tool(annotations=_MUTATING_SAFE)
    async def rex_send_keys(
        block: str,
        keys: list[str],
        delay_ms: int = 0,
        session: str | None = None,
        window: str | None = None,
        server: str | None = None,
    ) -> dict[str, Any]:
        """Send one or more key press events (e.g., `['ctrl+c']`, `['up', 'enter']`) to a block."""
        try:
            if not keys:
                raise ValueError("keys list cannot be empty.")
            if delay_ms < 0:
                raise ValueError("delay_ms must be >= 0.")

            # Validate and parse all keys before sending any events.
            parsed_payloads = [parse_key_event(spec) for spec in keys]

            session_id, block_id, _ = await _resolve_block_ids(
                pool, block=block, session=session, window=window, server=server
            )
            for idx, key_payload in enumerate(parsed_payloads):
                await pool.call(
                    "block.event",
                    {
                        "session_id": session_id,
                        "block_id": block_id,
                        "event": {"type": "key", "payload": key_payload},
                    },
                    server=server,
                )
                if delay_ms > 0 and idx + 1 < len(parsed_payloads):
                    await asyncio.sleep(delay_ms / 1000.0)

            return {
                "session_id": session_id,
                "block_id": block_id,
                "keys_sent": len(parsed_payloads),
            }
        except Exception as exc:
            raise _to_tool_error(exc) from exc

    @mcp.tool(annotations=_MUTATING_SAFE)
    async def rex_run_command(
        command: str,
        session: str | None = None,
        block: str | None = None,
        window: str | None = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        window_label: str | None = None,
        wait_seconds: float = 2.0,
        max_bytes: int = 65536,
        server: str | None = None,
    ) -> dict[str, Any]:
        """Run a shell command in an existing block or new window and return captured output."""
        try:
            if not command.strip():
                raise ValueError("command cannot be empty.")
            if wait_seconds < 0 or wait_seconds > 60:
                raise ValueError("wait_seconds must be between 0 and 60.")

            created_window = False
            if block:
                session_id, block_id, window_id = await _resolve_block_ids(
                    pool, block=block, session=session, window=window, server=server
                )
                data = command if command.endswith(("\r", "\n")) else f"{command}\r"
                await pool.call(
                    "com.superlogical.terminal.write",
                    {"session_id": session_id, "block_id": block_id, "args": {"data": data}},
                    server=server,
                )
                if wait_seconds > 0:
                    await asyncio.sleep(wait_seconds)
            else:
                if not session:
                    raise ValueError(
                        "Provide either `block` (to run in an existing terminal) "
                        "or `session` (to run in a new window)."
                    )
                session_target = await pool.resolve_target(
                    kinds=["session"], query=session, server=server
                )
                session_id = session_target["session_id"]
                new_win_payload: dict[str, Any] = {
                    "session_id": session_id,
                    "layout": _build_shell_block_spec(
                        command=command,
                        cwd=cwd,
                        env=env,
                    ),
                    "focus": False,
                }
                if window_label:
                    new_win_payload["window_label"] = window_label

                created = await pool.call("session.new_window", new_win_payload, server=server)
                window_id = created.get("window_id")
                block_ids = created.get("block_ids") or []
                if not block_ids:
                    raise RexAPIError(
                        "no_block_created",
                        "session.new_window did not return any block_ids.",
                        method="session.new_window",
                    )
                block_id = block_ids[0]
                created_window = True

                # Poll briefly until the command finishes or wait_seconds elapses.
                loop = asyncio.get_running_loop()
                deadline = loop.time() + wait_seconds
                while loop.time() < deadline:
                    proc = await pool.call(
                        "com.superlogical.terminal.process",
                        {"session_id": session_id, "block_id": block_id, "args": {}},
                        server=server,
                    )
                    if proc.get("last_exit") is not None:
                        break
                    remaining = deadline - loop.time()
                    if remaining > 0:
                        await asyncio.sleep(min(0.2, remaining))

            fmt_args: dict[str, Any] = {"format": "text", "trim": True}
            if max_bytes > 0:
                fmt_args["max_bytes"] = max_bytes

            captured, proc_info = await asyncio.gather(
                pool.call(
                    "com.superlogical.terminal.format",
                    {"session_id": session_id, "block_id": block_id, "args": fmt_args},
                    server=server,
                ),
                pool.call(
                    "com.superlogical.terminal.process",
                    {"session_id": session_id, "block_id": block_id, "args": {}},
                    server=server,
                ),
            )
            last_exit = proc_info.get("last_exit")
            return {
                "session_id": session_id,
                "window_id": window_id,
                "block_id": block_id,
                "created_window": created_window,
                "exited": last_exit is not None,
                "last_exit": last_exit,
                "output": captured.get("content", ""),
                "truncated": "id" in captured and captured["id"] is not None,
            }
        except Exception as exc:
            raise _to_tool_error(exc) from exc

    @mcp.tool(annotations=_IDEMPOTENT_MUTATING)
    async def rex_reset_terminal(
        block: str,
        session: str | None = None,
        window: str | None = None,
        server: str | None = None,
    ) -> dict[str, Any]:
        """Clear a terminal's screen and scrollback without stopping its running process."""
        try:
            session_id, block_id, _ = await _resolve_block_ids(
                pool, block=block, session=session, window=window, server=server
            )
            await pool.call(
                "com.superlogical.terminal.reset",
                {"session_id": session_id, "block_id": block_id, "args": {}},
                server=server,
            )
            return {"session_id": session_id, "block_id": block_id, "reset": True}
        except Exception as exc:
            raise _to_tool_error(exc) from exc

    @mcp.tool(annotations=_DESTRUCTIVE)
    async def rex_close_block(
        block: str,
        session: str | None = None,
        window: str | None = None,
        keep_last: bool = False,
        server: str | None = None,
    ) -> dict[str, Any]:
        """Close a Rex pane/block and terminate the process running in it."""
        try:
            session_id, block_id, _ = await _resolve_block_ids(
                pool, block=block, session=session, window=window, server=server
            )
            payload: dict[str, Any] = {
                "session_id": session_id,
                "block_id": block_id,
                "keep_last": keep_last,
            }
            result = await pool.call("block.close", payload, server=server)
            return {"session_id": session_id, "block_id": block_id, "closed": True, **result}
        except Exception as exc:
            raise _to_tool_error(exc) from exc

    @mcp.tool(annotations=_DESTRUCTIVE)
    async def rex_close_window(
        session: str,
        window: str | None = None,
        server: str | None = None,
    ) -> dict[str, Any]:
        """Close a Rex window/tab and all blocks inside it."""
        try:
            session_target = await pool.resolve_target(
                kinds=["session"], query=session, server=server
            )
            session_id = session_target["session_id"]
            payload: dict[str, Any] = {"session_id": session_id}
            window_id: str | None = None
            if window:
                window_target = await pool.resolve_target(
                    kinds=["window"], query=window, session=session_id, server=server
                )
                window_id = window_target["window_id"]
                payload["window_id"] = window_id
            result = await pool.call("session.close_window", payload, server=server)
            return {
                "session_id": session_id,
                "window_id": window_id,
                "closed": True,
                **result,
            }
        except Exception as exc:
            raise _to_tool_error(exc) from exc

    @mcp.tool(annotations=_DESTRUCTIVE)
    async def rex_destroy_session(
        session: str,
        server: str | None = None,
    ) -> dict[str, Any]:
        """Destroy an entire Rex session along with all of its windows and blocks."""
        try:
            target = await pool.resolve_target(kinds=["session"], query=session, server=server)
            session_id = target["session_id"]
            await pool.call("session.destroy", {"session_id": session_id}, server=server)
            return {"session_id": session_id, "destroyed": True}
        except Exception as exc:
            raise _to_tool_error(exc) from exc

    @mcp.tool(annotations=_DESTRUCTIVE)
    async def rex_api_call(
        method: str,
        payload: dict[str, Any] | None = None,
        server: str | None = None,
    ) -> dict[str, Any]:
        """Raw escape hatch to invoke any Rex `rex.control.v1` API method directly."""
        try:
            if not method.strip():
                raise ValueError("method cannot be empty.")
            return await pool.call(method.strip(), payload or {}, server=server)
        except Exception as exc:
            raise _to_tool_error(exc) from exc
