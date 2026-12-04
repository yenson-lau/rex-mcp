"""Pure-Python async WebSocket client for Rex Server's `rex.control.v1` protocol."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import platform
import ssl
from typing import Any
from urllib.parse import urlsplit

import websockets
from websockets.asyncio.client import ClientConnection
from websockets.exceptions import ConnectionClosed, WebSocketException

from rex_mcp import __version__
from rex_mcp.config import RexMCPSettings

logger = logging.getLogger(__name__)

REX_SUBPROTOCOL = "rex.control.v1"
REX_API_REVISION = 31


class RexAPIError(Exception):
    """Structured error returned by Rex Server over `rex.control.v1`."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status: int | None = None,
        method: str | None = None,
        details: Any = None,
    ) -> None:
        self.code = code
        self.message = message
        self.status = status
        self.method = method
        self.details = details
        prefix = f"[{method}] " if method else ""
        status_part = f" (status {status})" if status is not None else ""
        super().__init__(f"{prefix}{code}{status_part}: {message}")


def _rex_platform_name() -> str:
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        return "macos"
    if sys_name in {"linux", "windows"}:
        return sys_name
    return sys_name or "unknown"


class RexConnection:
    """Single multiplexed `rex.control.v1` WebSocket connection."""

    def __init__(
        self,
        ws_url: str,
        *,
        proxy_url: str | None = None,
        connect_timeout: float = 15.0,
    ) -> None:
        self.ws_url = ws_url
        self.proxy_url = proxy_url
        self.connect_timeout = connect_timeout
        self._ws: ClientConnection | None = None
        self._reader_task: asyncio.Task[None] | None = None
        self._pending: dict[str, asyncio.Future[dict[str, Any]]] = {}
        self._counter = 0
        self._closed = False
        self.welcome: dict[str, Any] | None = None

    @property
    def is_open(self) -> bool:
        return (
            not self._closed
            and self._ws is not None
            and self._reader_task is not None
            and not self._reader_task.done()
        )

    async def connect(self) -> dict[str, Any]:
        """Establish the WebSocket connection and perform the `hello` -> `welcome` handshake."""
        connect_kwargs: dict[str, Any] = {
            "subprotocols": [websockets.Subprotocol(REX_SUBPROTOCOL)],
            "open_timeout": self.connect_timeout,
            "max_size": 2 * 1024 * 1024,
        }

        if self.proxy_url:
            from python_socks.async_.asyncio import Proxy

            parsed = urlsplit(self.ws_url)
            dest_host = parsed.hostname
            if not dest_host:
                raise ValueError(f"Invalid WebSocket URL: {self.ws_url!r}")
            is_tls = parsed.scheme == "wss"
            dest_port = parsed.port or (443 if is_tls else 80)
            proxy = Proxy.from_url(self.proxy_url)
            sock = await proxy.connect(
                dest_host=dest_host,
                dest_port=dest_port,
                timeout=self.connect_timeout,
            )
            connect_kwargs["sock"] = sock
            if is_tls:
                connect_kwargs["ssl"] = ssl.create_default_context()
                connect_kwargs["server_hostname"] = dest_host

        self._ws = await websockets.connect(self.ws_url, **connect_kwargs)

        try:
            hello_frame = {
                "type": "hello",
                "client": {
                    "kind": "cli",
                    "platform": _rex_platform_name(),
                    "name": "rex-mcp",
                    "version": __version__,
                },
                "api_revision": REX_API_REVISION,
            }
            await self._ws.send(json.dumps(hello_frame))
            raw_welcome = await asyncio.wait_for(self._ws.recv(), timeout=self.connect_timeout)
            if isinstance(raw_welcome, bytes):
                raw_welcome = raw_welcome.decode("utf-8")
            welcome = json.loads(raw_welcome)
            if welcome.get("type") != "welcome":
                raise ConnectionError(f"Expected Rex welcome frame, got: {welcome!r}")
            self.welcome = welcome
        except Exception:
            await self.close()
            raise

        self._closed = False
        self._reader_task = asyncio.create_task(
            self._reader_loop(),
            name=f"rex-reader:{self.ws_url}",
        )
        try:
            # Attach control visibility across all sessions (without joining as a client
            # or streaming terminal block_event traffic) so session/block RPCs succeed.
            await self.call(
                "session.attach_all",
                {"event_scope": "session"},
                timeout=self.connect_timeout,
            )
        except Exception:
            await self.close()
            raise
        return welcome

    async def _reader_loop(self) -> None:
        assert self._ws is not None
        close_error: Exception | None = None
        try:
            async for raw in self._ws:
                if isinstance(raw, bytes):
                    raw = raw.decode("utf-8")
                try:
                    msg = json.loads(raw)
                except json.JSONDecodeError:
                    logger.warning("Ignoring non-JSON frame from Rex server: %r", raw[:200])
                    continue

                frame_type = msg.get("type")
                if frame_type == "event":
                    continue
                if frame_type != "response":
                    logger.debug("Ignoring unexpected Rex frame type: %r", frame_type)
                    continue

                req_id = msg.get("id")
                fut = self._pending.pop(req_id, None) if isinstance(req_id, str) else None
                if fut is None or fut.done():
                    continue
                fut.set_result(msg)
        except ConnectionClosed as exc:
            close_error = ConnectionError(f"Rex WebSocket closed: {exc}")
        except asyncio.CancelledError:
            close_error = ConnectionError("Rex WebSocket connection cancelled.")
            raise
        except Exception as exc:  # pragma: no cover - defensive
            close_error = ConnectionError(f"Rex WebSocket read error: {exc}")
        finally:
            self._closed = True
            err = close_error or ConnectionError("Rex WebSocket closed.")
            for fut in self._pending.values():
                if not fut.done():
                    fut.set_exception(err)
            self._pending.clear()

    async def call(
        self,
        method: str,
        payload: dict[str, Any] | None = None,
        *,
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        """Send an RPC request and await its response payload."""
        if not self.is_open or self._ws is None:
            raise ConnectionError("Rex WebSocket connection is not open.")

        self._counter += 1
        req_id = f"control-{self._counter}"
        frame: dict[str, Any] = {
            "type": "request",
            "id": req_id,
            "method": method,
        }
        if payload:
            frame["payload"] = payload

        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._pending[req_id] = fut

        try:
            await self._ws.send(json.dumps(frame))
            response = await asyncio.wait_for(fut, timeout=timeout)
        except TimeoutError:
            self._pending.pop(req_id, None)
            raise TimeoutError(f"Rex RPC {method!r} timed out after {timeout}s.") from None
        except (ConnectionClosed, WebSocketException) as exc:
            self._pending.pop(req_id, None)
            raise ConnectionError(f"Rex WebSocket send failed during {method!r}: {exc}") from exc
        except Exception:
            self._pending.pop(req_id, None)
            raise

        error = response.get("error")
        if error is not None:
            if isinstance(error, dict):
                raise RexAPIError(
                    code=str(error.get("code", "rex_error")),
                    message=str(error.get("message", "Unknown Rex server error")),
                    status=error.get("status"),
                    method=method,
                    details=error,
                )
            raise RexAPIError(code="rex_error", message=str(error), method=method)

        result_payload = response.get("payload")
        if result_payload is None:
            return {}
        if isinstance(result_payload, dict):
            return result_payload
        return {"result": result_payload}

    async def close(self) -> None:
        """Close the WebSocket connection and cancel its reader task."""
        self._closed = True
        if self._reader_task is not None and not self._reader_task.done():
            self._reader_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._reader_task
        self._reader_task = None

        if self._ws is not None:
            with contextlib.suppress(Exception):
                await self._ws.close()
            self._ws = None

        for fut in self._pending.values():
            if not fut.done():
                fut.set_exception(ConnectionError("Rex connection closed."))
        self._pending.clear()


class RexClientPool:
    """Pooled per-host Rex WebSocket connections with single-retry auto-reconnect."""

    def __init__(self, settings: RexMCPSettings) -> None:
        self.settings = settings
        self._connections: dict[str, RexConnection] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    def _lock_for(self, ws_url: str) -> asyncio.Lock:
        lock = self._locks.get(ws_url)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[ws_url] = lock
        return lock

    async def _get_connection(self, ws_url: str, *, force_reconnect: bool = False) -> RexConnection:
        async with self._lock_for(ws_url):
            existing = self._connections.get(ws_url)
            if existing is not None:
                if not force_reconnect and existing.is_open:
                    return existing
                self._connections.pop(ws_url, None)
                await existing.close()

            conn = RexConnection(
                ws_url,
                proxy_url=self.settings.rex_proxy_url,
                connect_timeout=self.settings.rex_request_timeout,
            )
            await conn.connect()
            self._connections[ws_url] = conn
            return conn

    async def call(
        self,
        method: str,
        payload: dict[str, Any] | None = None,
        *,
        server: str | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        """Call a Rex control API method on the default or specified server."""
        ws_url = self.settings.resolve_server_ws_url(server)
        effective_timeout = timeout if timeout is not None else self.settings.rex_request_timeout

        for attempt in range(2):
            conn = await self._get_connection(ws_url, force_reconnect=(attempt > 0))
            try:
                return await conn.call(method, payload, timeout=effective_timeout)
            except (ConnectionError, ConnectionClosed, WebSocketException, OSError):
                if attempt == 0:
                    logger.info("Reconnecting to Rex server %s after connection drop.", ws_url)
                    continue
                raise

        raise ConnectionError(f"Failed to communicate with Rex server at {ws_url}.")

    async def resolve_target(
        self,
        *,
        kinds: list[str],
        query: str,
        session: str | None = None,
        window: str | None = None,
        server: str | None = None,
    ) -> dict[str, Any]:
        """Resolve a session, window, or block by full ID, short suffix, position, or label."""
        payload: dict[str, Any] = {
            "kinds": kinds,
            "queries": [query],
        }
        # Rex forbids `scope` when `kinds` includes "session", and forbids `scope.window`
        # unless `kinds` is strictly ["block"].
        if "session" not in kinds:
            scope: dict[str, str] = {}
            if session:
                scope["session"] = session
            if window and kinds == ["block"]:
                scope["window"] = window
            if scope:
                payload["scope"] = scope

        response = await self.call("target.resolve", payload, server=server)
        results = response.get("results") or []
        if not results:
            raise RexAPIError(
                "not_found",
                f"Target {query!r} (kinds={kinds}) returned no resolution results.",
                method="target.resolve",
            )

        entry = results[0]
        status = entry.get("status")
        if status == "resolved" and isinstance(entry.get("target"), dict):
            return entry["target"]

        if status == "ambiguous":
            candidates = entry.get("candidates") or entry.get("matches") or []
            raise RexAPIError(
                "ambiguous_target",
                (
                    f"Target {query!r} matched multiple {kinds} targets; "
                    "pass a more specific ID or scope."
                ),
                method="target.resolve",
                details={"candidates": candidates},
            )

        raise RexAPIError(
            status or "not_found",
            f"Could not resolve {kinds} target {query!r} (status={status!r}).",
            method="target.resolve",
            details=entry,
        )

    async def close_all(self) -> None:
        """Close all pooled WebSocket connections."""
        conns = list(self._connections.values())
        self._connections.clear()
        for conn in conns:
            await conn.close()
