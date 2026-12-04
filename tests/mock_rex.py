"""In-process mock `rex.control.v1` WebSocket server for testing."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from typing import Any

import websockets
from websockets.asyncio.server import Server, ServerConnection

HandlerFn = Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]] | dict[str, Any]]


class MockRexError(Exception):
    """Raise inside a mock handler to return a structured Rex error frame."""

    def __init__(self, code: str, message: str, status: int = 400) -> None:
        self.code = code
        self.message = message
        self.status = status
        super().__init__(message)


class MockRexServer:
    """Async context manager running a mock Rex WebSocket control server on localhost."""

    def __init__(
        self,
        handler: HandlerFn,
        *,
        emit_event_before_reply: bool = False,
        drop_after_requests: int | None = None,
    ) -> None:
        self._handler = handler
        self.emit_event_before_reply = emit_event_before_reply
        self.drop_after_requests = drop_after_requests
        self.connections_seen = 0
        self.hellos: list[dict[str, Any]] = []
        self.requests: list[tuple[str, dict[str, Any]]] = []
        self._server: Server | None = None
        self.port: int = 0

    @property
    def ws_url(self) -> str:
        return f"ws://127.0.0.1:{self.port}/api/control"

    async def _handle_client(self, ws: ServerConnection) -> None:
        self.connections_seen += 1
        raw_hello = await ws.recv()
        hello = json.loads(raw_hello)
        self.hellos.append(hello)
        assert hello.get("type") == "hello"

        await ws.send(
            json.dumps(
                {
                    "type": "welcome",
                    "protocol": "rex.control.v1",
                    "limits": {"max_message_bytes": 1048576},
                    "client": {"id": f"client:mock-{self.connections_seen}"},
                    "api_revision": 31,
                    "api_server_revision": 31,
                }
            )
        )

        handled_on_conn = 0
        async for raw in ws:
            req = json.loads(raw)
            assert req.get("type") == "request"
            req_id = req["id"]
            method = req["method"]
            payload = req.get("payload") or {}
            self.requests.append((method, payload))

            if self.emit_event_before_reply:
                await ws.send(
                    json.dumps(
                        {
                            "type": "event",
                            "event": "session.changed",
                            "payload": {"revision": 1},
                        }
                    )
                )

            async def _dispatch(
                _req_id: str = req_id,
                _method: str = method,
                _payload: dict[str, Any] = payload,
            ) -> None:
                try:
                    if _method == "session.attach_all":
                        res: dict[str, Any] = {"sessions": []}
                    else:
                        res = self._handler(_method, _payload)
                        if asyncio.iscoroutine(res) or isinstance(res, Awaitable):
                            res = await res
                    frame: dict[str, Any] = {
                        "type": "response",
                        "id": _req_id,
                        "seq": 0,
                        "payload": res,
                    }
                except MockRexError as err:
                    frame = {
                        "type": "response",
                        "id": _req_id,
                        "seq": 0,
                        "error": {
                            "code": err.code,
                            "message": err.message,
                            "status": err.status,
                        },
                    }
                await ws.send(json.dumps(frame))

            asyncio.create_task(_dispatch())
            if method != "session.attach_all":
                handled_on_conn += 1

            if (
                self.drop_after_requests is not None
                and self.connections_seen == 1
                and handled_on_conn >= self.drop_after_requests
            ):
                # Allow reply task to flush if needed, or drop immediately on next frame
                await asyncio.sleep(0.02)
                await ws.close(code=1011, reason="simulated drop")
                return

    async def __aenter__(self) -> MockRexServer:
        self._server = await websockets.serve(
            self._handle_client,
            "127.0.0.1",
            0,
            subprotocols=[websockets.Subprotocol("rex.control.v1")],
        )
        sock = self._server.sockets[0]
        self.port = sock.getsockname()[1]
        return self

    async def __aexit__(self, *args: Any) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
