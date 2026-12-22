"""Minimal MCP stdio client for the hippius-mem binary.

The binary's stdio transport is newline-delimited JSON-RPC (the same
framing `hippius-mem/tests/mcp_stdio.rs` speaks), not LSP Content-Length.
This module is stdlib-only so the Hermes directory plugin has no extra
deps.
"""

from __future__ import annotations

import json
import queue
import threading
import time
from typing import Any, TextIO

# Seconds one request may wait for its reply before it fails. A cold
# hippius-mem answers its first recall only after the startup sync, which takes
# tens of seconds on a large team, so this is generous; it exists so a hung
# child fails the Hermes turn instead of blocking it forever.
REQUEST_TIMEOUT = 120.0
# `REFRESH_WAIT_META` in hippius-mem/src/server.rs.
REFRESH_WAIT_META = "hippius-mem/refreshWaitMs"


class McpError(RuntimeError):
    """JSON-RPC or MCP tool error from the hippius-mem subprocess."""


class McpStdioClient:
    """One JSON-RPC session over a pair of text streams.

    Requests may overlap: a reader thread owns `stdout` and hands each reply to
    the request whose id it carries, so a slow `refresh` does not hold up a
    prefetch. A request waits with a timeout rather than in `readline`, and a
    broken pipe or a closed stdout becomes an `McpError` the provider already
    handles.
    """

    def __init__(
        self, stdin: TextIO, stdout: TextIO, timeout: float = REQUEST_TIMEOUT
    ) -> None:
        self._stdin = stdin
        self._timeout = timeout
        self._next_id = 1
        # Held while a message is written, so two cannot interleave. The reader
        # never takes it: a write can block until the child reads its stdin,
        # which it may do only once the reader has drained its stdout.
        self._write_lock = threading.Lock()
        # Guards the fields below, and is never held across a write.
        self._lock = threading.Lock()
        # The waiting requests by id. Each gets its reply, or `None` at EOF.
        self._waiting: dict[int, queue.Queue[dict[str, Any] | None]] = {}
        self._closed = False
        self._reader = threading.Thread(
            target=self._read_replies,
            args=(stdout,),
            name="hippius-mem-stdout",
            daemon=True,
        )
        self._reader.start()

    def handshake(self, client_name: str = "hippius-mem-hermes") -> dict[str, Any]:
        """MCP `initialize` + `notifications/initialized`."""
        result = self.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": client_name, "version": "0.1.0"},
            },
        )
        self.notify("notifications/initialized")
        return result

    def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        timeout: float | None = None,
        refresh_wait: float | None = None,
    ) -> str:
        """`tools/call`. Returns concatenated `content[].text`.

        `timeout` overrides the client's request timeout for this call.
        `refresh_wait` is how many seconds the server may wait for teammates'
        newest notes before it answers from what it has; by default it decides.
        Raises [`McpError`] if the reply is a JSON-RPC error or `isError`.
        """
        params: dict[str, Any] = {"name": name, "arguments": arguments or {}}
        if refresh_wait is not None:
            params["_meta"] = {REFRESH_WAIT_META: int(refresh_wait * 1000)}
        result = self.request("tools/call", params, timeout=timeout)
        if result.get("isError"):
            raise McpError(_content_text(result) or f"{name} returned isError")
        return _content_text(result)

    def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        limit = self._timeout if timeout is None else timeout
        deadline = time.monotonic() + limit
        slot: queue.Queue[dict[str, Any] | None] = queue.Queue()
        with self._lock:
            if self._closed:
                raise McpError("MCP subprocess closed stdout")
            msg_id = self._next_id
            self._next_id += 1
            self._waiting[msg_id] = slot
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": msg_id, "method": method}
        if params is not None:
            payload["params"] = params
        try:
            self._send(payload, limit)
            reply = slot.get(timeout=max(0.0, deadline - time.monotonic()))
        except queue.Empty:
            raise McpError(
                f"no reply from the MCP subprocess within {limit:g}s"
            ) from None
        finally:
            with self._lock:
                self._waiting.pop(msg_id, None)
        if reply is None:
            raise McpError("MCP subprocess closed stdout")
        if "error" in reply:
            raise McpError(str(reply["error"]))
        result = reply.get("result")
        if not isinstance(result, dict):
            raise McpError(f"{method} reply missing result object: {reply!r}")
        return result

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        self._send(payload, self._timeout)

    def _send(self, payload: dict[str, Any], limit: float) -> None:
        line = json.dumps(payload, separators=(",", ":"))
        if not self._write_lock.acquire(timeout=limit):
            raise McpError(f"MCP subprocess did not read its stdin for {limit:g}s")
        try:
            self._stdin.write(line + "\n")
            self._stdin.flush()
        except (OSError, ValueError) as err:
            # A dead child (BrokenPipeError) or a pipe closed by shutdown.
            raise McpError(f"MCP subprocess stdin is closed: {err}") from err
        finally:
            self._write_lock.release()

    def join_reader(self, timeout: float) -> None:
        """Wait up to `timeout` seconds for the stdout reader to reach EOF."""
        self._reader.join(timeout=timeout)

    def _read_replies(self, stream: TextIO) -> None:
        try:
            for raw in iter(stream.readline, ""):
                self._deliver(raw)
        except (OSError, ValueError):
            pass
        finally:
            with self._lock:
                self._closed = True
                for slot in self._waiting.values():
                    slot.put(None)

    def _deliver(self, raw: str) -> None:
        # Anything that is not a reply to a waiting request is dropped: a log
        # line that slipped onto stdout, a notification or request from the
        # server (both have a method), a reply whose request already gave up.
        try:
            reply = json.loads(raw)
        except json.JSONDecodeError:
            return
        if not isinstance(reply, dict) or "method" in reply:
            return
        msg_id = reply.get("id")
        if not isinstance(msg_id, int):
            return
        with self._lock:
            slot = self._waiting.get(msg_id)
        if slot is not None:
            slot.put(reply)


def _content_text(result: dict[str, Any]) -> str:
    blocks = result.get("content") or []
    parts: list[str] = []
    if isinstance(blocks, list):
        for block in blocks:
            if isinstance(block, dict) and isinstance(block.get("text"), str):
                parts.append(block["text"])
    return "\n".join(parts)
