"""Unit tests for the NDJSON MCP stdio client."""

from __future__ import annotations

import io
import json
import os
import queue
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hippius_mem.mcp_client import REFRESH_WAIT_META, McpError, McpStdioClient


class ScriptedChild(io.StringIO):
    """A child's stdin and stdout: each request written releases the next batch
    of scripted stdout lines, so a reply never precedes its request."""

    def __init__(self, *batches: list[str]) -> None:
        super().__init__()
        self._batches = list(batches)
        self._lines: queue.Queue[str] = queue.Queue()

    def write(self, text: str) -> int:
        if "id" in json.loads(text):
            for line in self._batches.pop(0):
                self._lines.put(line + "\n")
        return super().write(text)

    def readline(self, *_args: object) -> str:
        return self._lines.get()


def result(msg_id: int, payload: dict) -> str:
    return json.dumps({"jsonrpc": "2.0", "id": msg_id, "result": payload})


def text_result(msg_id: int, text: str, is_error: bool = False) -> str:
    content = [{"type": "text", "text": text}]
    return result(msg_id, {"content": content, "isError": is_error})


class McpClientTests(unittest.TestCase):
    def test_replies_reach_their_own_request_in_any_order(self) -> None:
        # The first request gets no reply until the second has its own: one
        # lock from send to reply used to make the second wait for the first.
        child = ScriptedChild([], [text_result(2, "fast"), text_result(1, "slow")])
        client = McpStdioClient(child, child, timeout=5.0)
        answers: dict[str, str] = {}

        def slow() -> None:
            answers["refresh"] = client.call_tool("refresh")

        thread = threading.Thread(target=slow, daemon=True)
        thread.start()
        while not child.getvalue():
            time.sleep(0.01)
        answers["recall"] = client.call_tool("recall", {"text": "x"})
        thread.join(timeout=5.0)
        self.assertEqual(answers, {"recall": "fast", "refresh": "slow"})

    def test_only_a_reply_with_the_right_id_is_taken(self) -> None:
        # A request from the server uses its own ids, which can equal ours, and
        # an id of an odd type must not end the reader.
        child = ScriptedChild(
            [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
                json.dumps({"jsonrpc": "2.0", "id": [1], "result": {}}),
                "[]",
                text_result(99, "someone else's"),
                text_result(1, "ours"),
            ]
        )
        client = McpStdioClient(child, child, timeout=5.0)
        self.assertEqual(client.call_tool("recall", {"text": "x"}), "ours")

    def test_a_closed_stdout_fails_waiting_and_later_requests(self) -> None:
        read_end, write_end = os.pipe()
        stdout = os.fdopen(read_end, "r")
        client = McpStdioClient(io.StringIO(), stdout, timeout=30.0)
        threading.Timer(0.1, os.close, args=(write_end,)).start()
        started = time.monotonic()
        for _ in range(2):
            with self.assertRaisesRegex(McpError, "closed stdout"):
                client.request("initialize", {})
        self.assertLess(time.monotonic() - started, 10.0)
        stdout.close()

    def test_a_refresh_wait_travels_as_request_meta(self) -> None:
        child = ScriptedChild([text_result(1, "a")], [text_result(2, "b")])
        client = McpStdioClient(child, child, timeout=5.0)
        client.call_tool("recall", {"text": "x"}, refresh_wait=2.5)
        client.call_tool("recall", {"text": "x"})
        first, second = (json.loads(line) for line in child.getvalue().splitlines())
        self.assertEqual(first["params"]["_meta"], {REFRESH_WAIT_META: 2500})
        self.assertNotIn("_meta", second["params"])

    def test_handshake_then_skips_a_log_line_before_the_matching_reply(self) -> None:
        child = ScriptedChild(
            ["not json", result(1, {"serverInfo": {"name": "hippius-mem"}})]
        )
        reply = McpStdioClient(child, child).handshake()
        self.assertEqual(reply["serverInfo"]["name"], "hippius-mem")
        written = child.getvalue().splitlines()
        self.assertEqual(json.loads(written[0])["method"], "initialize")
        self.assertEqual(json.loads(written[1])["method"], "notifications/initialized")

    def test_a_child_that_never_answers_fails_the_request(self) -> None:
        # The reply never comes: readline used to block the turn forever.
        read_end, write_end = os.pipe()
        stdout = os.fdopen(read_end, "r")
        try:
            client = McpStdioClient(io.StringIO(), stdout, timeout=0.2)
            with self.assertRaisesRegex(McpError, "no reply"):
                client.request("initialize", {})
        finally:
            os.close(write_end)
            stdout.close()

    def test_other_lines_do_not_extend_the_request_timeout(self) -> None:
        # A notification every 50 ms used to restart the 0.2 s wait on each
        # line, so the request outlived its timeout 32 times over.
        read_end, write_end = os.pipe()
        stdout = os.fdopen(read_end, "r")
        writer = os.fdopen(write_end, "w")
        stop = threading.Event()

        def chatter() -> None:
            line = json.dumps({"jsonrpc": "2.0", "method": "notifications/progress"})
            while not stop.wait(0.05):
                writer.write(line + "\n")
                writer.flush()

        thread = threading.Thread(target=chatter, daemon=True)
        thread.start()
        try:
            client = McpStdioClient(io.StringIO(), stdout, timeout=0.2)
            with self.assertRaisesRegex(McpError, "no reply from the MCP subprocess"):
                client.request("initialize", {})
        finally:
            stop.set()
            thread.join()
            writer.close()
            stdout.close()

    def test_a_dead_childs_stdin_is_an_mcp_error(self) -> None:
        # A BrokenPipeError used to reach the Hermes turn, which catches only
        # McpError.
        class Broken(io.StringIO):
            def write(self, _text: str) -> int:
                raise BrokenPipeError(32, "Broken pipe")

        read_end, write_end = os.pipe()
        stdout = os.fdopen(read_end, "r")
        client = McpStdioClient(Broken(), stdout)
        with self.assertRaisesRegex(McpError, "stdin is closed"):
            client.call_tool("recall", {"text": "x"})
        os.close(write_end)
        client.join_reader(5.0)
        stdout.close()

    def test_call_tool_forwards_arguments_and_returns_text(self) -> None:
        child = ScriptedChild([text_result(1, '{"id":"mem_01"}')])
        text = McpStdioClient(child, child).call_tool(
            "remember",
            {"note_type": "gotcha", "summary": "s", "body": "b"},
        )
        self.assertEqual(text, '{"id":"mem_01"}')
        call = json.loads(child.getvalue())
        self.assertEqual(call["method"], "tools/call")
        self.assertEqual(call["params"]["name"], "remember")
        self.assertEqual(call["params"]["arguments"]["note_type"], "gotcha")

    def test_call_tool_raises_on_is_error(self) -> None:
        child = ScriptedChild([text_result(1, "boom", is_error=True)])
        with self.assertRaisesRegex(McpError, "boom"):
            McpStdioClient(child, child).call_tool("recall", {"text": "q"})


if __name__ == "__main__":
    unittest.main()
