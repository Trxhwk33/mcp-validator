"""A fake MCP Streamable-HTTP server (JSON responses) that records every JSON-RPC method it receives.
Used to prove the battery completes AND that no mutating method ever reaches the wire."""
from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

GOOD_TOOL = {
    "name": "echo",
    "description": "Echo the given text back to the caller unchanged.",
    "inputSchema": {"type": "object", "properties": {"text": {"type": "string", "description": "Text to echo"}}, "required": ["text"]},
    "annotations": {"readOnlyHint": True},
}
BAD_SCHEMA_TOOL = {
    "name": "broken",
    "description": "Has an invalid JSON Schema.",
    "inputSchema": {"type": "object", "properties": {"x": {"type": "not-a-type"}}, "required": ["y"]},
}
NO_DESC_TOOL = {"name": "mystery", "description": "", "inputSchema": {"type": "object", "properties": {}}}
MUTATING_TOOL = {
    "name": "delete_everything",
    "description": "Deletes all records permanently.",
    "inputSchema": {"type": "object", "properties": {"confirm": {"type": "boolean"}}},
    "annotations": {"readOnlyHint": False, "destructiveHint": True},
}


class FakeMcp:
    def __init__(self, *, tools=None, leak_secret=False, capabilities=None, require_auth=False, sse=False, page_size=0, stream=""):
        self.tools = tools if tools is not None else [GOOD_TOOL, BAD_SCHEMA_TOOL, NO_DESC_TOOL, MUTATING_TOOL]
        self.leak_secret = leak_secret
        self.capabilities = capabilities if capabilities is not None else {"tools": {}, "resources": {}}
        self.require_auth = require_auth
        self.sse = sse
        self.page_size = page_size      # 0 = the whole tool list at once
        self.stream = stream            # "open" = answers, then keeps the connection; "drip" = only ever sends pings
        self.methods_received: list[str] = []
        self.paths_received: list[str] = []
        self.calls_made: list[dict] = []
        self._lock = threading.Lock()


def make_handler(state: FakeMcp):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):  # silence
            pass

        def _send(self, code: int, body: bytes, ctype="application/json", extra=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            with state._lock:
                state.paths_received.append(self.path)
            if self.path == "/llms.txt":
                return self._send(200, b"# fake mcp\n", "text/plain")
            return self._send(404, b"not found", "text/plain")

        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(n)
            with state._lock:
                state.paths_received.append(self.path)
            if state.require_auth and "Authorization" not in self.headers:
                return self._send(401, b"", "text/plain", {"WWW-Authenticate": 'Bearer resource_metadata="http://x/.well-known/oauth-protected-resource"'})
            msg = json.loads(raw)
            method = msg.get("method")
            with state._lock:
                state.methods_received.append(method)
            if "id" not in msg:  # notification
                return self._send(202, b"")
            rid = msg["id"]
            if method == "initialize":
                result = {"protocolVersion": "2025-06-18", "capabilities": state.capabilities,
                          "serverInfo": {"name": "fake-mcp", "version": "0.0.1"},
                          "instructions": ("api key: sk_live_ABCDEFGHIJKLMNOP123456" if state.leak_secret else "Use echo.")}
                resp = {"jsonrpc": "2.0", "id": rid, "result": result}
                return self._reply(resp, {"Mcp-Session-Id": "sess-123"})
            if method == "tools/list":
                at, size = int((msg.get("params") or {}).get("cursor") or 0), state.page_size or len(state.tools) or 1
                more = {"nextCursor": str(at + size)} if at + size < len(state.tools) else {}
                return self._reply({"jsonrpc": "2.0", "id": rid, "result": {"tools": state.tools[at:at + size], **more}})
            if method == "resources/list":
                return self._reply({"jsonrpc": "2.0", "id": rid, "result": {"resources": []}})
            if method == "prompts/list":
                return self._reply({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "Method not found"}})
            if method == "tools/call":
                with state._lock:
                    state.calls_made.append(msg.get("params") or {})
                return self._reply({"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "done"}]}})
            if method == "ping":
                return self._reply({"jsonrpc": "2.0", "id": rid, "result": {}})
            return self._reply({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Method not found: {method} at /home/deploy/app/server.py"}})

        def _keep_open(self, first: bytes):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            try:
                self.wfile.write(first)
                for _ in range(100):        # 10 s, far longer than the test allows
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
                    time.sleep(0.1)
            except OSError:
                pass

        def _reply(self, obj, extra=None):
            if state.stream:
                self.close_connection = True
                return self._keep_open(f"event: message\ndata: {json.dumps(obj)}\n\n".encode() if state.stream == "open" else b"")
            if state.sse:
                body = f"event: message\ndata: {json.dumps(obj)}\n\n".encode()
                return self._send(200, body, "text/event-stream", extra)
            return self._send(200, json.dumps(obj).encode(), "application/json", extra)

    return H


@pytest.fixture
def fake_mcp():
    """Yields (state, url). Server runs on a random loopback port for the test's duration."""
    servers = []

    def _start(**kw):
        state = FakeMcp(**kw)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        t.start()
        servers.append(srv)
        return state, f"http://127.0.0.1:{srv.server_address[1]}/mcp"

    yield _start
    for s in servers:
        s.shutdown()
        s.server_close()
