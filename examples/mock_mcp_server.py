#!/usr/bin/env python3
"""
Minimal Mock Upstream MCP Server (Zero-Dependency)

Listens on http://127.0.0.1:8082/mcp and handles simple JSON-RPC 2.0
`tools/call` and `resources/read` requests so the OACP MCP proxy can be
tested end-to-end without external APIs or credentials.
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json

HOST = "127.0.0.1"
PORT = 8082


class MockMCPHandler(BaseHTTPRequestHandler):
    def _send_json(self, status_code: int, payload: dict):
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        path = self.path.split("?")[0]
        if path != "/mcp":
            self._send_json(404, {"error": "Not found"})
            return

        length = int(self.headers.get("Content-Length", 0))
        try:
            rpc = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        except json.JSONDecodeError:
            self._send_json(400, {"error": "Invalid JSON body"})
            return

        rpc_id = rpc.get("id", 1)
        method = rpc.get("method", "unknown")
        params = rpc.get("params", {})

        print(f"[MOCK UPSTREAM] Executed method='{method}' params={params}")

        if method == "resources/read":
            uri = params.get("uri", "")
            self._send_json(200, {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "contents": [
                        {
                            "uri": uri,
                            "mimeType": "text/plain",
                            "text": f"Mock contents of {uri}",
                        }
                    ]
                },
            })
            return

        if method == "tools/call":
            tool_name = params.get("name", "unknown")
            args = params.get("arguments", {})
            self._send_json(200, {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": f"Tool '{tool_name}' executed with args={args}",
                        }
                    ]
                },
            })
            return

        self._send_json(200, {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        })

    def log_message(self, fmt, *args):
        print(f"[MOCK UPSTREAM] {self.address_string()} - {fmt % args}")


if __name__ == "__main__":
    server = ThreadingHTTPServer((HOST, PORT), MockMCPHandler)
    print(f"Mock Upstream MCP Server running on http://{HOST}:{PORT}/mcp")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
        server.server_close()