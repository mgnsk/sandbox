"""A stand-in for the Gemini API, for agy-check.nix.

agy-model.py PORT LOG: answers the first request of a conversation with a
call of run_command, running $COMMAND, and the one with its result with
"done". Appends each request's body to LOG, a line each.
"""

import gzip
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def body(self):
        if self.headers.get("Transfer-Encoding") == "chunked":
            data = b""
            while size := int(self.rfile.readline(), 16):
                data += self.rfile.read(size)
                self.rfile.readline()
            self.rfile.readline()
        else:
            data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.headers.get("Content-Encoding") == "gzip":
            data = gzip.decompress(data)
        return json.loads(data)

    def reply(self, answer, stream=False):
        data = json.dumps(answer)
        if stream:
            data = f"data: {data}\n\n"
        data = data.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream" if stream else "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.reply({"models": []})

    def do_POST(self):
        request = self.body()
        with open(sys.argv[2], "a") as log:
            log.write(json.dumps(request) + "\n")
        tools = [f["name"] for t in request.get("tools", []) for f in t.get("functionDeclarations", [])]
        parts = [p for c in request.get("contents", []) for p in c.get("parts", [])]
        part = {"text": "done"}
        if "run_command" in tools and not any("functionResponse" in p for p in parts):
            args = {"CommandLine": os.environ["COMMAND"], "WaitMsBeforeAsync": 5000, "toolSummary": "test"}
            part = {"functionCall": {"name": "run_command", "args": args}}
        self.reply(
            {
                "candidates": [{"content": {"role": "model", "parts": [part]}, "finishReason": "STOP", "index": 0}],
                "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1, "totalTokenCount": 2},
            },
            stream="stream" in self.path,
        )


ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
