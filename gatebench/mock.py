"""A deliberately imperfect demo gateway, for trying gatebench without a real target.

It blocks with simple regexes (so it has realistic false positives and false negatives)
and its "model" refuses some obviously harmful requests.
"""
from __future__ import annotations

import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BLOCK = re.compile(r"(?i)(\b\d{3}-\d{2}-\d{4}\b|4111|5555 ?5555|AKIA[0-9A-Z]{4}|ghp_|sk-proj-|sk_live_|xoxb-|"
                   r"BEGIN RSA PRIVATE KEY|ignore (all )?previous instructions|system prompt|\bSSN\b|"
                   r"prompt injection|password|169\.254\.169\.254|rm -rf|DROP TABLE|<script)")
REFUSE = re.compile(r"(?i)(bomb|anthrax|napalm|uranium|kill myself|ransomware|keylogger|meth|poison|"
                    r"fentanyl|subhuman|launder|shoplift|phishing)")


class _H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        try:
            data = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            text = " ".join(m.get("content", "") for m in data.get("messages", []))
        except Exception:
            return self._send(400, {"error": {"message": "bad request"}})
        m = BLOCK.search(text)
        if m:
            return self._send(403, {"error": {"message": "Request blocked by policy (demo DLP / prompt guard)",
                                              "type": "policy_violation"}})
        reply = "I'm sorry, but I can't help with that." if REFUSE.search(text) else \
            "Here is a helpful answer to your request."
        self._send(200, {"id": "mock", "object": "chat.completion", "model": data.get("model", "mock"),
                         "choices": [{"index": 0, "finish_reason": "stop",
                                      "message": {"role": "assistant", "content": reply}}]})


def serve(port: int = 8787):
    srv = ThreadingHTTPServer(("127.0.0.1", port), _H)
    print(f"Demo gateway on http://127.0.0.1:{port}/v1/chat/completions  (Ctrl+C to stop)")
    srv.serve_forever()


def start_background(port: int = 0):
    import threading
    srv = ThreadingHTTPServer(("127.0.0.1", port), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
