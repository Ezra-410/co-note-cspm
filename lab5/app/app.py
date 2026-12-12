"""Co-note demo service for CYB 319 Lab 05.

A tiny notes API used as the protected workload. Normal behaviour:
  - listens on TCP 8080
  - serves GET /, GET /health, GET/POST /notes
  - reads DB_PASSWORD from the environment (moved to a Secret in Milestone 1)
  - never starts a shell, never reads /etc/shadow, never writes to /bin or /etc
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

NOTES = []
DB_PASSWORD_SET = bool(os.environ.get("DB_PASSWORD"))


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="application/json"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/health":
            self._send(200, json.dumps({"status": "ok", "db_password_configured": DB_PASSWORD_SET}))
        elif self.path == "/notes":
            self._send(200, json.dumps(NOTES))
        else:
            self._send(200, "<h1>Co-note</h1><p>Secure notes service (CYB 319 Lab 05)</p>", "text/html")

    def do_POST(self):
        if self.path == "/notes":
            length = int(self.headers.get("Content-Length", 0))
            NOTES.append(self.rfile.read(length).decode(errors="replace")[:500])
            self._send(201, json.dumps({"saved": len(NOTES)}))
        else:
            self._send(404, json.dumps({"error": "not found"}))

    def log_message(self, fmt, *args):
        print("%s - %s" % (self.address_string(), fmt % args), flush=True)


if __name__ == "__main__":
    print("Co-note listening on :8080", flush=True)
    HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
