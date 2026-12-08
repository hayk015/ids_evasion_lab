"""
IDS/IPS Evasion & Snort Signature Detection Lab — Backend Server
===================================================================
Zero-dependency HTTP server (stdlib only: http.server) that serves:
  - the static lab console (frontend/index.html)
  - a small REST API wrapping engine/signature_engine.py

Run:
    python3 engine/server.py --port 8090

Then open http://localhost:8090/ in a browser.
"""
import os
import sys
import json
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from engine.signature_engine import (
    get_engine, run_evasion_test, EVASION_TECHNIQUES, PRESET_PAYLOADS, get_log
)

FRONTEND_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "frontend")


class Handler(BaseHTTPRequestHandler):
    def _json(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def _html(self, path):
        full = os.path.join(FRONTEND_DIR, path)
        if not os.path.isfile(full):
            self.send_error(404, "Not found")
            return
        with open(full, "rb") as f:
            body = f.read()
        self.send_response(200)
        content_type = "text/html" if path.endswith(".html") else "application/octet-stream"
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length else b"{}"
        try:
            return json.loads(raw or b"{}")
        except Exception:
            return {}

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    # ---------------------------------------------------------------- GET
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        params = urllib.parse.parse_qs(parsed.query)

        if path in ("/", "/index.html"):
            self._html("index.html")

        elif path == "/api/rules":
            engine = get_engine()
            self._json(200, {"count": len(engine.rules), "rules": engine.list_rules()})

        elif path == "/api/rules/export":
            engine = get_engine()
            self._json(200, {"snort_rules": engine.export_snort_rules()})

        elif path == "/api/techniques":
            self._json(200, {"techniques": EVASION_TECHNIQUES})

        elif path == "/api/presets":
            self._json(200, {"presets": PRESET_PAYLOADS})

        elif path == "/api/log":
            limit = int(params.get("limit", [50])[0])
            self._json(200, {"log": get_log(limit)})

        else:
            self.send_error(404, "Not found")

    # --------------------------------------------------------------- POST
    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        body = self._read_json_body()

        if path == "/api/test":
            payload = str(body.get("payload", "")).strip()
            technique = str(body.get("technique", "none")).strip()
            protocol = str(body.get("protocol", "http")).strip().lower()
            syn_flag = bool(body.get("syn_flag", False))
            src_key = str(body.get("src_key", "lab-client"))
            if not payload:
                self._json(400, {"error": "Missing required 'payload' field."})
                return
            result = run_evasion_test(payload, technique, protocol=protocol, src_key=src_key, syn_flag=syn_flag)
            self._json(200, result)

        elif path == "/api/rules/add":
            engine = get_engine()
            msg = str(body.get("msg", "")).strip()
            content = body.get("content", [])
            if isinstance(content, str):
                content = [c.strip() for c in content.split(",") if c.strip()]
            protocol = str(body.get("protocol", "any")).strip().lower()
            severity = str(body.get("severity", "medium")).strip().lower()
            if not msg or not content:
                self._json(400, {"error": "'msg' and at least one 'content' token are required."})
                return
            new_rule = engine.add_rule(msg=msg, content=content, protocol=protocol, severity=severity)
            self._json(200, {"status": "created", "rule": new_rule})

        elif path == "/api/rules/delete":
            engine = get_engine()
            sid = body.get("sid")
            if sid is None:
                self._json(400, {"error": "Missing required 'sid' field."})
                return
            ok = engine.delete_rule(int(sid))
            if ok:
                self._json(200, {"status": "deleted", "sid": int(sid)})
            else:
                self._json(404, {"error": f"No custom rule with sid {sid} (built-in rules cannot be deleted)."})

        else:
            self.send_error(404, "Not found")

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8090)
    args = parser.parse_args()
    server = ThreadingHTTPServer(("0.0.0.0", args.port), Handler)
    print(f"IDS/IPS Evasion & Snort Signature Detection Lab running at http://localhost:{args.port}/")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
