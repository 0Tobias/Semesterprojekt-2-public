#!/usr/bin/env python3
import hashlib
import hmac
import json
import os
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer

SECRET = os.environ.get("WEBHOOK_SECRET", "").encode()
DEPLOY_SCRIPT = os.path.join(os.path.dirname(__file__), "deploy.sh")


def verify_signature(body: bytes, sig_header: str) -> bool:
    if not SECRET:
        raise RuntimeError("WEBHOOK_SECRET er ikke sat — afvis alle requests")
    expected = "sha256=" + hmac.new(SECRET, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig_header)


class WebhookHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/deploy":
            self.send_response(404)
            self.end_headers()
            return

        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)

        sig = self.headers.get("X-Hub-Signature-256", "")
        try:
            if not verify_signature(body, sig):
                self.send_response(403)
                self.end_headers()
                self.wfile.write(b"Invalid signature")
                return
        except RuntimeError:
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b"Server misconfigured")
            return

        try:
            payload = json.loads(body)
        except json.JSONDecodeError:
            self.send_response(400)
            self.end_headers()
            return

        if payload.get("ref") != "refs/heads/main":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"Ignored (not main branch)")
            return

        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"Deploy started")

        subprocess.Popen(["bash", DEPLOY_SCRIPT])

    def log_message(self, fmt, *args):
        print(fmt % args)


if __name__ == "__main__":
    port = int(os.environ.get("WEBHOOK_PORT", 9000))
    print(f"Webhook lytter på port {port} ...")
    HTTPServer(("0.0.0.0", port), WebhookHandler).serve_forever()
