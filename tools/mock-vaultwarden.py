#!/usr/bin/env python3
"""Throwaway mock Bitwarden/Vaultwarden API for sigil provider phone tests.

TEST ONLY. One fixed test account, in-memory ciphers, no TLS.
Run on laptop, then: adb reverse tcp:18080 tcp:18080
Provider settings: server http://localhost:18080, email test@sigil.local,
password test-password-123, localhost HTTP test toggle ON.
Never use with a real vault or real credentials.
"""
import json
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer

EMAIL = "test@sigil.local"
# masterPasswordHash for the test password, PBKDF2 100k (fixture-generated)
AUTH_HASH = "EcNivrbpLYkQFh0OCx4reYOyYEG1vwHuugDddqcFCUQ="
WRAPPED_USER_KEY = (
    "2.nlKMnoJ04J1+gjW7bFB7cA==|"
    "q4O4FUrMaPbmAQRLfZX7VuC4PNCjqwoqfC6Jyl0ZThW5l3BJwE07FLHiHSfeNSsUy87wo/"
    "qW0WkU2W2RZGJo6RbyK6G0VTfy6wH10Wb25FE=|"
    "nIi9pOVHuQfO0xrgKSMb1IdJOMa0cI/dAk91iPkG77A="
)
USER_ID = "11111111-2222-3333-4444-555555555555"
ACCESS_TOKEN = "mock-access-token"

ciphers = []


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print(self.command, self.path)

    def send_json(self, status, obj):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        return self.rfile.read(length).decode() if length else ""

    def authorized(self):
        return self.headers.get("Authorization") == "Bearer " + ACCESS_TOKEN

    def do_POST(self):
        path = self.path
        if path in ("/identity/accounts/prelogin/password",
                    "/identity/accounts/prelogin"):
            self.send_json(200, {
                "kdfSettings": {"kdfType": "PBKDF2_SHA256", "iterations": 100000},
                "kdf": 0, "kdfIterations": 100000, "salt": None,
            })
        elif path == "/identity/connect/token":
            form = urllib.parse.parse_qs(self.read_body())
            grant = form.get("grant_type", [""])[0]
            if grant == "refresh_token":
                self.send_json(200, {"access_token": ACCESS_TOKEN,
                                     "refresh_token": "mock-refresh-token"})
                return
            if (form.get("username", [""])[0] != EMAIL
                    or form.get("password", [""])[0] != AUTH_HASH):
                self.send_json(400, {"error": "invalid_grant",
                                     "error_description": "Username or password is incorrect."})
                return
            self.send_json(200, {
                "access_token": ACCESS_TOKEN,
                "refresh_token": "mock-refresh-token",
                "Key": WRAPPED_USER_KEY,
                "Kdf": 0, "KdfIterations": 100000,
            })
        elif path == "/api/ciphers":
            if not self.authorized():
                self.send_json(401, {"message": "unauthorized"})
                return
            cipher = json.loads(self.read_body())
            cipher["id"] = str(uuid.uuid4())
            cipher["revisionDate"] = "2026-12-21T00:00:00Z"
            ciphers.append(cipher)
            print("cipher created", cipher["id"], "total", len(ciphers))
            self.send_json(200, cipher)
        else:
            self.send_json(404, {"message": "not found: " + path})

    def do_PUT(self):
        if self.path.startswith("/api/ciphers/"):
            if not self.authorized():
                self.send_json(401, {"message": "unauthorized"})
                return
            cipher_id = self.path.rsplit("/", 1)[-1]
            updated = json.loads(self.read_body())
            for i, c in enumerate(ciphers):
                if c["id"] == cipher_id:
                    updated["id"] = cipher_id
                    updated["revisionDate"] = "2026-12-21T00:01:00Z"
                    ciphers[i] = updated
                    self.send_json(200, updated)
                    return
            self.send_json(404, {"message": "cipher not found"})
        else:
            self.send_json(404, {"message": "not found: " + self.path})

    def do_GET(self):
        if self.path == "/api/sync":
            if not self.authorized():
                self.send_json(401, {"message": "unauthorized"})
                return
            self.send_json(200, {
                "profile": {"id": USER_ID, "key": WRAPPED_USER_KEY},
                "ciphers": ciphers,
                "folders": [], "collections": [],
            })
        else:
            self.send_json(404, {"message": "not found: " + self.path})


if __name__ == "__main__":
    print("mock vaultwarden on http://127.0.0.1:18080 (TEST ONLY)")
    HTTPServer(("127.0.0.1", 18080), Handler).serve_forever()
