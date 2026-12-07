import argparse
import json
import os
import re
import ssl
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PATH_TENANT = "/v1/vpn/policy/tenant"
PATH_ENDPOINT = "/v1/vpn/policy/endpoint"
PATH_EVENTS = "/v1/vpn/events"
PATH_STATUS = "/v1/vpn/policy/status"
STATUS_FILE = "status-%s.json"
VERSION_FIELDS = ("tenant_version", "endpoint_version")
TENANT_FILE = "tenant.json"
ENDPOINT_FILE = "endpoint-%s.json"
BEARER = "Bearer "
NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
MAX_BODY = 16384
PORT = 8444
TLS_FLOOR = ssl.TLSVersion.TLSv1_2
DATE_ISO = "%Y-%m-%dT%H:%M:%SZ"
JSON_TYPE = "application/json"
OK = 200
ACCEPTED = 202
NOT_MODIFIED = 304
BAD_REQUEST = 400
UNAUTHORIZED = 401
NOT_FOUND = 404
TOO_LARGE = 413


def reply(code, obj=None):
    body = b"" if obj is None else json.dumps(obj).encode()
    return code, {"Content-Type": JSON_TYPE}, body


class Epm:
    def __init__(self, tokens, policy_dir, events, clock=time.time, log=None):
        self.tokens = tokens
        self.dir = policy_dir
        self.events = events
        self.clock = clock
        self.log = log or (lambda rec: None)

    def identity_for(self, auth):
        if not auth.startswith(BEARER):
            return None
        with open(self.tokens) as f:
            return json.load(f).get(auth[len(BEARER):])

    def serve_file(self, name, etag):
        path = os.path.join(self.dir, name)
        try:
            with open(path, "rb") as f:
                raw = f.read()
        except FileNotFoundError:
            return reply(NOT_FOUND, {"error": "no such policy"})
        version = json.loads(raw)["policy_version"]
        tag = '"%s"' % version
        headers = {"Content-Type": JSON_TYPE, "ETag": tag, "X-Policy-Version": str(version)}
        if etag == tag:
            return NOT_MODIFIED, headers, b""
        return OK, headers, raw

    def take_event(self, ident, body):
        try:
            event = json.loads(body)
            if not isinstance(event, dict):
                raise ValueError("not an object")
        except ValueError:
            return reply(BAD_REQUEST, {"error": "bad event"})
        rec = {"ts": time.strftime(DATE_ISO, time.gmtime(self.clock())), "from": ident, "event": event}
        with open(self.events, "a") as f:
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")
        return reply(ACCEPTED)

    def take_status(self, ident, body):
        try:
            status = json.loads(body)
            if not isinstance(status, dict) or not all(isinstance(status.get(k), int) for k in VERSION_FIELDS):
                raise ValueError("versions missing")
        except ValueError:
            return reply(BAD_REQUEST, {"error": "bad status"})
        rec = {"ts": time.strftime(DATE_ISO, time.gmtime(self.clock())), "id": ident, "status": status}
        path = os.path.join(self.dir, STATUS_FILE % ident)
        with open(path + ".tmp", "w") as f:
            json.dump(rec, f)
        os.replace(path + ".tmp", path)
        return reply(ACCEPTED)

    def handle(self, method, path, auth, etag="", body=b""):
        ident = self.identity_for(auth)
        if ident is None:
            self.log({"event": "refused", "why": "bad token", "path": path})
            return reply(UNAUTHORIZED, {"error": "bad token"})
        if not NAME_RE.match(ident):
            return reply(BAD_REQUEST, {"error": "bad identity"})
        if method == "GET" and path == PATH_TENANT:
            code, headers, out = self.serve_file(TENANT_FILE, etag)
        elif method == "GET" and path == PATH_ENDPOINT:
            code, headers, out = self.serve_file(ENDPOINT_FILE % ident, etag)
        elif method == "POST" and path == PATH_EVENTS:
            code, headers, out = self.take_event(ident, body)
        elif method == "POST" and path == PATH_STATUS:
            code, headers, out = self.take_status(ident, body)
        else:
            return reply(NOT_FOUND, {"error": "not found"})
        self.log({"event": "served", "id": ident, "path": path, "code": code})
        return code, headers, out


def make_handler(epm):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def answer(self, method):
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                code, headers, out = reply(TOO_LARGE, {"error": "too large"})
            else:
                code, headers, out = epm.handle(method, self.path, self.headers.get("Authorization", ""),
                                                self.headers.get("If-None-Match", ""), self.rfile.read(n))
            self.send_response(code)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def do_GET(self):
            self.answer("GET")

        def do_POST(self):
            self.answer("POST")

    return H


def log_line(rec):
    print(json.dumps({"ts": time.strftime(DATE_ISO, time.gmtime()), **rec}, separators=(",", ":")), flush=True)


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--tokens", required=True)
    a.add_argument("--policy-dir", required=True)
    a.add_argument("--events", required=True)
    a.add_argument("--bind", default="0.0.0.0")
    a.add_argument("--port", type=int, default=PORT)
    a.add_argument("--tls-cert", required=True)
    a.add_argument("--tls-key", required=True)
    o = a.parse_args()
    epm = Epm(o.tokens, o.policy_dir, o.events, log=log_line)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = TLS_FLOOR
    ctx.load_cert_chain(o.tls_cert, o.tls_key)
    srv = ThreadingHTTPServer((o.bind, o.port), make_handler(epm))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    log_line({"event": "listening", "port": o.port})
    srv.serve_forever()


if __name__ == "__main__":
    sys.exit(main())
