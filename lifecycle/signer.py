import argparse
import json
import os
import re
import ssl
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "agent2"))

import tokenmap  # noqa: E402

PATH = "/v1/vpn/cert"
MAX_BODY = 16384
BACKDATE_S = 30
CMD_TIMEOUT_S = 20
DATE_IN = "%Y-%m-%d %H:%M:%S"
DATE_ISO = "%Y-%m-%dT%H:%M:%SZ"
BEARER = "Bearer "
NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
PORT = 8443
QUEUE = 1024
HANDSHAKE_S = 10
LIFETIME_S = 360
TLS_FLOOR = ssl.TLSVersion.TLSv1_2


def utc(t, fmt):
    return time.strftime(fmt, time.gmtime(t))


def run(cmd, data=None):
    p = subprocess.run(cmd, input=data, capture_output=True, timeout=CMD_TIMEOUT_S)
    if p.returncode:
        tail = p.stderr.decode(errors="replace").strip().splitlines()
        raise ValueError(tail[-1] if tail else "command failed")
    return p.stdout


def read_lines(path):
    try:
        with open(path) as f:
            return {x.strip() for x in f if x.strip()}
    except FileNotFoundError:
        return set()


class Signer:
    def __init__(self, ca_cert, ca_key, tokens, deny, lifetime_s=LIFETIME_S, clock=time.time, log=None):
        self.ca_cert = ca_cert
        self.ca_key = ca_key
        self.tokens = tokens
        self.tokenmap = tokenmap.TokenMap(tokens)
        self.deny = deny
        self.lifetime_s = lifetime_s
        self.clock = clock
        self.log = log or (lambda rec: None)

    def identity_for(self, auth):
        if not auth.startswith(BEARER):
            return None
        return self.tokenmap.get(auth[len(BEARER):])

    def csr_name(self, csr_pem):
        out = run(["openssl", "req", "-verify", "-noout", "-subject", "-nameopt", "RFC2253"], csr_pem).decode()
        for part in out.strip().split("=", 1)[1].split(","):
            key, _, val = part.partition("=")
            if key == "CN":
                return val
        raise ValueError("no CN in the request")

    def issue(self, csr_pem, ident):
        now = self.clock()
        start, end = now - BACKDATE_S, now + self.lifetime_s
        pem = run(["pki", "--issue", "--cacert", self.ca_cert, "--cakey", self.ca_key, "--type", "pkcs10",
                   "--not-before", utc(start, DATE_IN), "--not-after", utc(end, DATE_IN),
                   "--dateform", DATE_IN, "--flag", "serverAuth", "--flag", "clientAuth", "--outform", "pem"], csr_pem)
        return pem.decode(), end

    def handle(self, path, auth, body):
        if path != PATH:
            return 404, {"error": "not found"}
        ident = self.identity_for(auth)
        if ident is None:
            self.log({"event": "refused", "why": "bad token"})
            return 401, {"error": "bad token"}
        if ident in read_lines(self.deny):
            self.log({"event": "refused", "id": ident, "why": "denied"})
            return 403, {"error": "denied"}
        try:
            csr = json.loads(body)["csr_pem"]
            if not isinstance(csr, str) or not NAME_RE.match(ident):
                raise ValueError("bad request")
            name = self.csr_name(csr.encode())
            if name != ident:
                raise ValueError("request name %s is not %s" % (name, ident))
            cert, end = self.issue(csr.encode(), ident)
        except (ValueError, KeyError, TypeError) as e:
            self.log({"event": "refused", "id": ident, "why": str(e)})
            return 400, {"error": str(e)}
        with open(self.ca_cert) as f:
            chain = f.read()
        self.log({"event": "issued", "id": ident, "not_after": utc(end, DATE_ISO)})
        return 200, {"vpn_certificate": cert, "vpn_ca_chain": chain, "not_after": utc(end, DATE_ISO)}


class Server(ThreadingHTTPServer):
    request_queue_size = QUEUE
    tls = None

    def get_request(self):
        conn, addr = self.socket.accept()
        return self.tls.wrap_socket(conn, server_side=True, do_handshake_on_connect=False), addr

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], OSError):
            super().handle_error(request, client_address)


def make_handler(signer):
    class H(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(HANDSHAKE_S)
            self.request.do_handshake()
            self.request.settimeout(None)
            super().setup()

        def log_message(self, *a):
            pass

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                code, obj = 413, {"error": "too large"}
            else:
                code, obj = signer.handle(self.path, self.headers.get("Authorization", ""), self.rfile.read(n))
            out = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    return H


def log_line(rec):
    print(json.dumps({"ts": utc(time.time(), DATE_ISO), **rec}, separators=(",", ":")), flush=True)


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--dir", required=True)
    a.add_argument("--bind", default="0.0.0.0")
    a.add_argument("--port", type=int, default=PORT)
    a.add_argument("--lifetime-s", type=int, default=LIFETIME_S)
    a.add_argument("--tls-cert", required=True)
    a.add_argument("--tls-key", required=True)
    o = a.parse_args()
    d = o.dir
    s = Signer(os.path.join(d, "ca.crt"), os.path.join(d, "ca.key"), os.path.join(d, "tokens.json"),
               os.path.join(d, "denied.txt"), o.lifetime_s, log=log_line)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = TLS_FLOOR
    ctx.load_cert_chain(o.tls_cert, o.tls_key)
    srv = Server((o.bind, o.port), make_handler(s))
    srv.tls = ctx
    log_line({"event": "listening", "port": o.port, "lifetime_s": o.lifetime_s})
    srv.serve_forever()


if __name__ == "__main__":
    sys.exit(main())
