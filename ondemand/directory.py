import argparse
import hashlib
import ipaddress
import json
import os
import re
import ssl
import signal
import sys
import threading
import time
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "agent2"))

import policy  # noqa: E402
import sign_policy  # noqa: E402
import tokenmap  # noqa: E402

PATH_REGISTER = "/v1/vpn/directory/register"
PATH_PEER = "/v1/vpn/directory/peer/"
PATH_WHOIS = "/v1/vpn/directory/whois/"
MAX_BODY = 4096
BEARER = "Bearer "
NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
PORT = 8451
FRESH_S = 93600
STATE_MODE = 0o600
QUEUE = 1024
HANDSHAKE_S = 10
SAVE_S = 5
VERIFIED_MAX = 200000
VERIFIED = OrderedDict()
VERIFIED_LOCK = threading.Lock()
VALID_S = 60
TLS_FLOOR = ssl.TLSVersion.TLSv1_2
DATE_ISO = "%Y-%m-%dT%H:%M:%SZ"
TENANT_LABEL = 1
TENANT_FILE = "tenant.json"
ENDPOINT_FILE = "endpoint-%s.json"
OK = 200
BAD_REQUEST = 400
UNAUTHORIZED = 401
FORBIDDEN = 403
NOT_FOUND = 404
CONFLICT = 409
TOO_LARGE = 413


def tenant_of(ident):
    labels = ident.split(".")
    return labels[TENANT_LABEL] if len(labels) > TENANT_LABEL else ""


class PolicyDenied(Exception):
    pass


def load_signed(path, pubkey, required):
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except FileNotFoundError:
        if required:
            raise PolicyDenied("policy file missing")
        return None
    except OSError:
        raise PolicyDenied("policy file unreadable")
    key = (pubkey, hashlib.sha256(raw).digest())
    with VERIFIED_LOCK:
        obj = VERIFIED.get(key)
        if obj is not None:
            VERIFIED.move_to_end(key)
            return obj
    try:
        obj = json.loads(raw)
    except ValueError:
        raise PolicyDenied("policy file unreadable")
    if not isinstance(obj, dict) or not policy.verify_signature(obj, pubkey):
        raise PolicyDenied("policy file has a bad signature")
    with VERIFIED_LOCK:
        VERIFIED[key] = obj
        if len(VERIFIED) > VERIFIED_MAX:
            VERIFIED.popitem(last=False)
    return obj


def endpoint_refuses(obj, other):
    rules = policy.parse_endpoint(obj)
    if any(line.split()[-1] == other for line in rules["rules"]):
        return True
    return bool(rules["allow_only"]) and other not in rules["allow_only"]


def check_policy(policy_dir, pubkey, a, b, now):
    try:
        tenant = load_signed(os.path.join(policy_dir, TENANT_FILE), pubkey, True)
        denied = policy.parse_tenant(tenant, now)
        if a in denied or b in denied:
            raise PolicyDenied("denied by tenant policy")
        for me, other in ((a, b), (b, a)):
            obj = load_signed(os.path.join(policy_dir, ENDPOINT_FILE % me), pubkey, False)
            if obj is not None and endpoint_refuses(obj, other):
                raise PolicyDenied("denied by endpoint policy")
    except policy.PolicyError:
        raise PolicyDenied("policy file is invalid")


class Directory:
    def __init__(self, tokens, sign_key, clock=time.time, fresh_s=FRESH_S, valid_s=VALID_S, log=None,
                 policy_dir=None, pubkey=None, state_file=None, save_s=0):
        self.state_file = state_file
        self.save_s = save_s
        self.dirty = False
        self.tokenmap = tokenmap.TokenMap(tokens)
        self.policy_dir = policy_dir
        self.pubkey = pubkey
        self.tokens = tokens
        self.sign_key = sign_key
        self.clock = clock
        self.fresh_s = fresh_s
        self.valid_s = valid_s
        self.log = log or (lambda rec: None)
        self.seen = self.restore()

    def restore(self):
        if not self.state_file or not os.path.exists(self.state_file):
            return {}
        with open(self.state_file) as f:
            seen = json.load(f)
        self.log({"event": "restored", "count": len(seen)})
        return seen

    def save(self):
        if not self.state_file:
            return
        if self.save_s:
            self.dirty = True
            return
        self.write()

    def write(self):
        tmp = self.state_file + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, STATE_MODE)
        with os.fdopen(fd, "w") as f:
            json.dump(dict(self.seen), f)
        os.replace(tmp, self.state_file)

    def flush(self):
        if self.dirty:
            self.dirty = False
            self.write()

    def saver(self, sleep=time.sleep):
        while True:
            sleep(self.save_s)
            self.flush()

    def identity_for(self, auth):
        if not auth.startswith(BEARER):
            return None
        return self.tokenmap.get(auth[len(BEARER):])

    def register(self, ident, body, source):
        try:
            addr = str(ipaddress.ip_address(json.loads(body)["addr"]))
        except (ValueError, KeyError, TypeError):
            return BAD_REQUEST, {"error": "bad address"}
        self.seen[ident] = {"addr": addr, "at": self.clock(), "source": source}
        self.save()
        self.log({"event": "registered", "id": ident, "addr": addr, "source": source})
        return OK, {"fresh_s": self.fresh_s}

    def lookup(self, ident, peer):
        if not NAME_RE.match(peer):
            return BAD_REQUEST, {"error": "bad name"}
        if tenant_of(ident) != tenant_of(peer):
            self.log({"event": "refused", "id": ident, "peer": peer, "why": "other tenant"})
            return FORBIDDEN, {"error": "other tenant"}
        now = self.clock()
        if self.policy_dir:
            try:
                check_policy(self.policy_dir, self.pubkey, ident, peer, now)
            except PolicyDenied as e:
                self.log({"event": "refused", "id": ident, "peer": peer, "why": str(e)})
                return FORBIDDEN, {"error": "not allowed: %s" % e}
        entry = self.seen.get(peer)
        if entry is None or now - entry["at"] > self.fresh_s:
            self.log({"event": "unknown", "id": ident, "peer": peer})
            return NOT_FOUND, {"error": "peer not found"}
        answer = {"peer": peer, "addr": entry["addr"], "seen": entry["source"], "for": ident, "issued": int(now), "expires": int(now) + self.valid_s}
        self.log({"event": "answered", "id": ident, "peer": peer, "addr": entry["addr"]})
        return OK, sign_policy.sign(answer, self.sign_key)

    def whois(self, ident, text):
        try:
            addr = str(ipaddress.ip_address(text))
        except ValueError:
            return BAD_REQUEST, {"error": "bad address"}
        now = self.clock()
        hits = [name for name, entry in self.seen.items()
                if name != ident and now - entry["at"] <= self.fresh_s and addr in (entry["addr"], entry["source"])
                and tenant_of(name) == tenant_of(ident)]
        if not hits:
            self.log({"event": "unknown_address", "id": ident, "addr": addr})
            return NOT_FOUND, {"error": "address not found"}
        if len(hits) > 1:
            self.log({"event": "ambiguous_address", "id": ident, "addr": addr, "count": len(hits)})
            return CONFLICT, {"error": "address is ambiguous"}
        return self.lookup(ident, hits[0])

    def handle(self, method, path, auth, body, source):
        ident = self.identity_for(auth)
        if ident is None:
            self.log({"event": "refused", "why": "bad token"})
            return UNAUTHORIZED, {"error": "bad token"}
        if method == "POST" and path == PATH_REGISTER:
            return self.register(ident, body, source)
        if method == "GET" and path.startswith(PATH_PEER):
            return self.lookup(ident, path[len(PATH_PEER):])
        if method == "GET" and path.startswith(PATH_WHOIS):
            return self.whois(ident, path[len(PATH_WHOIS):])
        return NOT_FOUND, {"error": "not found"}


class Server(ThreadingHTTPServer):
    request_queue_size = QUEUE
    tls = None

    def get_request(self):
        conn, addr = self.socket.accept()
        return self.tls.wrap_socket(conn, server_side=True, do_handshake_on_connect=False), addr

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], OSError):
            super().handle_error(request, client_address)


def make_handler(directory):
    class H(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(HANDSHAKE_S)
            self.request.do_handshake()
            self.request.settimeout(None)
            super().setup()

        def log_message(self, *a):
            pass

        def reply(self, code, obj):
            out = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def serve(self, method):
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                return self.reply(TOO_LARGE, {"error": "too large"})
            code, obj = directory.handle(method, self.path, self.headers.get("Authorization", ""),
                                         self.rfile.read(n), self.client_address[0])
            self.reply(code, obj)

        def do_GET(self):
            self.serve("GET")

        def do_POST(self):
            self.serve("POST")

    return H


def log_line(rec):
    print(json.dumps({"ts": time.strftime(DATE_ISO, time.gmtime()), **rec}, separators=(",", ":")), flush=True)


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--dir", required=True)
    a.add_argument("--sign-key", required=True)
    a.add_argument("--bind", default="0.0.0.0")
    a.add_argument("--port", type=int, default=PORT)
    a.add_argument("--tls-cert", required=True)
    a.add_argument("--tls-key", required=True)
    a.add_argument("--policy-dir")
    a.add_argument("--policy-pubkey")
    a.add_argument("--state-file")
    a.add_argument("--save-s", type=int, default=SAVE_S)
    o = a.parse_args()
    if bool(o.policy_dir) != bool(o.policy_pubkey):
        a.error("--policy-dir and --policy-pubkey go together")
    d = Directory(os.path.join(o.dir, "tokens.json"), o.sign_key, log=log_line,
                  policy_dir=o.policy_dir, pubkey=o.policy_pubkey, state_file=o.state_file, save_s=o.save_s)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = TLS_FLOOR
    ctx.load_cert_chain(o.tls_cert, o.tls_key)
    srv = Server((o.bind, o.port), make_handler(d))
    srv.tls = ctx
    if o.save_s and o.state_file:
        threading.Thread(target=d.saver, daemon=True).start()
        signal.signal(signal.SIGTERM, lambda *_: (d.flush(), os._exit(0)))
    log_line({"event": "listening", "port": o.port, "fresh_s": FRESH_S, "valid_s": VALID_S})
    srv.serve_forever()


if __name__ == "__main__":
    sys.exit(main())
