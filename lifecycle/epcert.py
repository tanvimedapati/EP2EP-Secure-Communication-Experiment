import argparse
import hashlib
import json
import os
import random
import shlex
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "agent2"))

import backoff  # noqa: E402
import der  # noqa: E402

PKI = "pki"
KEY_BITS = "384"
DN_BASE = "C=IN, O=1DOME Lab, CN="
REQ_TIMEOUT_S = 20
CMD_TIMEOUT_S = 20
CHECK_S = 5
RENEW_FRACTION = 0.667
LOAD_CMD = "swanctl --load-creds --clear"
DATE_ISO = "%Y-%m-%dT%H:%M:%SZ"
KEY_MODE = 0o600
CERT_MODE = 0o644


def now_iso():
    return time.strftime(DATE_ISO, time.gmtime())


def say(event, **kw):
    print(json.dumps({"ts": now_iso(), "event": event, **kw}, separators=(",", ":")), flush=True)


def due(now, not_before, not_after, fraction=RENEW_FRACTION):
    return now >= not_before + fraction * (not_after - not_before)


def run(cmd, data=None):
    p = subprocess.run(cmd, input=data, capture_output=True, timeout=CMD_TIMEOUT_S)
    if p.returncode:
        tail = p.stderr.decode(errors="replace").strip().splitlines()
        raise RuntimeError(tail[-1] if tail else "command failed")
    return p.stdout


def write(path, data, mode):
    tmp = path + ".new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def make_key(path):
    if os.path.exists(path):
        return False
    write(path, run([PKI, "--gen", "--type", "ecdsa", "--size", KEY_BITS, "--outform", "pem"]), KEY_MODE)
    return True


def make_csr(ident, key):
    return run([PKI, "--req", "--type", "ecdsa", "--in", key, "--dn", DN_BASE + ident, "--san", ident, "--outform", "pem"])


def post(url, token, csr_pem, ca_file):
    ctx = ssl.create_default_context(cafile=ca_file)
    req = urllib.request.Request(url, json.dumps({"csr_pem": csr_pem.decode()}).encode(),
                                 {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=REQ_TIMEOUT_S, context=ctx) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def load_cert(path):
    with open(path) as f:
        return der.info(der.from_pem(f.read()))


def finger(pem):
    return hashlib.sha256(der.from_pem(pem)).hexdigest()[:16]


class Endpoint:
    def __init__(self, ident, url, token, ca_file, key, cert, load_cmd=LOAD_CMD, transport=post):
        self.ident = ident
        self.url = url
        self.token = token
        self.ca_file = ca_file
        self.key = key
        self.cert = cert
        self.load_cmd = load_cmd
        self.transport = transport

    def current(self):
        try:
            return load_cert(self.cert)
        except (FileNotFoundError, ValueError):
            return None

    def needs(self, now):
        c = self.current()
        return c is None or due(now, c["not_before_ts"], c["not_after_ts"])

    def renew(self):
        if make_key(self.key):
            say("key_made", id=self.ident)
        say("cert_requested", id=self.ident)
        try:
            code, body = self.transport(self.url, self.token, make_csr(self.ident, self.key), self.ca_file)
        except (urllib.error.URLError, OSError) as e:
            say("signer_unreachable", id=self.ident, error=str(getattr(e, "reason", e)))
            return False
        if code != 200:
            say("cert_refused", id=self.ident, code=code, error=body.get("error"))
            return False
        write(self.cert, body["vpn_certificate"].encode(), CERT_MODE)
        run(shlex.split(self.load_cmd))
        say("cert_installed", id=self.ident, not_after=body["not_after"], fingerprint=finger(body["vpn_certificate"]))
        return True

    def loop(self, stop=lambda: False, sleep=time.sleep, clock=time.time, rand=random.random):
        failures = 0
        while not stop():
            if self.needs(clock()):
                if self.renew():
                    failures = 0
                    sleep(CHECK_S)
                else:
                    failures += 1
                    sleep(backoff.wait_s(failures, rand))
            else:
                sleep(CHECK_S)


def main():
    a = argparse.ArgumentParser()
    a.add_argument("mode", choices=["once", "loop"])
    a.add_argument("--id", required=True)
    a.add_argument("--url", required=True)
    a.add_argument("--token-file", default="/etc/onedome/enrol.token")
    a.add_argument("--ca", default="/etc/swanctl/x509ca/vpn-ca.crt")
    a.add_argument("--key", required=True)
    a.add_argument("--cert", required=True)
    a.add_argument("--load-cmd", default=LOAD_CMD)
    o = a.parse_args()
    with open(o.token_file) as f:
        token = f.read().strip()
    ep = Endpoint(o.id, o.url, token, o.ca, o.key, o.cert, o.load_cmd)
    if o.mode == "once":
        return 0 if ep.renew() else 1
    ep.loop()


if __name__ == "__main__":
    sys.exit(main())
