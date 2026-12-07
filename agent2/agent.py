import calendar
import argparse
import sys
import json
import os
import ssl
import subprocess
import time
import urllib.error
import urllib.request

import plan
import policy
import vici_min

TIMEOUT_S = 10
NOT_MODIFIED = 304
NOT_FOUND = 404
BEARER = "Bearer "
PATH_TENANT = "/v1/vpn/policy/tenant"
PATH_ENDPOINT = "/v1/vpn/policy/endpoint"
TMP_SUFFIX = ".tmp"
ENDDATE_FMT = "notAfter=%b %d %H:%M:%S %Y GMT"
POLL_ERRORS = (policy.PolicyError, urllib.error.URLError, OSError, ValueError, KeyError)
POLL_S = 60
DUPLICATE_GRACE_S = 5
PATH_STATUS = "/v1/vpn/policy/status"
PATH_EVENTS = "/v1/vpn/events"
JSON_TYPE = "application/json"
DATE_ISO = "%Y-%m-%dT%H:%M:%SZ"
DEFAULT_DIR = "/etc/onedome"

def fetch(url, token, ca_file, etag=""):
    req = urllib.request.Request(url, headers={"Authorization": BEARER + token})
    if etag:
        req.add_header("If-None-Match", etag)
    ctx = ssl.create_default_context(cafile=ca_file) if url.startswith("https") else None
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_S, context=ctx) as r:
            return r.status, r.headers.get("ETag", ""), json.loads(r.read())
    except urllib.error.HTTPError as e:
        if e.code in (NOT_MODIFIED, NOT_FOUND):
            return e.code, "", None
        raise


def new_state():
    return {"tenant_version": 0, "endpoint_version": 0, "tenant_etag": "", "endpoint_etag": "",
            "tenant": None, "endpoint": None, "files": None, "local": None}


def write_files(directory, files):
    for name, text in files.items():
        path = os.path.join(directory, name)
        with open(path + TMP_SUFFIX, "w") as f:
            f.write(text)
        os.replace(path + TMP_SUFFIX, path)


def poll_once(cfg, state, now):
    try:
        tcode, tetag, tobj = fetch(cfg["base"] + PATH_TENANT, cfg["token"], cfg["ca"], state["tenant_etag"])
        if tcode == NOT_FOUND:
            raise policy.PolicyError("tenant file missing")
        if tcode == NOT_MODIFIED:
            tetag, tobj = state["tenant_etag"], state["tenant"]
        ecode, eetag, eobj = fetch(cfg["base"] + PATH_ENDPOINT, cfg["token"], cfg["ca"], state["endpoint_etag"])
        if ecode == NOT_MODIFIED:
            eetag, eobj = state["endpoint_etag"], state["endpoint"]
        versions = {"tenant_version": state["tenant_version"], "endpoint_version": state["endpoint_version"]}
        local, versions = policy.apply_policy(tobj, eobj, cfg["pubkey"], versions, now)
        files = policy.render_files(local)
        if files != state["files"]:
            write_files(cfg["dir"], files)
    except POLL_ERRORS as e:
        return state, False, str(e)
    new = {**versions, "tenant_etag": tetag, "endpoint_etag": eetag, "tenant": tobj, "endpoint": eobj,
           "files": files, "local": local}
    return new, files != state["files"], None


def own_not_after(cert_path):
    out = subprocess.run(["openssl", "x509", "-in", cert_path, "-noout", "-enddate"],
                         capture_output=True, check=True).stdout.decode().strip()
    return calendar.timegm(time.strptime(out, ENDDATE_FMT))


def cycle(cfg, state, now):
    state, changed, err = poll_once(cfg, state, now)
    errors = [err] if err else []
    closed = []
    if state["local"] is None:
        return state, closed, errors
    try:
        not_after = own_not_after(cfg["cert"])
    except (subprocess.CalledProcessError, ValueError, OSError) as e:
        not_after = None
        errors.append("own certificate: %s" % e)
    try:
        with vici_min.Client(cfg["vici"]) as c:
            grace = cfg.get("grace_s", DUPLICATE_GRACE_S)
            for _, uid, why in plan.plan(vici_min.sessions(c), cfg["local_id"], state["local"], now, not_after, grace):
                vici_min.terminate(c, uid)
                closed.append((uid, why))
    except (vici_min.ViciError, OSError) as e:
        errors.append("strongSwan: %s" % e)
    return state, closed, errors
def post(cfg, path, obj):
    url = cfg["base"] + path
    req = urllib.request.Request(url, data=json.dumps(obj).encode(), method="POST",
                                 headers={"Authorization": BEARER + cfg["token"], "Content-Type": JSON_TYPE})
    ctx = ssl.create_default_context(cafile=cfg["ca"]) if url.startswith("https") else None
    with urllib.request.urlopen(req, timeout=TIMEOUT_S, context=ctx):
        pass


def report(cfg, state, closed, errors):
    status = {"tenant_version": state["tenant_version"], "endpoint_version": state["endpoint_version"]}
    if errors:
        status["errors"] = errors
    try:
        post(cfg, PATH_STATUS, status)
        for uid, why in closed:
            post(cfg, PATH_EVENTS, {"type": "tunnel_closed", "unique_id": uid, "reason": why})
    except POLL_ERRORS as e:
        return str(e)
    return None


def log(rec):
    print(json.dumps({"ts": time.strftime(DATE_ISO, time.gmtime()), **rec}, separators=(",", ":")), flush=True)


def wait_s(poll_s, fails):
    return poll_s if not fails else min(poll_s, policy.backoff(fails - 1))


def run(cfg, sleep=time.sleep, clock=time.time, stop=lambda: False, out=log):
    state = new_state()
    fails = 0
    while not stop():
        try:
            state, closed, errors = cycle(cfg, state, clock())
        except Exception as e:
            closed, errors = [], ["unexpected: %r" % e]
        problem = report(cfg, state, closed, errors)
        if problem:
            errors = errors + ["report: " + problem]
        for uid, why in closed:
            out({"event": "closed", "unique_id": uid, "reason": why})
        for e in errors:
            out({"event": "error", "error": e})
        out({"event": "cycle", "tenant_version": state["tenant_version"],
             "endpoint_version": state["endpoint_version"], "closed": len(closed), "errors": len(errors)})
        fails = fails + 1 if errors else 0
        sleep(wait_s(cfg["poll_s"], fails))


def main(argv=None):
    a = argparse.ArgumentParser()
    a.add_argument("--base", required=True)
    a.add_argument("--token-file", required=True)
    a.add_argument("--ca", default="")
    a.add_argument("--pubkey", required=True)
    a.add_argument("--dir", default=DEFAULT_DIR)
    a.add_argument("--local-id", required=True)
    a.add_argument("--cert", required=True)
    a.add_argument("--vici", default=vici_min.VICI_SOCKET)
    a.add_argument("--poll-s", type=int, default=POLL_S)
    a.add_argument("--grace-s", type=int, default=DUPLICATE_GRACE_S)
    o = a.parse_args(argv)
    with open(o.token_file) as f:
        token = f.read().strip()
    run({"base": o.base, "token": token, "ca": o.ca, "pubkey": o.pubkey, "dir": o.dir,
         "local_id": o.local_id, "cert": o.cert, "vici": o.vici, "poll_s": o.poll_s, "grace_s": o.grace_s})


if __name__ == "__main__":
    sys.exit(main())
