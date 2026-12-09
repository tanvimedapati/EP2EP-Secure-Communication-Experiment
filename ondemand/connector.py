import argparse
import ipaddress
import json
import os
import random
import re
import ssl
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "agent2"))

import guard  # noqa: E402
import backoff  # noqa: E402
import policy  # noqa: E402
import vici_min  # noqa: E402

PATH_REGISTER = "/v1/vpn/directory/register"
PATH_PEER = "/v1/vpn/directory/peer/"
PATH_WHOIS = "/v1/vpn/directory/whois/"
PEER_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
BEARER = "Bearer "
JSON_TYPE = "application/json"
TIMEOUT_S = 10
REG_S = 21600
REG_SPREAD = 0.1
OK = 200
FORBIDDEN = 403
IKE_VERSION = "2"
AUTH = "pubkey"
MODE = "transport"
DPD_DELAY = "5m"
REAUTH_TIME = "4h"
PROPOSALS = "aes256gcm16-prfsha384-ecp384-ke1_mlkem768"
ESP_PROPOSALS = "aes256gcm16-ecp384-ke1_mlkem768"
CONN_PREFIX = "od-"
CHILD = "od"
UPDOWN_FILE = "updown.sh"
UPDOWN = os.path.join(HERE, UPDOWN_FILE)
YES = "yes"
DATE_ISO = "%Y-%m-%dT%H:%M:%SZ"
SAME_NET_BITS = 24
NET_ERRORS = (urllib.error.URLError, OSError, ValueError)


class PeerError(Exception):
    pass


class Denied(PeerError):
    pass


def call(base, path, token, ca, method, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method,
                                 headers={"Authorization": BEARER + token, "Content-Type": JSON_TYPE})
    ctx = ssl.create_default_context(cafile=ca)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_S, context=ctx) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def register(cfg, send=call):
    code, obj = send(cfg["base"], PATH_REGISTER, cfg["token"], cfg["ca"], "POST", {"addr": cfg["addr"]})
    if code != OK:
        raise PeerError("register refused: %s" % obj.get("error", code))


def ask(cfg, peer, send=call):
    code, obj = send(cfg["base"], PATH_PEER + peer, cfg["token"], cfg["ca"], "GET")
    if code == FORBIDDEN:
        raise Denied(obj.get("error", "status %s" % code))
    if code != OK:
        raise PeerError(obj.get("error", "status %s" % code))
    return obj


def check_answer(obj, pubkey, me, peer, now):
    if not policy.verify_signature(obj, pubkey):
        raise PeerError("answer is not signed by the Control Plane")
    if obj.get("peer") != peer or obj.get("for") != me:
        raise PeerError("answer is for someone else")
    if obj.get("expires", 0) <= now:
        raise PeerError("answer has expired")
    try:
        return str(ipaddress.ip_address(obj["addr"]))
    except (ValueError, KeyError):
        raise PeerError("answer has no valid address")


def whois(cfg, addr, send=call):
    code, obj = send(cfg["base"], PATH_WHOIS + addr, cfg["token"], cfg["ca"], "GET")
    if code != OK:
        raise PeerError(obj.get("error", "status %s" % code))
    return obj


def peer_of(obj, pubkey, me, addr, now):
    if not policy.verify_signature(obj, pubkey):
        raise PeerError("answer is not signed by the Control Plane")
    peer = obj.get("peer")
    if not isinstance(peer, str) or not PEER_RE.match(peer):
        raise PeerError("answer has no valid peer")
    check_answer(obj, pubkey, me, peer, now)
    if addr not in (obj.get("addr"), obj.get("seen")):
        raise PeerError("answer is for another address")
    return peer


def pick_addr(own, claimed, obj):
    try:
        seen = str(ipaddress.ip_address(obj["seen"]))
    except (ValueError, KeyError):
        return claimed
    local_net = ipaddress.ip_network("%s/%d" % (own, SAME_NET_BITS), strict=False)
    return claimed if ipaddress.ip_address(claimed) in local_net else seen


def selector(addr, proto):
    suffix = "[%s]" % proto if proto else ""
    return "%s/%d%s" % (addr, ipaddress.ip_address(addr).max_prefixlen, suffix)


def conn_name(me, peer):
    return "%s%s-%s" % (CONN_PREFIX, me, peer)


def conn_for(me, own, peer, peer_addr, proto, ca_pem, reauth=REAUTH_TIME, dpd=DPD_DELAY):
    return {conn_name(me, peer): {
        "version": IKE_VERSION,
        "dpd_delay": dpd,
        "reauth_time": reauth,
        "local_addrs": [own],
        "remote_addrs": [peer_addr],
        "proposals": [PROPOSALS],
        "local": {"auth": AUTH, "id": me},
        "remote": {"auth": AUTH, "id": peer, "cacerts": [ca_pem]},
        "children": {CHILD: {"mode": MODE, "updown": UPDOWN, "local_ts": [selector(own, proto)],
                             "remote_ts": [selector(peer_addr, proto)], "esp_proposals": [ESP_PROPOSALS]}},
    }}


def is_up(session, name):
    return any(vici_min.text(sa.get("state")) == vici_min.ESTABLISHED
               for msg in session.list_sas({"ike": name}) for sa in msg.values())


def protect_peer(cfg, addr, fw=guard):
    try:
        fw.ensure(cfg["proto"])
        fw.protect(addr)
    except guard.GuardError as e:
        raise PeerError("firewall: %s" % e)


def open_tunnel(cfg, peer, now, ask=ask, connect=vici_min.Client, fw=guard):
    obj = ask(cfg, peer)
    addr = pick_addr(cfg["addr"], check_answer(obj, cfg["pubkey"], cfg["id"], peer, now), obj)
    protect_peer(cfg, addr, fw)
    name = conn_name(cfg["id"], peer)
    try:
        with connect(cfg["vici"]) as c:
            up = is_up(c.session, name)
            if up and is_loaded(c.session, name):
                return name, addr, False
            c.session.load_conn(conn_for(cfg["id"], cfg["addr"], peer, addr, cfg["proto"], cfg["ca_pem"], cfg.get("reauth", REAUTH_TIME), cfg.get("dpd", DPD_DELAY)))
            if up:
                return name, addr, False
            for _ in c.session.initiate({"child": CHILD, "ike": name}):
                pass
    except vici_min.LIBRARY_ERRORS + (OSError,) as e:
        raise PeerError("strongSwan: %s" % e)
    return name, addr, True


def is_loaded(session, name):
    return any(name in msg for msg in session.list_conns({"ike": name}))


def close_tunnel(cfg, peer, connect=vici_min.Client):
    name = conn_name(cfg["id"], peer)
    try:
        with connect(cfg["vici"]) as c:
            if is_up(c.session, name):
                for _ in c.session.terminate({"ike": name, "force": YES}):
                    pass
            if is_loaded(c.session, name):
                c.session.unload_conn({"name": name})
    except vici_min.LIBRARY_ERRORS + (OSError,) as e:
        raise PeerError("strongSwan: %s" % e)
    return name


def log(rec):
    print(json.dumps({"ts": time.strftime(DATE_ISO, time.gmtime()), **rec}, separators=(",", ":")), flush=True)


def serve(cfg, sleep=time.sleep, stop=lambda: False, out=log, send=call, fw=guard, rand=random.random):
    try:
        fw.ensure(cfg["proto"])
    except guard.GuardError as e:
        raise PeerError("firewall: %s" % e)
    failures = 0
    while not stop():
        try:
            register(cfg, send)
            out({"event": "registered", "addr": cfg["addr"]})
            wait = REG_S * (1 - REG_SPREAD + 2 * REG_SPREAD * rand())
            failures = 0
        except (PeerError,) + NET_ERRORS as e:
            failures += 1
            wait = backoff.wait_s(failures, rand)
            out({"event": "error", "error": str(e), "retry_in_s": round(wait, 1)})
        sleep(wait)


def add_args(a):
    a.add_argument("--id", required=True)
    a.add_argument("--addr", required=True)
    a.add_argument("--base", required=True)
    a.add_argument("--token-file", required=True)
    a.add_argument("--ca", required=True)
    a.add_argument("--trust", required=True)
    a.add_argument("--pubkey", required=True)
    a.add_argument("--proto", default="")
    a.add_argument("--reauth-time", default=REAUTH_TIME)
    a.add_argument("--dpd-delay", default=DPD_DELAY)
    a.add_argument("--vici", default=vici_min.VICI_SOCKET)


def load_cfg(o):
    with open(o.token_file) as f:
        token = f.read().strip()
    with open(o.trust) as f:
        ca_pem = f.read()
    return {"id": o.id, "addr": o.addr, "base": o.base, "token": token, "ca": o.ca, "ca_pem": ca_pem,
            "pubkey": o.pubkey, "proto": o.proto, "vici": o.vici, "reauth": o.reauth_time, "dpd": o.dpd_delay}


def main(argv=None):
    a = argparse.ArgumentParser()
    a.add_argument("mode", choices=["serve", "open", "close"])
    a.add_argument("peer", nargs="?")
    add_args(a)
    o = a.parse_args(argv)
    cfg = load_cfg(o)
    if o.mode == "serve":
        try:
            serve(cfg)
        except PeerError as e:
            log({"event": "failed", "error": str(e)})
            return 1
        return 0
    if not o.peer:
        print("peer name needed", file=sys.stderr)
        return 2
    try:
        if o.mode == "open":
            name, addr, fresh = open_tunnel(cfg, o.peer, time.time())
            log({"event": "opened" if fresh else "already_open", "peer": o.peer, "addr": addr, "conn": name})
        else:
            log({"event": "closed", "conn": close_tunnel(cfg, o.peer)})
    except NET_ERRORS + (PeerError,) as e:
        log({"event": "failed", "peer": o.peer, "error": str(e)})
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
