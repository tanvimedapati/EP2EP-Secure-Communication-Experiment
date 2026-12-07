import argparse
import ipaddress
import re
import subprocess
import sys
import threading
import time

import connector
import guard
import vici_min

INSTALLED = "INSTALLED"
LOG_COMMAND = ["tcpdump", "-n", "-l", "-q", "-t", "-i", "nflog:%d" % guard.LOG_GROUP]
ADDR = r"(\d{1,3}(?:\.\d{1,3}){3})(?:\.\d+)?"
LINE_RE = re.compile(r"^IP (?:truncated-ip - \d+ bytes missing! )?" + ADDR + " > " + ADDR + ":")
DST_GROUP = 2
OPEN_HOLD_S = 3
DENY_HOLD_S = 30
MAX_HELD = 4096
STDERR_TAIL = 1
SWEEP_S = 15
TIME_DIGITS = 3
TRIGGER_MAX = 120
IDLE_OFF = 0
BYTE_KEYS = ("bytes-in", "bytes-out")
FAILED = 1
OK = 0


def parse_dest(line):
    found = LINE_RE.match(line)
    if not found:
        return None
    try:
        return str(ipaddress.ip_address(found.group(DST_GROUP)))
    except ValueError:
        return None


def inside(addr, nets):
    ip = ipaddress.ip_address(addr)
    return any(ip in net for net in nets)


class Hold:
    def __init__(self):
        self.until = {}

    def blocked(self, addr, now):
        return self.until.get(addr, 0) > now

    def set(self, addr, now, seconds):
        self.until[addr] = now + seconds
        excess = len(self.until) - MAX_HELD
        if excess > 0:
            for old in sorted(self.until, key=self.until.get)[:excess]:
                del self.until[old]


def usable(sa):
    children = sa.get("child-sas", {}).values()
    return (vici_min.text(sa.get("state")) == vici_min.ESTABLISHED
            and any(vici_min.text(child.get("state")) == INSTALLED for child in children))


def live_sas(cfg, connect=vici_min.Client):
    try:
        with connect(cfg["vici"]) as c:
            return [sa for msg in c.session.list_sas() for sa in msg.values() if usable(sa)]
    except vici_min.LIBRARY_ERRORS + (OSError,) as e:
        raise connector.PeerError("strongSwan: %s" % e)


def managed_sas(cfg, connect=vici_min.Client):
    try:
        with connect(cfg["vici"]) as c:
            return [(vici_min.text(sa.get("remote-id")), name) for msg in c.session.list_sas()
                    for name, sa in msg.items() if name.startswith(connector.CONN_PREFIX) and usable(sa)]
    except vici_min.LIBRARY_ERRORS + (OSError,) as e:
        raise connector.PeerError("strongSwan: %s" % e)


def sweep(cfg, out, state, sas_of=managed_sas, ask=connector.ask, closer=connector.close_tunnel):
    try:
        found = sas_of(cfg)
    except connector.PeerError as e:
        report(state, out, {"event": "sweep_error", "error": str(e)})
        return
    failed = None
    for peer, _ in found:
        try:
            ask(cfg, peer)
        except connector.Denied as e:
            try:
                closer(cfg, peer)
            except connector.PeerError as err:
                failed = str(err)
                continue
            out({"event": "tunnel_terminated", "peer": peer, "reason": str(e)})
        except connector.NET_ERRORS + (connector.PeerError,) as e:
            failed = str(e)
    if failed:
        report(state, out, {"event": "sweep_error", "error": failed})
    else:
        state.pop("error", None)


def traffic_of(cfg, connect=vici_min.Client):
    try:
        with connect(cfg["vici"]) as c:
            return {(vici_min.text(sa.get("remote-id")), name): sum(
                        int(vici_min.text(child.get(key)) or 0)
                        for child in sa.get("child-sas", {}).values() for key in BYTE_KEYS)
                    for msg in c.session.list_sas() for name, sa in msg.items()
                    if name.startswith(connector.CONN_PREFIX) and usable(sa)}
    except vici_min.LIBRARY_ERRORS + (OSError,) as e:
        raise connector.PeerError("strongSwan: %s" % e)


def idle_sweep(cfg, out, state, idle_s, clock=time.time, traffic=traffic_of, closer=connector.close_tunnel):
    try:
        now_bytes = traffic(cfg)
    except connector.PeerError as e:
        report(state, out, {"event": "sweep_error", "error": str(e)})
        return
    seen = state.setdefault("idle", {})
    now = clock()
    for key in list(seen):
        if key not in now_bytes:
            del seen[key]
    for key, total in now_bytes.items():
        last = seen.get(key)
        if last is None or last[0] != total:
            seen[key] = (total, now)
        elif now - last[1] >= idle_s:
            try:
                closer(cfg, key[0])
            except connector.PeerError as e:
                report(state, out, {"event": "sweep_error", "error": str(e)})
                continue
            del seen[key]
            out({"event": "tunnel_idle_closed", "peer": key[0], "idle_s": round(now - last[1], TIME_DIGITS)})


def sweeper_for(idle_s):
    def run(cfg, out, state):
        sweep(cfg, out, state)
        if idle_s:
            idle_sweep(cfg, out, state, idle_s)
    return run


def report(state, out, rec):
    if state.get("error") != rec["error"]:
        state["error"] = rec["error"]
        out(rec)


def sweep_loop(cfg, out, stop, interval=SWEEP_S, wait=None, sweeper=sweep):
    state = {}
    wait = wait or stop.wait
    while not wait(interval):
        sweeper(cfg, out, state)


def up_to_host(sas, addr):
    return any(vici_min.text(sa.get("remote-host")) == addr for sa in sas)


def up_to_peer(sas, peer):
    return any(vici_min.text(sa.get("remote-id")) == peer for sa in sas)


def react(cfg, addr, clock, hold, out, lookup=connector.whois, opener=connector.open_tunnel, sas_of=live_sas,
          deny_hold=DENY_HOLD_S, trigger=None):
    if hold.blocked(addr, clock()):
        return
    extra = {"trigger": trigger, "seen_at": round(clock(), TIME_DIGITS)} if trigger else {}
    try:
        sas = sas_of(cfg)
        if up_to_host(sas, addr):
            hold.set(addr, clock(), OPEN_HOLD_S)
            out({"event": "flow_already_up", "addr": addr, **extra})
            return
        peer = connector.peer_of(lookup(cfg, addr), cfg["pubkey"], cfg["id"], addr, clock())
        if up_to_peer(sas, peer):
            hold.set(addr, clock(), OPEN_HOLD_S)
            out({"event": "flow_already_up", "addr": addr, "peer": peer, **extra})
            return
        name, _, fresh = opener(cfg, peer, clock())
    except connector.NET_ERRORS + (connector.PeerError,) as e:
        hold.set(addr, clock(), deny_hold)
        out({"event": "flow_refused", "addr": addr, "error": str(e), **extra})
        return
    hold.set(addr, clock(), OPEN_HOLD_S)
    out({"event": "flow_opened" if fresh else "flow_already_up", "addr": addr, "peer": peer, "conn": name, **extra})


def watch(cfg, lines, nets, clock, out, lookup=connector.whois, opener=connector.open_tunnel, sas_of=live_sas,
          deny_hold=DENY_HOLD_S):
    hold = Hold()
    for line in lines:
        addr = parse_dest(line)
        if addr is not None and inside(addr, nets):
            react(cfg, addr, clock, hold, out, lookup, opener, sas_of, deny_hold, trigger=line.strip()[:TRIGGER_MAX])


def stamped(rec):
    connector.log({**rec, "at": round(time.time(), TIME_DIGITS)})


def main(argv=None):
    a = argparse.ArgumentParser()
    connector.add_args(a)
    a.add_argument("--protected", action="append", required=True)
    a.add_argument("--sweep-s", type=int, default=SWEEP_S)
    a.add_argument("--idle-s", type=int, default=IDLE_OFF)
    a.add_argument("--deny-hold-s", type=int, default=DENY_HOLD_S)
    o = a.parse_args(argv)
    cfg = connector.load_cfg(o)
    try:
        guard.ensure(cfg["proto"])
        nets = guard.set_protected(o.protected)
    except guard.GuardError as e:
        connector.log({"event": "failed", "error": str(e)})
        return FAILED
    proc = subprocess.Popen(LOG_COMMAND, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    connector.log({"event": "watching", "networks": [str(n) for n in nets]})
    stop = threading.Event()
    threading.Thread(target=sweep_loop, args=(cfg, stamped, stop, o.sweep_s, None, sweeper_for(o.idle_s)), daemon=True).start()
    try:
        watch(cfg, proc.stdout, nets, time.time, stamped, deny_hold=o.deny_hold_s)
    except KeyboardInterrupt:
        proc.terminate()
        return OK
    finally:
        stop.set()
        proc.terminate()
    tail = proc.stderr.read().strip().splitlines()[-STDERR_TAIL:]
    connector.log({"event": "failed", "error": "log capture ended: %s" % (tail[0] if tail else "no output")})
    return FAILED


if __name__ == "__main__":
    sys.exit(main())
