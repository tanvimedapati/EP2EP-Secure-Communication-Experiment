#!/usr/bin/env python3
"""Time every stage of a cold tunnel open in the Vikas lab.

Each round closes the EP-A to EP-B tunnel, starts a capture on the router,
connects to EP-B from EP-A and reads the stage boundaries from the packet
times. Run it from ~/vikas with sudo allowed.
"""
import json
import os
import re
import statistics
import subprocess
import sys
import time

LAB = os.path.expanduser("~/vikas")
ROUTER_NS = "vk-rt"
EPA_NS = "vk-epa"
IFACE = "r-epa"
EPA_IP = "10.77.1.10"
EPB_IP = "10.77.2.10"
PLATFORM_PORT = "8444"
APP_PORT = 22
ROUNDS = 15
CAPTURE_START_S = 1.0
CAPTURE_STOP_S = 1.5
SETTLE_S = 4.0
CLOSE_WAIT_S = 6.0
CONNECT_TIMEOUT_S = 10
PEER_IKE = "od-ep-b.t1.vpn.1dome"
MS = 1000.0

CONNECT = (
    "import socket,time;t=time.time();s=socket.socket();s.settimeout(%d);"
    "s.connect(('%s',%d));print(t,time.time())" % (CONNECT_TIMEOUT_S, EPB_IP, APP_PORT)
)
LINE = re.compile(r"^(\d+\.\d+) IP (\S+) > (\S+): (.*)$")


def sh(*cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def close_tunnel():
    sh(os.path.join(LAB, "vk.py"), "swanctl", "epa", "--terminate", "--ike", PEER_IKE, cwd=LAB)
    end = time.time() + CLOSE_WAIT_S
    while time.time() < end:
        out = sh(os.path.join(LAB, "vk.py"), "swanctl", "epa", "--list-sas", cwd=LAB).stdout
        if PEER_IKE not in out:
            return
        time.sleep(0.3)
    raise SystemExit("tunnel did not close")


def one_round():
    close_tunnel()
    time.sleep(SETTLE_S)
    cap = subprocess.Popen(
        ["sudo", "-n", "ip", "netns", "exec", ROUTER_NS, "tcpdump", "-tt", "-n", "-l", "--immediate-mode",
         "-i", IFACE, "not", "arp"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    time.sleep(CAPTURE_START_S)
    out = sh("sudo", "-n", "ip", "netns", "exec", EPA_NS, "python3", "-c", CONNECT).stdout.split()
    app0, app1 = float(out[0]), float(out[1])
    time.sleep(CAPTURE_STOP_S)
    cap.terminate()
    text = cap.stdout.read()
    return app0, app1, text


def stages(app0, app1, text):
    lookup, ike, esp = [], [], []
    for raw in text.splitlines():
        m = LINE.match(raw)
        if not m:
            continue
        t, src, dst, rest = float(m.group(1)), m.group(2), m.group(3), m.group(4)
        if t < app0 - 0.05:
            continue
        if PLATFORM_PORT in (src.rsplit(".", 1)[-1], dst.rsplit(".", 1)[-1]):
            lookup.append(t)
        elif "isakmp" in rest and EPB_IP in src + dst:
            ike.append((t, rest))
        elif "ESP(" in rest and EPB_IP in src + dst:
            esp.append(t)
    inits = [t for t, r in ike if "ikev2_init[I]" in r]
    if not (lookup and inits and esp):
        return None
    t_init = inits[0]
    t_esp = esp[0]
    before = [t for t in lookup if t <= t_init]
    after_ike = [t for t, _ in ike if t <= t_esp]
    if not before or not after_ike:
        return None
    return {
        "detect_to_lookup_ms": (before[0] - app0) * MS,
        "lookup_ms": (before[-1] - before[0]) * MS,
        "lookup_to_ike_ms": (t_init - before[-1]) * MS,
        "ike_handshake_ms": (max(after_ike) - t_init) * MS,
        "wait_for_retransmit_ms": (t_esp - max(after_ike)) * MS,
        "first_data_to_done_ms": (app1 - t_esp) * MS,
        "total_ms": (app1 - app0) * MS,
        "open_ms": (max(after_ike) - app0) * MS,
    }


def main():
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else ROUNDS
    rows = []
    for i in range(rounds):
        app0, app1, text = one_round()
        s = stages(app0, app1, text)
        print(i + 1, json.dumps({k: round(v) for k, v in s.items()}) if s else "could not read stages", flush=True)
        if s:
            rows.append(s)
    close_tunnel()
    print("\nrounds read: %d of %d" % (len(rows), rounds))
    for k in rows[0]:
        v = sorted(r[k] for r in rows)
        print("%-24s median %6.0f ms   min %6.0f   max %6.0f" % (k, statistics.median(v), v[0], v[-1]))


if __name__ == "__main__":
    main()
