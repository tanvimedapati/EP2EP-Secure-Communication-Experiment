import argparse, ipaddress, os, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(HERE, "..", "..", "agent2"))
import connector
import flow

LINE = "IP %s.%d > %s.80: UDP, length 16"
SRC = "198.18.255.1"
SRC_PORT = 40000
NETS = [ipaddress.ip_network("198.18.0.0/16")]
OUTSIDE = "203.0.113.%d"
OCTET = 250
PARSE_LINES = 300000
KNOWN = 300
UNKNOWN = 300
HOLD_ADDRS = 20000
NOISE = 20
NOISE_S = 0.1
MS = 1000.0


def known(i):
    return "198.18.%d.%d" % ((i - 1) // OCTET, (i - 1) % OCTET + 1)


def unknown(i):
    return "198.18.%d.%d" % (100 + i // OCTET, i % OCTET + 1)


def line(dst):
    return LINE % (SRC, SRC_PORT, dst)


def opener(cfg, peer, now):
    return "od-stub", None, True


def timed(label, n, fn):
    t = time.perf_counter()
    fn()
    w = time.perf_counter() - t
    print("%-52s %7d in %7.2f s = %9.1f per s  (%.2f ms each)" % (label, n, w, n / w, w / n * MS), flush=True)


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--cp", required=True)
    a.add_argument("--url", required=True)
    o = a.parse_args()
    cfg = {"id": "ep-1.t42.vpn.1dome", "addr": "198.18.255.1", "base": o.url, "ca": os.path.join(o.cp, "ca.crt"),
           "ca_pem": "", "pubkey": os.path.join(o.cp, "policy-sign.pub"), "proto": "", "vici": None}
    with open(os.path.join(o.cp, "tokens", "ep-1.t42.vpn.1dome.token")) as f:
        cfg["token"] = f.read().strip()
    events = []
    out = events.append
    outside = [line(OUTSIDE % (i % OCTET + 1)) for i in range(PARSE_LINES)]
    timed("watcher parse, destination outside protected networks", PARSE_LINES,
          lambda: flow.watch(cfg, outside, NETS, time.time, out, sas_of=lambda c: [], opener=opener))
    ks = [line(known(i)) for i in range(2, 2 + KNOWN)]
    events.clear()
    timed("lookup + answer check + open, known destination", KNOWN,
          lambda: flow.watch(cfg, ks, NETS, time.time, out, sas_of=lambda c: [], opener=opener))
    print("   outcomes:", {e["event"]: sum(1 for x in events if x["event"] == e["event"]) for e in events})
    us = [line(unknown(i)) for i in range(UNKNOWN)]
    events.clear()
    timed("lookup, destination nobody owns (refused)", UNKNOWN,
          lambda: flow.watch(cfg, us, NETS, time.time, out, sas_of=lambda c: [], opener=opener))
    print("   outcomes:", {e["event"]: sum(1 for x in events if x["event"] == e["event"]) for e in events})
    h = flow.Hold()
    now = time.time()
    timed("hold list, %d distinct addresses (cap %d)" % (HOLD_ADDRS, flow.MAX_HELD), HOLD_ADDRS,
          lambda: [h.set("10.%d.%d.%d" % (i >> 16, (i >> 8) & 255, i & 255), now, 30) for i in range(HOLD_ADDRS)])

    def slow(cfg, addr, send=None):
        time.sleep(NOISE_S)
        raise connector.PeerError("slow answer")

    legit_at = []
    noisy = [line(unknown(i + 1000)) for i in range(NOISE)]
    t0 = time.perf_counter()

    def mark(rec):
        if rec.get("addr") == known(3):
            legit_at.append(time.perf_counter() - t0)

    flow.watch(cfg, noisy + [line(known(3))], NETS, time.time, mark, lookup=slow, sas_of=lambda c: [], opener=opener)
    print("a real flow queued behind %d noise flows, each lookup taking %.0f ms: handled after %.2f s" % (NOISE, NOISE_S * MS, legit_at[0]))


main()
