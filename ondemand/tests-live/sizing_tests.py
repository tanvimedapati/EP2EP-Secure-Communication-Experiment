#!/usr/bin/env python3
"""Tests 5, 6 and 7 for the sizing model: policy re-check cost, a million-entry directory, connection reuse.

Every run starts its own directory on its own port from a scratch control-plane folder.
Usage: sizing_tests.py sweep|reuse|million --cp DIR [--work DIR]
"""
import argparse
import http.client
import json
import os
import platform
import random
import signal
import socket
import ssl
import statistics
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ONDEMAND = os.path.join(HERE, "..")
sys.path.insert(0, ONDEMAND)
sys.path.insert(0, os.path.join(ONDEMAND, "..", "agent2"))
import connector
import flow

HOST = "127.0.0.1"
PEER_PATH = "/v1/vpn/directory/peer/"
REG_PATH = "/v1/vpn/directory/register"
NAME = "ep-%d.t42.vpn.1dome"
PORT_SWEEP = 18461
PORT_REUSE = 18462
PORT_REUSE_KEEPALIVE = 18463
PORT_MILLION = 18464
SWEEP_SIZES = (1, 10, 100, 500, 1000)
SWEEP_S = 15
REUSE_LOOKUPS = 2000
REUSE_THREADS = 8
MILLION = 1_000_000
MILLION_LOOKUPS = 1000
MILLION_THREADS = 4
WRITE_WATCH_S = 40
ADDR_FMT = "10.%d.%d.%d"
TICKS = os.sysconf("SC_CLK_TCK")
MS = 1000.0
PCT = (50, 95, 99)


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(len(xs) * p / 100))]


def line(label, xs):
    return "%-34s n=%-5d p50 %7.1f  p95 %7.1f  p99 %7.1f  max %7.1f ms" % (
        label, len(xs), pct(xs, 50), pct(xs, 95), pct(xs, 99), max(xs))


def machine():
    cpu = [l.split(":")[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")][0]
    mem = int([l.split()[1] for l in open("/proc/meminfo") if l.startswith("MemTotal")][0]) / 2**20
    return "%s | %d vCPU | %s | %.0f GB RAM | kernel %s | python %s" % (
        socket.gethostname(), os.cpu_count(), cpu, mem, platform.release(), platform.python_version())


def ticks(pid):
    f = open("/proc/%d/stat" % pid).read().split(")")[1].split()
    return int(f[11]) + int(f[12])


def rss_mb(pid):
    return int([l.split()[1] for l in open("/proc/%d/status" % pid) if l.startswith("VmRSS")][0]) / 1024


def start_directory(cp, port, keepalive=False, state=None, tokens_dir=None, save_s=0):
    code = ("import sys, directory\n"
            "orig = directory.make_handler\n"
            "def mh(d):\n"
            "    h = orig(d)\n"
            "    h.protocol_version = 'HTTP/1.1'\n"
            "    return h\n"
            "%s"
            "sys.argv = ['directory.py'] + sys.argv[1:]\n"
            "directory.main()\n") % ("directory.make_handler = mh\n" if keepalive else "")
    args = [sys.executable, "-c", code, "--dir", tokens_dir or cp, "--sign-key", os.path.join(cp, "policy-sign.key"),
            "--bind", HOST, "--port", str(port), "--tls-cert", os.path.join(cp, "signer-tls.crt"),
            "--tls-key", os.path.join(cp, "signer-tls.key"), "--policy-dir", os.path.join(cp, "dir-policy"),
            "--policy-pubkey", os.path.join(cp, "policy-sign.pub"), "--save-s", str(save_s)]
    if state:
        args += ["--state-file", state]
    log = open(os.path.join(cp, "..", "dir-%d.log" % port), "w")
    t0 = time.time()
    p = subprocess.Popen(args, cwd=ONDEMAND, stdout=log, stderr=subprocess.STDOUT)
    while time.time() - t0 < 600:
        try:
            socket.create_connection((HOST, port), timeout=1).close()
            return p, time.time() - t0
        except OSError:
            time.sleep(0.2)
    raise SystemExit("directory did not start")


def stop(p):
    p.send_signal(signal.SIGTERM)
    try:
        p.wait(timeout=60)
    except subprocess.TimeoutExpired:
        p.kill()


def token_of(cp, i):
    return open(os.path.join(cp, "tokens", NAME % i + ".token")).read().strip()


def cfg_for(cp, port, i):
    return {"base": "https://%s:%d" % (HOST, port), "token": token_of(cp, i), "ca": os.path.join(cp, "ca.crt")}


def test_sweep(o, out):
    out("TEST 5: policy re-check (sweep) cost per open tunnel")
    out("what it does: flow.sweep() asks the directory once per open tunnel, one after the other, as the endpoint does every %d s" % SWEEP_S)
    cp = o.cp
    p, _ = start_directory(cp, PORT_SWEEP, state=os.path.join(cp, "directory-state.json"))
    cfg = cfg_for(cp, PORT_SWEEP, 1)
    try:
        for n in SWEEP_SIZES:
            peers = [(NAME % (j + 2), None) for j in range(n)]
            c0, t0 = ticks(p.pid), time.time()
            flow.sweep(cfg, lambda rec: out("  event: %s" % rec), {}, sas_of=lambda c: peers)
            wall, cpu = time.time() - t0, (ticks(p.pid) - c0) / TICKS
            out("tunnels %-5d sweep took %7.2f s | %6.1f ms per tunnel | directory CPU %6.2f s (%5.1f ms per lookup) | fits in %d s: %s" % (
                n, wall, wall * MS / n, cpu, cpu * MS / n, SWEEP_S, "yes" if wall <= SWEEP_S else "NO, %.1fx too long" % (wall / SWEEP_S)))
        per = wall / SWEEP_SIZES[-1]
        out("largest sweep that fits in %d s at the measured speed: about %d tunnels per endpoint" % (SWEEP_S, SWEEP_S / per))
    finally:
        stop(p)


def timed_new(cfg, peer, ctx):
    t0 = time.perf_counter()
    connector.ask(cfg, peer)
    return (time.perf_counter() - t0) * MS


def open_conn(port, ctx, session=None):
    raw = socket.create_connection((HOST, port), timeout=30)
    tls = ctx.wrap_socket(raw, server_hostname=HOST, session=session)
    return tls


def http_get(tls, token, peer, keepalive):
    req = "GET %s%s HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nConnection: %s\r\n\r\n" % (
        PEER_PATH, peer, token, "keep-alive" if keepalive else "close")
    tls.sendall(req.encode())
    data = b""
    while b"\r\n\r\n" not in data:
        data += tls.recv(65536)
    head, _, body = data.partition(b"\r\n\r\n")
    n = int([h.split(b":")[1] for h in head.split(b"\r\n") if h.lower().startswith(b"content-length")][0])
    while len(body) < n:
        body += tls.recv(65536)
    return head.split(b"\r\n")[0], body


def run_threads(fn, count, threads):
    lat, lock = [], threading.Lock()
    todo = list(range(count))

    def work():
        mine = []
        while True:
            with lock:
                if not todo:
                    break
                i = todo.pop()
            mine.append(fn(i))
        with lock:
            lat.extend(mine)
    t0 = time.time()
    ts = [threading.Thread(target=work) for _ in range(threads)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    return lat, time.time() - t0


def test_reuse(o, out):
    out("TEST 7: does connection reuse cut the cost of a lookup?")
    out("modes: A new TLS connection per lookup (as the connector does now); B TLS session resumption; C keep-alive (one connection, many lookups; needs HTTP/1.1, the directory speaks HTTP/1.0 today)")
    cp = o.cp
    state = os.path.join(cp, "directory-state.json")
    p10, _ = start_directory(cp, PORT_REUSE, state=state)
    p11, _ = start_directory(cp, PORT_REUSE_KEEPALIVE, keepalive=True, state=state)
    ctx = ssl.create_default_context(cafile=os.path.join(cp, "ca.crt"))
    ctx.check_hostname = True
    tokens = {i: token_of(cp, i) for i in range(1, 51)}
    rnd = random.Random(7)
    pairs = [(rnd.randint(1, 50), rnd.randint(51, 2000)) for _ in range(REUSE_LOOKUPS)]
    sessions = {}

    def mode_a(i):
        a, b = pairs[i]
        t0 = time.perf_counter()
        tls = open_conn(PORT_REUSE, ctx)
        st, _ = http_get(tls, tokens[a], NAME % b, False)
        tls.close()
        assert b" 200 " in st, st
        return (time.perf_counter() - t0) * MS

    def mode_b(i):
        a, b = pairs[i]
        t0 = time.perf_counter()
        tls = open_conn(PORT_REUSE, ctx, sessions.get(a))
        st, _ = http_get(tls, tokens[a], NAME % b, False)
        sessions[a] = tls.session
        reused = tls.session_reused
        tls.close()
        assert b" 200 " in st, st
        mode_b.reused += 1 if reused else 0
        return (time.perf_counter() - t0) * MS
    mode_b.reused = 0

    def mode_c_factory():
        local = threading.local()

        def fn(i):
            a, b = pairs[i]
            t0 = time.perf_counter()
            if not hasattr(local, "tls"):
                local.tls = open_conn(PORT_REUSE_KEEPALIVE, ctx)
            st, _ = http_get(local.tls, tokens[a], NAME % b, True)
            assert b" 200 " in st, st
            return (time.perf_counter() - t0) * MS
        return fn
    try:
        for label, fn, pid, threads in (("A new connection", mode_a, p10.pid, 1), ("B session resumption", mode_b, p10.pid, 1),
                                        ("C keep-alive", mode_c_factory(), p11.pid, 1),
                                        ("A new connection", mode_a, p10.pid, REUSE_THREADS), ("B session resumption", mode_b, p10.pid, REUSE_THREADS),
                                        ("C keep-alive", mode_c_factory(), p11.pid, REUSE_THREADS)):
            c0 = ticks(pid)
            lat, wall = run_threads(fn, REUSE_LOOKUPS, threads)
            cpu = (ticks(pid) - c0) / TICKS
            out("%-22s threads %d | %s | %.0f lookups/s | directory CPU %.1f ms per lookup" % (
                label, threads, line("latency", lat), REUSE_LOOKUPS / wall, cpu * MS / REUSE_LOOKUPS))
        out("mode B connections that really resumed the TLS session: %d of the lookups that had a saved session" % mode_b.reused)
    finally:
        stop(p10)
        stop(p11)


def build_million(work, cp, out):
    os.makedirs(os.path.join(work, "dir"), exist_ok=True)
    tok_path, state_path = os.path.join(work, "dir", "tokens.json"), os.path.join(work, "state.json")
    rnd = random.Random(11)
    t0 = time.time()
    now = time.time()
    tokens = {}
    seen = {}
    for i in range(1, MILLION + 1):
        ident = NAME % i
        tokens["%032x" % rnd.getrandbits(128)] = ident
        seen[ident] = {"addr": ADDR_FMT % (i >> 16, (i >> 8) & 255, i & 255), "at": now, "source": "127.0.0.1"}
    json.dump(tokens, open(tok_path, "w"))
    json.dump(seen, open(state_path, "w"))
    out("built %d endpoints: tokens file %.0f MB, state file %.0f MB, in %.0f s" % (
        MILLION, os.path.getsize(tok_path) / 2**20, os.path.getsize(state_path) / 2**20, time.time() - t0))
    return tok_path, state_path, tokens, seen


def test_million(o, out):
    out("TEST 6: one directory holding %d endpoints" % MILLION)
    work = o.work
    cp = o.cp
    tok_path, state_path, tokens, seen = build_million(work, cp, out)
    by_id = {v: k for k, v in tokens.items()}
    p, up_s = start_directory(cp, PORT_MILLION, state=state_path, tokens_dir=os.path.join(work, "dir"), save_s=5)
    ctx = ssl.create_default_context(cafile=os.path.join(cp, "ca.crt"))
    rnd = random.Random(5)
    try:
        out("start-up (read %d entries and open the port): %.1f s | memory after start %.0f MB (%.0f bytes per endpoint)" % (
            MILLION, up_s, rss_mb(p.pid), rss_mb(p.pid) * 2**20 / MILLION))

        def look(_):
            a, b = rnd.randint(1, MILLION), rnd.randint(1, MILLION)
            t0 = time.perf_counter()
            tls = open_conn(PORT_MILLION, ctx)
            st, _ = http_get(tls, by_id[NAME % a], NAME % b, False)
            tls.close()
            return ((time.perf_counter() - t0) * MS, st)
        for threads in (1, MILLION_THREADS):
            c0 = ticks(p.pid)
            res, wall = run_threads(look, MILLION_LOOKUPS, threads)
            ok = sum(1 for _, s in res if b" 200 " in s)
            out("%s | threads %d | ok %d of %d | %.0f lookups/s | directory CPU %.1f ms per lookup" % (
                line("lookup latency, 1M entries", [r for r, _ in res]), threads, ok, len(res), len(res) / wall, (ticks(p.pid) - c0) / TICKS * MS / len(res)))
        out("memory after lookups %.0f MB" % rss_mb(p.pid))

        stamps = []
        stop_at = time.time() + WRITE_WATCH_S
        stopping = threading.Event()

        def background():
            while not stopping.is_set():
                t0 = time.time()
                r, _ = look(0)
                stamps.append((t0, r))
        bg = [threading.Thread(target=background) for _ in range(MILLION_THREADS)]
        [t.start() for t in bg]
        time.sleep(5)
        reg_t = time.time()
        tls = open_conn(PORT_MILLION, ctx)
        body = json.dumps({"addr": "10.9.9.9"})
        tls.sendall(("POST %s HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (
            REG_PATH, by_id[NAME % 1], len(body), body)).encode())
        tls.recv(65536)
        tls.close()
        out("one registration sent at t+5 s; the directory now rewrites its whole state file (save interval 5 s)")
        time.sleep(15)
        edit_t = time.time()
        tokens["%032x" % rnd.getrandbits(128)] = NAME % 1
        tmp = tok_path + ".new"
        json.dump(tokens, open(tmp, "w"))
        os.replace(tmp, tok_path)
        out("token file changed at t+%.0f s (one enrolment); the directory re-reads all %d tokens on the next request" % (edit_t - reg_t + 5, MILLION))
        time.sleep(max(0, stop_at - time.time()))
        stopping.set()
        [t.join() for t in bg]
        base = [r for t, r in stamps if t < reg_t]
        out("background lookups while this happened: %d" % len(stamps))
        out(line("  before the state write", base))
        for label, t_from, t_to in (("during the state write window (15 s)", reg_t, edit_t), ("after the token file changed (20 s)", edit_t, edit_t + 20)):
            xs = [r for t, r in stamps if t_from <= t < t_to]
            if xs:
                out(line("  " + label, xs))
        worst = max(stamps, key=lambda s: s[1])
        out("slowest single lookup: %.0f ms, started t+%.1f s" % (worst[1], worst[0] - reg_t + 5))
        out("memory at end %.0f MB" % rss_mb(p.pid))
        t0 = time.perf_counter()
        d = json.load(open(state_path))
        out("reading the state file back takes %.1f s (%d entries)" % (time.perf_counter() - t0, len(d)))
    finally:
        stop(p)


def main():
    a = argparse.ArgumentParser()
    a.add_argument("test", choices=["sweep", "reuse", "million"])
    a.add_argument("--cp", required=True)
    a.add_argument("--work", default="/tmp/sizing-work")
    o = a.parse_args()
    os.makedirs(o.work, exist_ok=True)
    out = lambda s: print(s, flush=True)
    out("machine: " + machine())
    out("started: %s UTC" % time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()))
    out("command: " + " ".join(sys.argv))
    {"sweep": test_sweep, "reuse": test_reuse, "million": test_million}[o.test](o, out)
    out("finished: %s UTC" % time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()))


if __name__ == "__main__":
    main()
