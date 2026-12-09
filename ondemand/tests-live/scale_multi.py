import argparse, os, re, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
RATE_RE = re.compile(r"ok=(\d+)\s+err=(\d+)\s+([\d.]+)/s.*p50\s+([\d.]+)\s+p95\s+([\d.]+)\s+p99\s+([\d.]+)\s+max\s+([\d.]+)")
TICKS = 100.0
SETTLE_S = 4
PROCS = (3,)


def ticks(pid):
    with open("/proc/%d/stat" % pid) as f:
        p = f.read().rsplit(")", 1)[1].split()
    return int(p[11]) + int(p[12]), int(p[13]) + int(p[14])


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--cp", required=True)
    a.add_argument("--dir-url", required=True)
    a.add_argument("--sign-url", required=True)
    a.add_argument("--n", type=int, required=True)
    a.add_argument("--only", required=True)
    a.add_argument("--level", type=int, default=16)
    a.add_argument("--count", type=int, default=3000)
    a.add_argument("--server-pid", type=int, required=True)
    o = a.parse_args()
    for k in PROCS:
        cmd = [sys.executable, os.path.join(HERE, "scale_cp.py"), "--cp", o.cp, "--dir-url", o.dir_url, "--sign-url", o.sign_url,
               "--n", str(o.n), "--only", o.only, "--levels", str(o.level), "--lookups", str(o.count), "--certs", str(o.count)]
        t0 = time.time()
        ps = [subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True) for _ in range(k)]
        time.sleep(SETTLE_S)
        (c0, k0), w0 = ticks(o.server_pid), time.time()
        outs = [p.communicate()[0] for p in ps]
        (c1, k1), w1 = ticks(o.server_pid), time.time()
        rows = [RATE_RE.search(x) for x in outs]
        rows = [r for r in rows if r]
        ok = sum(int(r.group(1)) for r in rows)
        err = sum(int(r.group(2)) for r in rows)
        wall = time.time() - t0
        worst = max(float(r.group(6)) for r in rows)
        p50 = sum(float(r.group(4)) for r in rows) / len(rows)
        print("%-8s clients=%d x c=%d  ok=%d err=%d  total %.1f/s  p50 %.0f ms  worst p99 %.0f ms  server cpu %.0f%% of a core, its child programs %.0f%%" % (
            o.only, k, o.level, ok, err, ok / wall, p50, worst, (c1 - c0) / TICKS / (w1 - w0) * 100, (k1 - k0) / TICKS / (w1 - w0) * 100), flush=True)


main()
