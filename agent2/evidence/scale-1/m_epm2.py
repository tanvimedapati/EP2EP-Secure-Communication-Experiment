import json, os, ssl, subprocess, sys, time, tempfile, threading, http.client, statistics, multiprocessing as mp
sys.path.insert(0, os.getcwd())
import sign_policy
KEY = os.path.expanduser("~/vpnca/policy-sign.key")
PORT = 18450; DUR = 8; PROCS = 6; THREADS = 8; ENTRIES = 4096
tmp = tempfile.mkdtemp(prefix="epmload-")
subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", tmp + "/k.pem", "-out", tmp + "/c.pem", "-days", "1", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
os.mkdir(tmp + "/pol")
tenant = {"tenant_id": "t42", "scope": "tenant", "policy_version": 1, "default_action": "allow",
          "denied_peers": [{"endpoint_id": "e%d" % i, "ike_identity": "ep-%d.t42.vpn.1dome" % i, "until": int(time.time()) + 3600} for i in range(ENTRIES)]}
json.dump(sign_policy.sign(tenant, KEY), open(tmp + "/pol/tenant.json", "w"))
def worker(args):
    tok, mode, q = args
    ctx = ssl.create_default_context(cafile=tmp + "/c.pem")
    lat, err = [], 0; end = time.time() + DUR
    def one():
        nonlocal err
        while time.time() < end:
            a = time.perf_counter()
            try:
                c = http.client.HTTPSConnection("127.0.0.1", PORT, context=ctx, timeout=10)
                h = {"Authorization": "Bearer " + tok}
                if mode == "304": h["If-None-Match"] = '"1"'
                c.request("GET", "/v1/vpn/policy/tenant", headers=h); r = c.getresponse(); r.read(); c.close()
                if r.status not in (200, 304): err += 1
                lat.append((time.perf_counter() - a) * 1000)
            except Exception:
                err += 1
    ts = [threading.Thread(target=one) for _ in range(THREADS)]
    [t.start() for t in ts]; [t.join() for t in ts]
    return lat, err
def run(ntok, mode):
    tokens = {"tok%d" % i: "ep-%d.t42.vpn.1dome" % i for i in range(ntok)}
    json.dump(tokens, open(tmp + "/tokens.json", "w")); open(tmp + "/events.log", "w").close()
    srv = subprocess.Popen([sys.executable, "epm.py", "--tokens", tmp + "/tokens.json", "--policy-dir", tmp + "/pol", "--events", tmp + "/events.log", "--bind", "127.0.0.1", "--port", str(PORT), "--tls-cert", tmp + "/c.pem", "--tls-key", tmp + "/k.pem"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.5)
    with mp.Pool(PROCS) as p:
        out = p.map(worker, [("tok0", mode, None)] * PROCS)
    cpu = subprocess.run(["ps", "-o", "cputime=,rss=", "-p", str(srv.pid)], capture_output=True, text=True).stdout.split()
    srv.terminate(); srv.wait(); time.sleep(0.5)
    lat = sorted(x for l, e in out for x in l); err = sum(e for l, e in out)
    print("%-6s tokens=%-6d %-22s %7.0f req/s   p50 %6.1f ms   p99 %7.1f ms   errors %d   server rss %.0f MB" % (mode, ntok, "(%d clients)" % (PROCS * THREADS), len(lat) / DUR, statistics.median(lat), lat[int(len(lat) * .99)], err, int(cpu[1]) / 1024 if len(cpu) > 1 else 0), flush=True)
if __name__ == "__main__":
    for procs, threads in ((1, 1), (1, 4), (2, 4), (4, 4), (4, 6)):
        PROCS, THREADS = procs, threads
        run(1000, "304")
    PROCS, THREADS = 2, 4
    run(1000, "200")
