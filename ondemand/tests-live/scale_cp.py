import argparse, json, os, random, ssl, statistics, subprocess, sys, tempfile, time, urllib.error, urllib.request
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "agent2"))
import sign_policy

REGISTER = "/v1/vpn/directory/register"
PEER = "/v1/vpn/directory/peer/"
CERT = "/v1/vpn/cert"
NAME = "ep-%d.t42.vpn.1dome"
TENANT = "t42"
TENANT_FILE = "tenant.json"
TIMEOUT_S = 60
LEVELS = (1, 8, 32)
LOOKUPS = 2000
CERTS = 100
ADDR = "198.18.%d.%d"
OCTET = 250
PCT = (50, 95, 99)
MS = 1000.0


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(len(xs) * p / 100))]


class Rig:
    def __init__(self, o):
        self.dir_url = o.dir_url
        self.sign_url = o.sign_url
        self.tokens = os.path.join(o.cp, "tokens")
        self.ctx = ssl.create_default_context(cafile=os.path.join(o.cp, "ca.crt"))
        self.pub = os.path.join(o.cp, "policy-sign.pub")
        self.n = o.n
        self.tok = {}

    def token(self, i):
        if i not in self.tok:
            with open(os.path.join(self.tokens, NAME % i + ".token")) as f:
                self.tok[i] = f.read().strip()
        return self.tok[i]

    def call(self, base, path, i, method, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(base + path, data=data, method=method,
                                     headers={"Authorization": "Bearer " + self.token(i), "Content-Type": "application/json"})
        t = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT_S, context=self.ctx) as r:
                out = r.status, r.read()
        except urllib.error.HTTPError as e:
            out = e.code, e.read()
        except Exception as e:
            out = 0, str(e).encode()
        return out[0], out[1], time.perf_counter() - t


def run(jobs, level):
    t = time.perf_counter()
    with ThreadPoolExecutor(level) as ex:
        res = list(ex.map(lambda f: f(), jobs))
    return res, time.perf_counter() - t


def line(label, level, res, wall):
    ok = [r for r in res if r[0] == 200]
    lat = [r[2] * MS for r in ok] or [0]
    errs = len(res) - len(ok)
    print("%-10s c=%-3d n=%-5d ok=%-5d err=%-4d %7.1f/s   ms p50 %7.1f  p95 %7.1f  p99 %7.1f  max %7.1f" % (
        label, level, len(res), len(ok), errs, len(ok) / wall, pct(lat, 50), pct(lat, 95), pct(lat, 99), max(lat)), flush=True)
    if errs:
        print("   first error:", [r for r in res if r[0] != 200][0][:2], flush=True)


def write_policies(cp, n):
    pol = os.path.join(cp, "dir-policy")
    key = os.path.join(cp, "policy-sign.key")

    def put(name, obj):
        path = os.path.join(pol, name)
        if os.path.exists(path):
            return
        tmp = "%s.%d.tmp" % (path, os.getpid())
        with open(tmp, "w") as f:
            json.dump(sign_policy.sign(obj, key), f)
        os.replace(tmp, path)

    put(TENANT_FILE, {"tenant_id": TENANT, "scope": "tenant", "policy_version": 1, "default_action": "allow", "denied_peers": []})
    for i in range(1, n + 1):
        ident = NAME % i
        put("endpoint-%s.json" % ident, {"tenant_id": TENANT, "endpoint_id": ident, "policy_version": 1, "rules": [], "groups": {}})


def csr_for(i, d):
    key = os.path.join(d, "k%d.pem" % i)
    subprocess.run(["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", key], check=True, capture_output=True)
    out = subprocess.run(["openssl", "req", "-new", "-key", key, "-subj", "/CN=" + NAME % i], check=True, capture_output=True)
    return out.stdout.decode()


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--cp", required=True)
    a.add_argument("--dir-url", required=True)
    a.add_argument("--sign-url", required=True)
    a.add_argument("--n", type=int, required=True)
    a.add_argument("--only", default="register,lookup,cert")
    a.add_argument("--lookups", type=int, default=LOOKUPS)
    a.add_argument("--certs", type=int, default=CERTS)
    a.add_argument("--levels", default=",".join(str(x) for x in LEVELS))
    o = a.parse_args()
    r = Rig(o)
    levels = [int(x) for x in o.levels.split(",")]
    want = o.only.split(",")
    print("endpoints in the token file: %d, test size n=%d, %s" % (len(json.load(open(os.path.join(o.cp, "tokens.json")))), o.n, time.strftime("%FT%TZ", time.gmtime())))
    for i in range(1, o.n + 1):
        r.token(i)
    if "register" in want:
        for lv in levels:
            jobs = [(lambda i=i: r.call(r.dir_url, REGISTER, i, "POST", {"addr": ADDR % (i // OCTET, i % OCTET)})) for i in range(1, o.n + 1)]
            res, wall = run(jobs, lv)
            line("register", lv, res, wall)
    if "lookup" in want:
        write_policies(o.cp, o.n)
        for lv in levels:
            jobs = []
            for _ in range(o.lookups):
                i, j = random.sample(range(1, o.n + 1), 2)
                jobs.append(lambda i=i, j=j: r.call(r.dir_url, PEER + NAME % j, i, "GET"))
            res, wall = run(jobs, lv)
            line("lookup", lv, res, wall)
    if "cert" in want:
        with tempfile.TemporaryDirectory() as d:
            k = min(o.certs, o.n)
            csrs = {i: csr_for(i, d) for i in range(1, k + 1)}
            for lv in levels:
                jobs = [(lambda i=i: r.call(r.sign_url, CERT, i, "POST", {"csr_pem": csrs[i]})) for i in range(1, k + 1)]
                res, wall = run(jobs, lv)
                line("cert", lv, res, wall)


if __name__ == "__main__":
    main()
