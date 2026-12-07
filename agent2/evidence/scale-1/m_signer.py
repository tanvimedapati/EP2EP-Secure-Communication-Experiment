import json, os, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, os.getcwd())
import signer
N = 160
d = tempfile.mkdtemp(prefix="signload-")
PKI = "/opt/ss-master/bin/pki" if os.path.exists("/opt/ss-master/bin/pki") else "pki"
open(d + "/ca.key", "wb").write(subprocess.run([PKI, "--gen", "--type", "ecdsa", "--size", "384", "--outform", "pem"], capture_output=True, check=True).stdout)
open(d + "/ca.crt", "wb").write(subprocess.run([PKI, "--self", "--ca", "--in", d + "/ca.key", "--dn", "CN=Throwaway Load CA", "--lifetime", "1", "--outform", "pem"], capture_output=True, check=True).stdout)
open(d + "/denied.txt", "w").close()
tokens, csrs = {}, {}
subprocess.run(["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", d + "/k.pem"], check=True)
for i in range(N):
    ident = "ep-%d.t42.vpn.1dome" % i
    tokens["t%d" % i] = ident
    csrs["t%d" % i] = subprocess.run(["openssl", "req", "-new", "-key", d + "/k.pem", "-subj", "/CN=" + ident], capture_output=True, check=True).stdout
json.dump(tokens, open(d + "/tokens.json", "w"))
s = signer.Signer(d + "/ca.crt", d + "/ca.key", d + "/tokens.json", d + "/denied.txt", 1500)
def one(k):
    a = time.perf_counter()
    code, _ = s.handle(signer.PATH, "Bearer " + k, json.dumps({"csr_pem": csrs[k].decode()}).encode())
    return code, (time.perf_counter() - a) * 1000
print("nproc", os.cpu_count())
for workers in (1, 4, 8):
    t0 = time.time()
    with ThreadPoolExecutor(workers) as ex:
        res = list(ex.map(one, list(tokens)))
    dt = time.time() - t0
    lat = sorted(r[1] for r in res)
    print("workers %d : %d certificates in %.1f s = %.1f per second, median %.0f ms, p99 %.0f ms, failures %d" % (workers, N, dt, N / dt, lat[len(lat)//2], lat[int(len(lat)*.99)], sum(1 for r in res if r[0] != 200)))
