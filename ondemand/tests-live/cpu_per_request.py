import os, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
TICKS = os.sysconf("SC_CLK_TCK")
MS = 1000.0
DIR_PORT = 18481
SIGN_PORT = 18482
N = 2000
REGISTERS = 2000
LOOKUPS = 2000
CERTS = 200
LEVEL = 8


def ticks(pid):
    p = open("/proc/%d/stat" % pid).read().rsplit(")", 1)[1].split()
    return int(p[11]) + int(p[12]) + int(p[13]) + int(p[14])


def serve(cmd, cwd, port):
    p = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            __import__("socket").create_connection(("127.0.0.1", port), timeout=1).close()
            return p
        except OSError:
            time.sleep(0.2)
    raise SystemExit("did not start")


def main():
    cp = sys.argv[1]
    root = os.path.join(HERE, "..")
    d = serve([sys.executable, "directory.py", "--dir", cp, "--sign-key", cp + "/policy-sign.key", "--bind", "127.0.0.1", "--port", str(DIR_PORT),
               "--tls-cert", cp + "/signer-tls.crt", "--tls-key", cp + "/signer-tls.key", "--policy-dir", cp + "/dir-policy",
               "--policy-pubkey", cp + "/policy-sign.pub"], root, DIR_PORT)
    s = serve([sys.executable, "signer.py", "--dir", cp, "--bind", "127.0.0.1", "--port", str(SIGN_PORT),
               "--tls-cert", cp + "/signer-tls.crt", "--tls-key", cp + "/signer-tls.key"], os.path.join(root, "..", "lifecycle"), SIGN_PORT)
    print("machine: %s | %d vCPU" % (os.uname().nodename, os.cpu_count()))
    print("started: %s UTC" % time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()))
    try:
        for what, srv, count in (("register", d, REGISTERS), ("lookup", d, LOOKUPS), ("cert", s, CERTS)):
            c0 = ticks(srv.pid)
            r = subprocess.run([sys.executable, os.path.join(HERE, "scale_cp.py"), "--cp", cp, "--dir-url", "https://127.0.0.1:%d" % DIR_PORT,
                                "--sign-url", "https://127.0.0.1:%d" % SIGN_PORT, "--n", str(N), "--only", what, "--levels", str(LEVEL),
                                "--lookups", str(LOOKUPS), "--certs", str(CERTS)], capture_output=True, text=True)
            cpu = (ticks(srv.pid) - c0) / TICKS
            row = [l for l in r.stdout.splitlines() if l.startswith(what)]
            print("%-9s %s" % (what, row[0] if row else r.stdout[-200:]))
            print("          server CPU (including child programs) %.2f s for %d requests = %.1f ms per request" % (cpu, count, cpu * MS / count))
    finally:
        for p in (d, s):
            p.terminate()
    print("finished: %s UTC" % time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()))


main()
