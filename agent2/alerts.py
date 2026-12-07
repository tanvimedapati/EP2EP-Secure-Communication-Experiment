import argparse
import calendar
import glob
import json
import os
import sys
import time

DATE_ISO = "%Y-%m-%dT%H:%M:%SZ"
MISS_AFTER_S = 60
MISSED_PCT = 5.0
FAIL_WINDOW_S = 900
FAIL_N = 5
INTERVAL_S = 15
TAIL_BYTES = 2_000_000
LEVEL = "CRITICAL"
KIND_MISSED = "missed_logins"
KIND_FAILED = "failed_logins"
UNKNOWN = "unknown"
STATUS_GLOB = "status-*.json"
NEVER = 0


def to_epoch(text):
    return calendar.timegm(time.strptime(text, DATE_ISO))


def read_active(tokens_path):
    with open(tokens_path) as f:
        return sorted(set(json.load(f).values()))


def read_last_seen(policy_dir):
    out = {}
    for path in glob.glob(os.path.join(policy_dir, STATUS_GLOB)):
        try:
            with open(path) as f:
                rec = json.load(f)
            out[rec["id"]] = to_epoch(rec["ts"])
        except (OSError, ValueError, KeyError):
            continue
    return out


def read_refusals(signer_log):
    try:
        size = os.path.getsize(signer_log)
        with open(signer_log, "rb") as f:
            f.seek(max(0, size - TAIL_BYTES))
            raw = f.read().decode(errors="replace")
    except OSError:
        return []
    out = []
    for line in raw.splitlines():
        if not line.startswith("{"):
            continue
        try:
            rec = json.loads(line)
            if rec.get("event") == "refused":
                out.append((to_epoch(rec["ts"]), rec.get("id", UNKNOWN)))
        except (ValueError, KeyError):
            continue
    return out


def evaluate(now, active, last_seen, refusals, miss_after_s=MISS_AFTER_S, missed_pct=MISSED_PCT,
             fail_window_s=FAIL_WINDOW_S, fail_n=FAIL_N):
    alerts = []
    if active:
        missed = sorted(i for i in active if now - last_seen.get(i, NEVER) > miss_after_s)
        pct = 100.0 * len(missed) / len(active)
        if pct > missed_pct:
            alerts.append({"level": LEVEL, "kind": KIND_MISSED, "missed": missed, "active": len(active),
                           "percent": round(pct, 1), "reading": "endpoints are silent, which looks like an outage"})
    recent = [who for ts, who in refusals if now - ts <= fail_window_s]
    if len(recent) > fail_n:
        by = {}
        for who in recent:
            by[who] = by.get(who, 0) + 1
        spread = len(by)
        reading = "failures come from one source" if spread == 1 else "failures are spread over %d sources, which looks like an attack" % spread
        alerts.append({"level": LEVEL, "kind": KIND_FAILED, "failures": len(recent), "window_s": fail_window_s,
                       "by_source": dict(sorted(by.items())), "reading": reading})
    return alerts


class Watcher:
    def __init__(self, tokens, policy_dir, signer_log, clock=time.time, **limits):
        self.tokens = tokens
        self.policy_dir = policy_dir
        self.signer_log = signer_log
        self.clock = clock
        self.limits = limits
        self.open = {}

    def step(self):
        now = self.clock()
        current = {a["kind"]: a for a in evaluate(now, read_active(self.tokens), read_last_seen(self.policy_dir),
                                                  read_refusals(self.signer_log), **self.limits)}
        events = []
        for kind, alert in current.items():
            if kind not in self.open:
                events.append({"event": "alert", **alert})
        for kind in self.open:
            if kind not in current:
                events.append({"event": "resolved", "kind": kind})
        self.open = current
        return events


def log_line(rec, out=None):
    line = json.dumps({"ts": time.strftime(DATE_ISO, time.gmtime()), **rec}, separators=(",", ":"))
    print(line, flush=True)
    if out:
        with open(out, "a") as f:
            f.write(line + "\n")


def main(argv=None):
    a = argparse.ArgumentParser()
    a.add_argument("--tokens", required=True)
    a.add_argument("--policy-dir", required=True)
    a.add_argument("--signer-log", required=True)
    a.add_argument("--out", default="")
    a.add_argument("--interval-s", type=int, default=INTERVAL_S)
    a.add_argument("--miss-after-s", type=int, default=MISS_AFTER_S)
    a.add_argument("--missed-pct", type=float, default=MISSED_PCT)
    a.add_argument("--fail-window-s", type=int, default=FAIL_WINDOW_S)
    a.add_argument("--fail-n", type=int, default=FAIL_N)
    o = a.parse_args(argv)
    w = Watcher(o.tokens, o.policy_dir, o.signer_log, miss_after_s=o.miss_after_s, missed_pct=o.missed_pct,
                fail_window_s=o.fail_window_s, fail_n=o.fail_n)
    log_line({"event": "watching", "interval_s": o.interval_s, "miss_after_s": o.miss_after_s,
              "missed_pct": o.missed_pct, "fail_window_s": o.fail_window_s, "fail_n": o.fail_n}, o.out)
    while True:
        try:
            for ev in w.step():
                log_line(ev, o.out)
        except (OSError, ValueError, KeyError) as e:
            log_line({"event": "error", "error": str(e)}, o.out)
        time.sleep(o.interval_s)


if __name__ == "__main__":
    sys.exit(main())
