import os, random, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "agent2"))
import backoff

ENDPOINTS = 100000
OUTAGES_S = (60, 600)
OLD_RETRY_S = 10
WINDOWS_S = (30, 60, 300)
AFTER_S = 60
SEED = 1


def old(n, outage, rnd):
    hits = []
    for _ in range(n):
        t = rnd.random() * OLD_RETRY_S
        while t < outage + AFTER_S:
            hits.append(t)
            if t >= outage:
                break
            t += OLD_RETRY_S
    return hits


def new(n, outage, rnd):
    hits = []
    for _ in range(n):
        t, f = rnd.random() * backoff.BASE_S, 0
        while t < outage + AFTER_S:
            hits.append(t)
            if t >= outage:
                break
            f += 1
            t += backoff.wait_s(f, rnd.random)
    return hits


def rate(hits, a, b):
    return sum(1 for h in hits if a <= h < b) / (b - a)


def main():
    for outage in OUTAGES_S:
        print("outage of %d s, %d endpoints" % (outage, ENDPOINTS))
        for name, fn in (("fixed 10 s retry (before)", old), ("backoff with jitter (now)", new)):
            hits = fn(ENDPOINTS, outage, random.Random(SEED))
            during = [rate(hits, a, min(a + 10, outage)) for a in range(0, outage, 10)]
            after = rate(hits, outage, outage + 10)
            print("  %-26s requests/s: first 10 s %7.0f, average over the outage %7.0f, last 10 s of outage %7.0f, first 10 s after recovery %7.0f" % (
                name, during[0], len([h for h in hits if h < outage]) / outage, during[-1], after))


main()
