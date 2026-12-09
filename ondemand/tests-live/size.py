import math

LOOKUP_CPU_MS = 11.4
LOOKUP_CPU_RESUME_MS = 6.6
REGISTER_CPU_MS = 6.2
CERT_CPU_MS = 70.8
ENTRY_BYTES = 792
FULL_WRITE_S_PER_MILLION = 5.8
SWEEP_INTERVALS_S = (15, 300)
OPEN_TUNNELS = (2, 5)
SERIAL_MS_PER_TUNNEL = 30
STALL_S_PER_MILLION = 1.7

REG_PERIOD_S = 21600
CERT_LIFE_S = 86400
RENEW_FRACTION = 0.667
OPENS_PER_DAY = (5, 50)
PEAK_X = 3
DAY_S = 86400
RECOVERY_S = 600
NODE_VCPU = 8
UTIL_MIN = 0.70
UTIL_COMFORT = 0.40
SPARE = 1
ENDPOINTS = (1_000_000, 10_000_000)
MS = 1000.0
SERVER_SERIAL_MS = SERIAL_MS_PER_TUNNEL


def nodes(cores, util):
    return math.ceil(cores / (NODE_VCPU * util)) + SPARE


def row(n, opens):
    reg = n / REG_PERIOD_S
    cert = n / (CERT_LIFE_S * RENEW_FRACTION)
    look = n * opens / DAY_S
    steady_dir = (reg * REGISTER_CPU_MS + look * LOOKUP_CPU_MS) / MS
    peak_dir = (reg * REGISTER_CPU_MS + look * PEAK_X * LOOKUP_CPU_MS) / MS
    cert_cores = cert * CERT_CPU_MS / MS
    storm_rate = n / RECOVERY_S
    storm_cores = storm_rate * (REGISTER_CPU_MS) / MS
    naive_rate = n / 10
    return dict(n=n, opens=opens, reg=reg, cert=cert, look=look, peak_look=look * PEAK_X,
                steady_dir=steady_dir, peak_dir=peak_dir, cert_cores=cert_cores,
                storm_rate=storm_rate, storm_cores=storm_cores, naive_rate=naive_rate,
                naive_cores=naive_rate * REGISTER_CPU_MS / MS,
                dir_min=nodes(peak_dir, UTIL_MIN), dir_comfort=nodes(peak_dir, UTIL_COMFORT),
                sign_min=nodes(cert_cores, UTIL_MIN), sign_comfort=nodes(cert_cores, UTIL_COMFORT),
                mem_gb=n * ENTRY_BYTES / 2**30, write_s=n / 1e6 * FULL_WRITE_S_PER_MILLION)


def sweep_row(n, tunnels, interval_s, lookup_ms):
    rate = n * tunnels / interval_s
    cores = rate * lookup_ms / MS
    return rate, cores, nodes(cores, UTIL_MIN), nodes(cores, UTIL_COMFORT)


def main():
    print("inputs measured on one %d-vCPU VM (evidence/scale-2): lookup %.1f ms of CPU (%.1f ms with TLS session resumption), register %.1f ms, certificate %.1f ms, %d bytes of memory per endpoint, a full state write %.1f s per million entries" % (
        NODE_VCPU, LOOKUP_CPU_MS, LOOKUP_CPU_RESUME_MS, REGISTER_CPU_MS, CERT_CPU_MS, ENTRY_BYTES, FULL_WRITE_S_PER_MILLION))
    print("assumed: register every %d h, certificate renewed at %.0f%% of a %d h life, peak is %dx the average open rate, machines of %d vCPU, minimum run at %d%% busy, comfortable at %d%%, %d spare machine" % (
        REG_PERIOD_S // 3600, RENEW_FRACTION * 100, CERT_LIFE_S // 3600, PEAK_X, NODE_VCPU, UTIL_MIN * 100, UTIL_COMFORT * 100, SPARE))
    print("one endpoint re-checks its open tunnels one after the other at about %d ms each, so in %d s it can re-check %d tunnels" % (
        SERVER_SERIAL_MS, SWEEP_INTERVALS_S[0], SWEEP_INTERVALS_S[0] * MS / SERVER_SERIAL_MS))
    for n in ENDPOINTS:
        for opens in OPENS_PER_DAY:
            r = row(n, opens)
            print()
            print("%d endpoints, %d tunnel opens per endpoint per day" % (r["n"], r["opens"]))
            print("  registrations %.0f/s | lookups from opens %.0f/s average, %.0f/s at peak | certificates %.1f/s" % (r["reg"], r["look"], r["peak_look"], r["cert"]))
            print("  directory (EPM) cores for registrations and opens at peak %.1f -> machines: minimum %d, comfortable %d" % (r["peak_dir"], r["dir_min"], r["dir_comfort"]))
            print("  signer (CP) cores %.1f -> machines: minimum %d, comfortable %d" % (r["cert_cores"], r["sign_min"], r["sign_comfort"]))
            print("  state per directory copy: %.1f GB memory, a full state write takes %.0f s and stalls lookups for about %.0f s" % (r["mem_gb"], r["write_s"], n / 1e6 * STALL_S_PER_MILLION))
            print("  after an outage, endpoints retrying every 10 s as now: %.0f registrations/s (%.0f cores); with retries spread over %d min: %.0f/s (%.1f cores)" % (
                r["naive_rate"], r["naive_cores"], RECOVERY_S // 60, r["storm_rate"], r["storm_cores"]))
            print("  policy re-check, directory machines (minimum / comfortable) on top of the above:")
            for tunnels in OPEN_TUNNELS:
                for interval in SWEEP_INTERVALS_S:
                    for label, ms in (("as now", LOOKUP_CPU_MS), ("with session resumption", LOOKUP_CPU_RESUME_MS)):
                        rate, cores, lo, hi = sweep_row(n, tunnels, interval, ms)
                        print("    %d open tunnels per endpoint, every %3d s, %-24s %9.0f lookups/s, %7.1f cores -> %4d / %4d machines" % (tunnels, interval, label, rate, cores, lo, hi))


main()
