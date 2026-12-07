import json, os, sys, time, statistics
sys.path.insert(0, os.getcwd())
import policy, sign_policy, ext_auth, plan
KEY = os.path.expanduser("~/vpnca/policy-sign.key"); PUB = os.path.expanduser("~/vpnca/policy-sign.pub")
NOW = int(time.time()); REPS = 5
def t(f, reps=REPS):
    xs = []
    for _ in range(reps):
        a = time.perf_counter(); r = f(); xs.append((time.perf_counter() - a) * 1000)
    return statistics.median(xs), r
print("%-7s %-10s %-10s %-12s %-12s %-12s %-14s %-14s" % ("entries", "tenant_KB", "sign_ms", "verify+parse", "render_ms", "decide_us", "plan_1000_ms", "policy_cycle_ms"))
for n in (10, 256, 4096, 10000):
    ids = ["ep-%d.t42.vpn.1dome" % i for i in range(n)]
    tenant = {"tenant_id": "t42", "scope": "tenant", "policy_version": 1, "default_action": "allow",
              "denied_peers": [{"endpoint_id": "ep-%d" % i, "ike_identity": ids[i], "until": NOW + 3600} for i in range(n)]}
    endpoint = {"tenant_id": "t42", "endpoint_id": "ep-a.t42.vpn.1dome", "policy_version": 1,
                "rules": [{"id": "g-%d" % i, "scope": "group:G%d" % i, "peer": "group:H%d" % i, "action": "deny"} for i in range(50)],
                "groups": {ids[i]: ["G%d" % (i % 50)] for i in range(n)}}
    ms_sign, st = t(lambda: sign_policy.sign(tenant, KEY), 3)
    se = sign_policy.sign(endpoint, KEY)
    kb = len(json.dumps(st)) / 1024
    ms_apply, res = t(lambda: policy.apply_policy(st, se, PUB, {"tenant_version": 0, "endpoint_version": 0}, NOW), 3)
    local = res[0]
    ms_render, files = t(lambda: policy.render_files(local))
    rules = ext_auth.parse_rules(local["rules"]); groups = {k: set(v) for k, v in local["groups"].items()}
    xs = []
    for i in range(2000):
        a = time.perf_counter(); ext_auth.decide("ep-a.t42.vpn.1dome", "peer-%d" % i, local["deny"], local["allow_only"], rules, groups); xs.append((time.perf_counter() - a) * 1e6)
    decide_us = statistics.median(xs)
    sess = [{"unique_id": str(i), "state": "ESTABLISHED", "conn": "c", "local_id": "ep-a.t42.vpn.1dome", "remote_id": ids[i % n], "initiator": True, "established_s": 100, "peer_cert_not_after": None} for i in range(1000)]
    ms_plan, _ = t(lambda: plan.plan(sess, "ep-a.t42.vpn.1dome", local, NOW, NOW + 600, 5))
    print("%-7d %-10.1f %-10.0f %-12.0f %-12.1f %-12.1f %-14.1f %-14.0f" % (n, kb, ms_sign, ms_apply, ms_render, decide_us, ms_plan, ms_apply + ms_render + ms_plan))
