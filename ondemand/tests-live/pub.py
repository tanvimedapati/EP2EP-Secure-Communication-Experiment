import json, os, re, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "agent2"))
import sign_policy
POLICY = os.path.expanduser(os.environ["POLICY_DIR"])
KEY = os.path.expanduser(os.environ["POLICY_KEY"])
TENANT = os.environ["TENANT"]
SHORT_RE = re.compile(r"@([a-z])")
DENY_FOR_S = 3600


def put(name, obj):
    tmp = os.path.join(POLICY, name + ".tmp")
    with open(tmp, "w") as f:
        json.dump(sign_policy.sign(obj, KEY), f, indent=2)
        f.write("\n")
    os.replace(tmp, os.path.join(POLICY, name))


def as_rule(n, text):
    action, scope, peer = text.split()
    return {"id": "r-%d" % n, "scope": scope, "peer": peer, "action": action}


def current(ident):
    with open(os.path.join(POLICY, "endpoint-%s.json" % ident)) as f:
        return json.load(f)["policy_version"]


def endpoint(ident, version, rules, groups):
    rules = [as_rule(n, r) for n, r in enumerate(rules, 1)]
    put("endpoint-%s.json" % ident, {"tenant_id": TENANT, "endpoint_id": ident, "policy_version": version, "rules": rules, "groups": groups})


def tenant(version, denied):
    peers = [{"endpoint_id": i.split(".")[0], "ike_identity": i, "until": int(time.time()) + DENY_FOR_S} for i in denied]
    put("tenant.json", {"tenant_id": TENANT, "scope": "tenant", "policy_version": version, "default_action": "allow", "denied_peers": peers})


def full(text):
    return SHORT_RE.sub(lambda m: "ep-%s.%s.vpn.1dome" % (m.group(1), TENANT), text)


if __name__ == "__main__":
    argv = [full(a) for a in sys.argv[1:]]
    kind = argv[0]
    version = current(kind) + 1 if argv[1] == "next" else int(argv[1])
    if kind == "tenant":
        tenant(version, argv[2:])
    else:
        endpoint(kind, version, json.loads(argv[2]) if len(argv) > 2 else [], json.loads(argv[3]) if len(argv) > 3 else {})
