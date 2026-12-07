import json
import os
import sys
import time

DIR = "/etc/onedome"
DENY = DIR + "/peers.deny"
ALLOW_ONLY = DIR + "/peers.allow-only"
RULES = DIR + "/policy.rules"
GROUPS = DIR + "/groups.map"
HOOK = "/run/onedome/hook.events"
ENV_LOG = "/var/log/onedome/ext-auth.env.log"
DATE_ISO = "%Y-%m-%dT%H:%M:%S%z"
ACTION = "deny"
KINDS = ("endpoint", "group")
OK = 0
REFUSED = 1


class BadPolicy(Exception):
    pass


def read(path):
    try:
        with open(path) as f:
            return [x.strip() for x in f if x.strip() and not x.lstrip().startswith("#")]
    except FileNotFoundError:
        return []


def group_map(lines):
    out = {}
    for line in lines:
        parts = line.split()
        if len(parts) != 2:
            raise BadPolicy("bad group line: " + line)
        out[parts[0]] = set(parts[1].split(","))
    return out


def parse_ref(text, line):
    kind, sep, name = text.partition(":")
    if not sep or kind not in KINDS or not name:
        raise BadPolicy("bad reference in: " + line)
    return kind, name


def parse_rules(lines):
    out = []
    for line in lines:
        parts = line.split()
        if len(parts) != 3 or parts[0] != ACTION:
            raise BadPolicy("bad rule: " + line)
        out.append((parse_ref(parts[1], line), parse_ref(parts[2], line), line))
    return out


def matches(ref, ident, groups):
    kind, name = ref
    return name == ident if kind == "endpoint" else name in groups.get(ident, set())


def decide(local, peer, deny, allow_only, rules, groups):
    if peer in deny:
        return False, "tenant deny list"
    hits = [(r[2], r[0][0]) for r in rules
            if (matches(r[0], local, groups) and matches(r[1], peer, groups))
            or (matches(r[0], peer, groups) and matches(r[1], local, groups))]
    if hits:
        ordered = sorted(hits, key=lambda h: h[1] != "endpoint")
        return False, "rule: " + ordered[0][0]
    if allow_only and peer not in allow_only:
        return False, "not in allow-only list"
    return True, "allowed by default"


def append(path, text):
    try:
        with open(path, "a") as f:
            f.write(text)
    except OSError:
        pass


def main(env=os.environ):
    local, peer = env.get("IKE_LOCAL_ID", ""), env.get("IKE_REMOTE_ID", "")
    stamp = time.strftime(DATE_ISO)
    try:
        ok, why = decide(local, peer, set(read(DENY)), set(read(ALLOW_ONLY)),
                         parse_rules(read(RULES)), group_map(read(GROUPS)))
    except BadPolicy as e:
        ok, why = False, "policy file refused: " + str(e)
    append(ENV_LOG, "---- %s\nIKE_LOCAL_ID=%s\nIKE_REMOTE_ID=%s\nIKE_NAME=%s\nresult=%s (%s)\n" % (
        stamp, local, peer, env.get("IKE_NAME", ""), "accept" if ok else "refuse", why))
    if not ok:
        append(HOOK, json.dumps({"event": "peer_policy_denied", "peer_name": peer, "remote_id": peer}, separators=(",", ":")) + "\n")
    return OK if ok else REFUSED


if __name__ == "__main__":
    sys.exit(main())
