import base64
import json
import os
import subprocess
import tempfile

SIG_KEY = "signature"
B64_PREFIX = "b64:"
DIGEST = "-sha384"


class PolicyError(Exception):
    pass


def canonical(obj):
    body = {k: v for k, v in obj.items() if k != SIG_KEY}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def verify_signature(obj, pubkey_path):
    try:
        value = obj[SIG_KEY]["value"]
        if not value.startswith(B64_PREFIX):
            return False
        sig = base64.b64decode(value[len(B64_PREFIX):], validate=True)
        with tempfile.TemporaryDirectory() as tmp:
            sig_path = os.path.join(tmp, "s.der")
            body_path = os.path.join(tmp, "b.json")
            with open(sig_path, "wb") as f:
                f.write(sig)
            with open(body_path, "wb") as f:
                f.write(canonical(obj))
            r = subprocess.run(
                ["openssl", "dgst", DIGEST, "-verify", pubkey_path, "-signature", sig_path, body_path],
                capture_output=True,
            )
        return r.returncode == 0
    except Exception:
        return False
IDENTITY_KEY = "ike_identity"
UNTIL_KEY = "until"
DENIED_KEY = "denied_peers"
RULES_KEY = "rules"
GROUPS_KEY = "groups"
ENDPOINT_PREFIX = "endpoint:"
ACTION_DENY = "deny"
ACTION_ALLOW_ONLY = "allow_only"


def parse_tenant(obj, now):
    out = set()
    for entry in obj.get(DENIED_KEY, []):
        ident = entry.get(IDENTITY_KEY)
        if not ident:
            raise PolicyError("deny entry without identity")
        if entry.get(UNTIL_KEY, 0) > now:
            out.add(ident)
    return out


def strip_prefix(ref):
    if ref.startswith(ENDPOINT_PREFIX):
        return ref[len(ENDPOINT_PREFIX):]
    return ref


def parse_endpoint(obj):
    out = {"allow_only": set(), "rules": [], "groups": {}}
    if obj is None:
        return out
    for rule in obj.get(RULES_KEY, []):
        action = rule.get("action")
        if action == ACTION_DENY:
            out["rules"].append("%s %s %s" % (ACTION_DENY, rule["scope"], rule["peer"]))
        elif action == ACTION_ALLOW_ONLY:
            for peer in rule.get("peers", []):
                out["allow_only"].add(strip_prefix(peer))
        else:
            raise PolicyError("unknown action: %s" % action)
    out["groups"] = obj.get(GROUPS_KEY, {})
    return out
FILE_DENY = "peers.deny"
FILE_ALLOW_ONLY = "peers.allow-only"
FILE_RULES = "policy.rules"
FILE_GROUPS = "groups.map"
GROUP_SEP = ","


def build_local(denied, endpoint):
    return {
        "deny": set(denied),
        "allow_only": set(endpoint["allow_only"]),
        "rules": list(endpoint["rules"]),
        "groups": dict(endpoint["groups"]),
    }


def lines_text(lines):
    return "".join(line + "\n" for line in lines)


def render_files(local):
    group_lines = ["%s %s" % (ident, GROUP_SEP.join(groups)) for ident, groups in sorted(local["groups"].items())]
    return {
        FILE_DENY: lines_text(sorted(local["deny"])),
        FILE_ALLOW_ONLY: lines_text(sorted(local["allow_only"])),
        FILE_RULES: lines_text(local["rules"]),
        FILE_GROUPS: lines_text(group_lines),
    }
SCOPE_KEY = "scope"
SCOPE_TENANT = "tenant"
VERSION_KEY = "policy_version"
STATE_TENANT = "tenant_version"
STATE_ENDPOINT = "endpoint_version"
BACKOFF_MAX_S = 60
BACKOFF_BASE = 2


def check_file(obj, pubkey_path, last_version, name):
    if not verify_signature(obj, pubkey_path):
        raise PolicyError("%s file: bad signature" % name)
    version = obj.get(VERSION_KEY)
    if not isinstance(version, int) or version < last_version:
        raise PolicyError("%s file: version %s is older than %s" % (name, version, last_version))
    return version


def apply_policy(tenant, endpoint, pubkey_path, state, now):
    tenant_version = check_file(tenant, pubkey_path, state[STATE_TENANT], "tenant")
    if tenant.get(SCOPE_KEY) != SCOPE_TENANT:
        raise PolicyError("tenant file: wrong scope")
    endpoint_version = state[STATE_ENDPOINT]
    if endpoint is not None:
        endpoint_version = check_file(endpoint, pubkey_path, state[STATE_ENDPOINT], "endpoint")
    local = build_local(parse_tenant(tenant, now), parse_endpoint(endpoint))
    return local, {STATE_TENANT: tenant_version, STATE_ENDPOINT: endpoint_version}


def backoff(n):
    return min(BACKOFF_MAX_S, BACKOFF_BASE ** n)
