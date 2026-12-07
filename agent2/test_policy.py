import base64
import json
import os
import subprocess
import tempfile
import unittest

import ext_auth
import policy

NOW = 1_800_000_000
FUTURE = NOW + 600
PAST = NOW - 600
A = "ep-a.t42.vpn.1dome"
B = "ep-b.t42.vpn.1dome"
C = "ep-c.t42.vpn.1dome"
KEY_ID = "cp-policy-test"


def sh(*cmd, data=None):
    return subprocess.run(cmd, input=data, capture_output=True, check=True).stdout


class Keys:
    def __init__(self, tmp):
        self.priv = os.path.join(tmp, "p.key")
        self.pub = os.path.join(tmp, "p.pub")
        sh("openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", self.priv)
        sh("openssl", "ec", "-in", self.priv, "-pubout", "-out", self.pub)


def sign(obj, keys):
    body = json.dumps({k: v for k, v in obj.items() if k != "signature"}, sort_keys=True, separators=(",", ":")).encode()
    sig = sh("openssl", "dgst", "-sha384", "-sign", keys.priv, data=body)
    return {**obj, "signature": {"alg": "ECDSA-P384", "key_id": KEY_ID, "value": "b64:" + base64.b64encode(sig).decode()}}


def tenant(version=1, denied=()):
    return {"tenant_id": "t42", "scope": "tenant", "policy_version": version, "default_action": "allow",
            "denied_peers": [{"endpoint_id": "x", "ike_identity": i, "until": u} for i, u in denied]}


def endpoint(version=1, rules=(), groups=None):
    return {"tenant_id": "t42", "endpoint_id": A, "policy_version": version, "rules": list(rules), "groups": groups or {}}


class Base(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.keys = Keys(self.t.name)
        self.other = Keys(tempfile.mkdtemp())

    def tearDown(self):
        self.t.cleanup()


class CanonicalTest(unittest.TestCase):
    def test_order_does_not_matter(self):
        self.assertEqual(policy.canonical({"b": 1, "a": 2}), policy.canonical({"a": 2, "b": 1}))

    def test_signature_is_left_out(self):
        self.assertEqual(policy.canonical({"a": 1, "signature": {"value": "x"}}), policy.canonical({"a": 1}))

    def test_compact(self):
        self.assertEqual(policy.canonical({"a": [1, 2]}), b'{"a":[1,2]}')


class VerifyTest(Base):
    def test_good(self):
        self.assertTrue(policy.verify_signature(sign(tenant(), self.keys), self.keys.pub))

    def test_changed_content(self):
        o = sign(tenant(), self.keys)
        o["policy_version"] = 99
        self.assertFalse(policy.verify_signature(o, self.keys.pub))

    def test_wrong_key(self):
        self.assertFalse(policy.verify_signature(sign(tenant(), self.keys), self.other.pub))

    def test_no_signature(self):
        self.assertFalse(policy.verify_signature(tenant(), self.keys.pub))

    def test_bad_base64(self):
        o = sign(tenant(), self.keys)
        o["signature"]["value"] = "b64:!!!"
        self.assertFalse(policy.verify_signature(o, self.keys.pub))

    def test_missing_prefix(self):
        o = sign(tenant(), self.keys)
        o["signature"]["value"] = o["signature"]["value"][4:]
        self.assertFalse(policy.verify_signature(o, self.keys.pub))

    def test_signature_not_a_dict(self):
        o = tenant()
        o["signature"] = "x"
        self.assertFalse(policy.verify_signature(o, self.keys.pub))


class ParseTenantTest(unittest.TestCase):
    def test_live_entries_only(self):
        t = tenant(denied=[(B, FUTURE), (C, PAST)])
        self.assertEqual(policy.parse_tenant(t, NOW), {B})

    def test_empty(self):
        self.assertEqual(policy.parse_tenant(tenant(), NOW), set())

    def test_entry_without_identity(self):
        t = tenant()
        t["denied_peers"] = [{"endpoint_id": "x", "until": FUTURE}]
        with self.assertRaises(policy.PolicyError):
            policy.parse_tenant(t, NOW)


class ParseEndpointTest(unittest.TestCase):
    def test_none_means_no_rules(self):
        self.assertEqual(policy.parse_endpoint(None), {"allow_only": set(), "rules": [], "groups": {}})

    def test_group_deny_rule(self):
        e = endpoint(rules=[{"id": "g-1", "scope": "group:CORP-IT", "peer": "group:SCADA", "action": "deny"}])
        self.assertEqual(policy.parse_endpoint(e)["rules"], ["deny group:CORP-IT group:SCADA"])

    def test_endpoint_deny_rule(self):
        e = endpoint(rules=[{"id": "e-1", "scope": "endpoint:" + A, "peer": "endpoint:" + B, "action": "deny"}])
        self.assertEqual(policy.parse_endpoint(e)["rules"], ["deny endpoint:%s endpoint:%s" % (A, B)])

    def test_allow_only(self):
        e = endpoint(rules=[{"id": "e-2", "scope": "endpoint:" + A, "action": "allow_only", "peers": ["endpoint:" + B, "endpoint:" + C]}])
        self.assertEqual(policy.parse_endpoint(e)["allow_only"], {B, C})

    def test_groups_kept(self):
        e = endpoint(groups={A: ["CORP-IT"], B: ["SCADA"]})
        self.assertEqual(policy.parse_endpoint(e)["groups"], {A: ["CORP-IT"], B: ["SCADA"]})

    def test_unknown_action(self):
        e = endpoint(rules=[{"id": "x", "scope": "group:A", "peer": "group:B", "action": "permit"}])
        with self.assertRaises(policy.PolicyError):
            policy.parse_endpoint(e)


class RenderTest(unittest.TestCase):
    LOCAL = {"deny": {C}, "allow_only": set(), "rules": ["deny group:CORP-IT group:SCADA"], "groups": {A: ["CORP-IT"], B: ["SCADA"]}}

    def read_back(self, text):
        return [x for x in text.splitlines() if x.strip()]

    def test_file_names(self):
        self.assertEqual(set(policy.render_files(self.LOCAL)), {"peers.deny", "peers.allow-only", "policy.rules", "groups.map"})

    def test_decisions_match_the_policy_check(self):
        f = policy.render_files(self.LOCAL)
        rules = ext_auth.parse_rules(self.read_back(f["policy.rules"]))
        groups = ext_auth.group_map(self.read_back(f["groups.map"]))
        deny = set(self.read_back(f["peers.deny"]))
        allow = set(self.read_back(f["peers.allow-only"]))
        self.assertFalse(ext_auth.decide(A, B, deny, allow, rules, groups)[0])
        self.assertFalse(ext_auth.decide(A, C, deny, allow, rules, groups)[0])
        self.assertTrue(ext_auth.decide(A, "ep-x", deny, allow, rules, groups)[0])

    def test_empty_policy_gives_empty_files(self):
        f = policy.render_files(policy.build_local(set(), policy.parse_endpoint(None)))
        self.assertTrue(all(v.strip() == "" for v in f.values()))


class ApplyTest(Base):
    STATE = {"tenant_version": 3, "endpoint_version": 2}

    def pair(self, tv=3, ev=2, denied=(), rules=()):
        return sign(tenant(tv, denied), self.keys), sign(endpoint(ev, rules), self.keys)

    def test_good(self):
        t, e = self.pair(denied=[(B, FUTURE)])
        local, state = policy.apply_policy(t, e, self.keys.pub, self.STATE, NOW)
        self.assertEqual(local["deny"], {B})
        self.assertEqual(state, {"tenant_version": 3, "endpoint_version": 2})

    def test_newer_versions_are_recorded(self):
        t, e = self.pair(tv=5, ev=4)
        _, state = policy.apply_policy(t, e, self.keys.pub, self.STATE, NOW)
        self.assertEqual(state, {"tenant_version": 5, "endpoint_version": 4})

    def test_older_tenant_version_refused(self):
        t, e = self.pair(tv=2)
        with self.assertRaises(policy.PolicyError):
            policy.apply_policy(t, e, self.keys.pub, self.STATE, NOW)

    def test_older_endpoint_version_refused(self):
        t, e = self.pair(ev=1)
        with self.assertRaises(policy.PolicyError):
            policy.apply_policy(t, e, self.keys.pub, self.STATE, NOW)

    def test_bad_signature_refused(self):
        t, e = self.pair()
        t["policy_version"] = 9
        with self.assertRaises(policy.PolicyError):
            policy.apply_policy(t, e, self.keys.pub, self.STATE, NOW)

    def test_signed_by_another_key_refused(self):
        t, e = self.pair()
        with self.assertRaises(policy.PolicyError):
            policy.apply_policy(t, e, self.other.pub, self.STATE, NOW)

    def test_no_endpoint_file_is_fine(self):
        t, _ = self.pair()
        local, _ = policy.apply_policy(t, None, self.keys.pub, self.STATE, NOW)
        self.assertEqual(local["rules"], [])

    def test_wrong_scope_refused(self):
        t = tenant()
        t["scope"] = "endpoint"
        with self.assertRaises(policy.PolicyError):
            policy.apply_policy(sign(t, self.keys), None, self.keys.pub, self.STATE, NOW)

    def test_state_is_not_changed_in_place(self):
        t, e = self.pair(tv=5, ev=4)
        state = dict(self.STATE)
        policy.apply_policy(t, e, self.keys.pub, state, NOW)
        self.assertEqual(state, self.STATE)


class BackoffTest(unittest.TestCase):
    def test_first_values(self):
        self.assertEqual([policy.backoff(n) for n in range(6)], [1, 2, 4, 8, 16, 32])

    def test_never_above_a_minute(self):
        self.assertEqual([policy.backoff(n) for n in (6, 7, 20, 1000)], [60, 60, 60, 60])


if __name__ == "__main__":
    unittest.main()
