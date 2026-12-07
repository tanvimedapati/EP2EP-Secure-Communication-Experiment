import json
import os
import subprocess
import tempfile
import unittest

import epm
import policy
import sign_policy

A = "ep-a.t42.vpn.1dome"
B = "ep-b.t42.vpn.1dome"
TOK_A = "token-a"
TOK_B = "token-b"
AUTH_A = "Bearer " + TOK_A
AUTH_B = "Bearer " + TOK_B
NOW = 1_800_000_000


def sh(*cmd):
    subprocess.run(cmd, capture_output=True, check=True)


def put(path, obj):
    with open(path, "w") as f:
        json.dump(obj, f)


class Env(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        d = self.t.name
        self.d = d
        self.events = d + "/events.log"
        put(d + "/tokens.json", {TOK_A: A, TOK_B: B})
        self.logs = []
        self.e = epm.Epm(d + "/tokens.json", d, self.events, clock=lambda: NOW, log=self.logs.append)
        put(d + "/tenant.json", {"scope": "tenant", "policy_version": 4})
        put(d + "/endpoint-%s.json" % A, {"endpoint_id": A, "policy_version": 7})

    def tearDown(self):
        self.t.cleanup()


class AuthTest(Env):
    def test_no_token(self):
        self.assertEqual(self.e.handle("GET", epm.PATH_TENANT, "")[0], 401)

    def test_wrong_token(self):
        self.assertEqual(self.e.handle("GET", epm.PATH_TENANT, "Bearer nope")[0], 401)

    def test_refusal_is_logged(self):
        self.e.handle("GET", epm.PATH_TENANT, "")
        self.assertEqual(self.logs[0]["why"], "bad token")


class FetchTest(Env):
    def test_tenant_file(self):
        code, h, body = self.e.handle("GET", epm.PATH_TENANT, AUTH_A)
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["policy_version"], 4)
        self.assertEqual(h["ETag"], '"4"')
        self.assertEqual(h["X-Policy-Version"], "4")

    def test_endpoint_file_is_the_callers_own(self):
        code, _, body = self.e.handle("GET", epm.PATH_ENDPOINT, AUTH_A)
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["endpoint_id"], A)

    def test_endpoint_without_a_file_is_404(self):
        self.assertEqual(self.e.handle("GET", epm.PATH_ENDPOINT, AUTH_B)[0], 404)

    def test_same_etag_gives_304_and_no_body(self):
        code, _, body = self.e.handle("GET", epm.PATH_TENANT, AUTH_A, '"4"')
        self.assertEqual((code, body), (304, b""))

    def test_old_etag_gives_the_file(self):
        self.assertEqual(self.e.handle("GET", epm.PATH_TENANT, AUTH_A, '"3"')[0], 200)

    def test_file_is_served_as_stored(self):
        with open(self.d + "/tenant.json", "rb") as f:
            raw = f.read()
        self.assertEqual(self.e.handle("GET", epm.PATH_TENANT, AUTH_A)[2], raw)

    def test_new_version_is_served_after_the_file_changes(self):
        put(self.d + "/tenant.json", {"scope": "tenant", "policy_version": 5})
        code, h, _ = self.e.handle("GET", epm.PATH_TENANT, AUTH_A, '"4"')
        self.assertEqual((code, h["ETag"]), (200, '"5"'))

    def test_unknown_path(self):
        self.assertEqual(self.e.handle("GET", "/v1/vpn/other", AUTH_A)[0], 404)

    def test_wrong_method(self):
        self.assertEqual(self.e.handle("POST", epm.PATH_TENANT, AUTH_A)[0], 404)


class EventTest(Env):
    def test_event_is_stored_with_sender_and_time(self):
        body = json.dumps({"type": "peer_policy_denied", "peer": B}).encode()
        self.assertEqual(self.e.handle("POST", epm.PATH_EVENTS, AUTH_A, body=body)[0], 202)
        with open(self.events) as f:
            rec = json.load(f)
        self.assertEqual(rec["from"], A)
        self.assertEqual(rec["event"]["peer"], B)
        self.assertEqual(rec["ts"], "2027-01-15T08:00:00Z")

    def test_two_events_make_two_lines(self):
        for _ in range(2):
            self.e.handle("POST", epm.PATH_EVENTS, AUTH_A, body=b"{}")
        with open(self.events) as f:
            self.assertEqual(len(f.read().splitlines()), 2)

    def test_not_json(self):
        self.assertEqual(self.e.handle("POST", epm.PATH_EVENTS, AUTH_A, body=b"x")[0], 400)

    def test_not_an_object(self):
        self.assertEqual(self.e.handle("POST", epm.PATH_EVENTS, AUTH_A, body=b"[1]")[0], 400)

    def test_nothing_stored_for_a_bad_event(self):
        self.e.handle("POST", epm.PATH_EVENTS, AUTH_A, body=b"x")
        self.assertFalse(os.path.exists(self.events))


class StatusTest(Env):
    def send(self, obj, auth=AUTH_A):
        return self.e.handle("POST", epm.PATH_STATUS, auth, body=json.dumps(obj).encode())[0]

    def stored(self, ident):
        with open(self.d + "/status-%s.json" % ident) as f:
            return json.load(f)

    def test_status_is_stored_for_the_sender(self):
        self.assertEqual(self.send({"tenant_version": 4, "endpoint_version": 7}), 202)
        rec = self.stored(A)
        self.assertEqual(rec["status"], {"tenant_version": 4, "endpoint_version": 7})
        self.assertEqual(rec["ts"], "2027-01-15T08:00:00Z")

    def test_newer_status_replaces_older(self):
        self.send({"tenant_version": 4, "endpoint_version": 7})
        self.send({"tenant_version": 5, "endpoint_version": 7, "error": "x"})
        self.assertEqual(self.stored(A)["status"]["tenant_version"], 5)

    def test_each_endpoint_has_its_own_status(self):
        self.send({"tenant_version": 4, "endpoint_version": 7})
        self.send({"tenant_version": 3, "endpoint_version": 0}, AUTH_B)
        self.assertEqual(self.stored(B)["status"]["tenant_version"], 3)
        self.assertEqual(self.stored(A)["status"]["tenant_version"], 4)

    def test_missing_version_refused(self):
        self.assertEqual(self.send({"tenant_version": 4}), 400)

    def test_version_must_be_a_number(self):
        self.assertEqual(self.send({"tenant_version": "4", "endpoint_version": 7}), 400)

    def test_not_json(self):
        self.assertEqual(self.e.handle("POST", epm.PATH_STATUS, AUTH_A, body=b"x")[0], 400)

    def test_bad_status_stores_nothing(self):
        self.send({"tenant_version": 4})
        self.assertFalse(os.path.exists(self.d + "/status-%s.json" % A))

    def test_needs_a_token(self):
        self.assertEqual(self.e.handle("POST", epm.PATH_STATUS, "", body=b"{}")[0], 401)


class SignTest(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.key = self.t.name + "/k.key"
        self.pub = self.t.name + "/k.pub"
        sh("openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", self.key)
        sh("openssl", "ec", "-in", self.key, "-pubout", "-out", self.pub)

    def tearDown(self):
        self.t.cleanup()

    def test_signed_file_passes_the_agents_check(self):
        o = sign_policy.sign({"scope": "tenant", "policy_version": 1}, self.key)
        self.assertTrue(policy.verify_signature(o, self.pub))

    def test_signature_fields(self):
        o = sign_policy.sign({"policy_version": 1}, self.key)
        self.assertEqual(o["signature"]["alg"], "ECDSA-P384")
        self.assertTrue(o["signature"]["value"].startswith("b64:"))

    def test_signing_again_replaces_the_old_signature(self):
        o = sign_policy.sign({"policy_version": 1}, self.key)
        o["policy_version"] = 2
        self.assertTrue(policy.verify_signature(sign_policy.sign(o, self.key), self.pub))

    def test_edit_after_signing_is_caught(self):
        o = sign_policy.sign({"policy_version": 1}, self.key)
        o["policy_version"] = 2
        self.assertFalse(policy.verify_signature(o, self.pub))


if __name__ == "__main__":
    unittest.main()
