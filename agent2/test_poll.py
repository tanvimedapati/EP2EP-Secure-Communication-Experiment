import json
import os
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

import agent
import epm
import policy
import test_policy as tp

A = tp.A
B = tp.B
TOK_A = "token-a"
TOK_B = "token-b"
LOCALHOST = "127.0.0.1"
FREE_PORT = 0
NO_CA = ""
NOW = tp.NOW
FUTURE = tp.FUTURE
GROUPS = {A: ["CORP-IT"], B: ["SCADA"]}
RULE = {"id": "g-1", "scope": "group:CORP-IT", "peer": "group:SCADA", "action": "deny"}
FILE_NAMES = {"peers.deny", "peers.allow-only", "policy.rules", "groups.map"}


def put(path, obj):
    with open(path, "w") as f:
        json.dump(obj, f)


def text(path):
    with open(path) as f:
        return f.read()


class Polled(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.src = self.t.name + "/served"
        self.out = self.t.name + "/etc"
        os.mkdir(self.src)
        os.mkdir(self.out)
        self.keys = tp.Keys(self.t.name)
        os.mkdir(self.t.name + "/other")
        self.other = tp.Keys(self.t.name + "/other")
        put(self.t.name + "/tokens.json", {TOK_A: A, TOK_B: B})
        self.serve_tenant()
        self.serve_endpoint()
        e = epm.Epm(self.t.name + "/tokens.json", self.src, self.t.name + "/events.log")
        self.srv = ThreadingHTTPServer((LOCALHOST, FREE_PORT), epm.make_handler(e))
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.stopped = False

    def tearDown(self):
        self.stop()
        self.t.cleanup()

    def stop(self):
        if not self.stopped:
            self.srv.shutdown()
            self.srv.server_close()
            self.stopped = True

    def cfg(self, token=TOK_A, pubkey=None, directory=None):
        return {"base": "http://%s:%d" % (LOCALHOST, self.port), "token": token, "ca": NO_CA,
                "pubkey": pubkey or self.keys.pub, "dir": directory or self.out}

    def serve_tenant(self, version=1, denied=(), keys=None):
        put(self.src + "/tenant.json", tp.sign(tp.tenant(version, denied), keys or self.keys))

    def serve_endpoint(self, version=1, rules=(), groups=GROUPS, keys=None):
        put("%s/endpoint-%s.json" % (self.src, A), tp.sign(tp.endpoint(version, rules, groups), keys or self.keys))

    def poll(self, state=None, now=NOW, **kw):
        return agent.poll_once(self.cfg(**kw), state or agent.new_state(), now)


class FirstPollTest(Polled):
    def test_files_are_written(self):
        state, changed, err = self.poll()
        self.assertEqual((changed, err), (True, None))
        self.assertEqual(set(os.listdir(self.out)), FILE_NAMES)

    def test_versions_and_etags_are_remembered(self):
        state, _, _ = self.poll()
        self.assertEqual((state["tenant_version"], state["endpoint_version"]), (1, 1))
        self.assertEqual((state["tenant_etag"], state["endpoint_etag"]), ('"1"', '"1"'))

    def test_groups_reach_the_group_file(self):
        self.poll()
        self.assertIn("%s CORP-IT" % A, text(self.out + "/groups.map"))

    def test_no_temporary_files_are_left(self):
        self.poll()
        self.assertFalse([n for n in os.listdir(self.out) if n.endswith(agent.TMP_SUFFIX)])

    def test_state_passed_in_is_not_changed(self):
        before = agent.new_state()
        self.poll(before)
        self.assertEqual(before, agent.new_state())


class NoChangeTest(Polled):
    def test_second_poll_changes_nothing(self):
        state, _, _ = self.poll()
        before = {n: os.stat(self.out + "/" + n).st_mtime_ns for n in FILE_NAMES}
        state2, changed, err = self.poll(state)
        self.assertEqual((changed, err), (False, None))
        self.assertEqual(state2["tenant_version"], 1)
        self.assertEqual(before, {n: os.stat(self.out + "/" + n).st_mtime_ns for n in FILE_NAMES})


class NewPolicyTest(Polled):
    def test_new_deny_is_written(self):
        state, _, _ = self.poll()
        self.serve_tenant(2, [(B, FUTURE)])
        state, changed, err = self.poll(state)
        self.assertEqual((changed, err, state["tenant_version"]), (True, None, 2))
        self.assertEqual(text(self.out + "/peers.deny").split(), [B])

    def test_new_group_rule_is_written(self):
        state, _, _ = self.poll()
        self.serve_endpoint(2, [RULE])
        state, changed, _ = self.poll(state)
        self.assertTrue(changed)
        self.assertEqual(text(self.out + "/policy.rules").strip(), "deny group:CORP-IT group:SCADA")

    def test_removing_the_rule_empties_the_file(self):
        self.serve_endpoint(2, [RULE])
        state, _, _ = self.poll()
        self.serve_endpoint(3, [])
        self.poll(state)
        self.assertEqual(text(self.out + "/policy.rules").strip(), "")

    def test_endpoint_file_removed_means_no_rules(self):
        self.serve_endpoint(2, [RULE])
        state, _, _ = self.poll()
        os.remove("%s/endpoint-%s.json" % (self.src, A))
        state, changed, err = self.poll(state)
        self.assertEqual((changed, err), (True, None))
        self.assertEqual(text(self.out + "/policy.rules").strip(), "")

    def test_endpoint_with_no_file_is_fine(self):
        _, changed, err = self.poll(token=TOK_B)
        self.assertEqual((changed, err), (True, None))


class ExpiryTest(Polled):
    def test_deny_entry_lapses_without_a_new_file(self):
        self.serve_tenant(1, [(B, NOW + 60)])
        state, _, _ = self.poll(now=NOW)
        self.assertEqual(text(self.out + "/peers.deny").split(), [B])
        state, changed, err = self.poll(state, now=NOW + 120)
        self.assertEqual((changed, err), (True, None))
        self.assertEqual(text(self.out + "/peers.deny").strip(), "")


class RefusalTest(Polled):
    def good(self):
        self.serve_endpoint(2, [RULE])
        state, _, _ = self.poll()
        return state, text(self.out + "/policy.rules")

    def assert_kept(self, state, rules):
        self.assertEqual(text(self.out + "/policy.rules"), rules)
        self.assertEqual(set(os.listdir(self.out)), FILE_NAMES)

    def test_bad_signature_keeps_the_old_policy(self):
        state, rules = self.good()
        self.serve_endpoint(3, [], keys=self.other)
        new, changed, err = self.poll(state)
        self.assertEqual((changed, new), (False, state))
        self.assertIn("signature", err)
        self.assert_kept(state, rules)

    def test_older_version_is_refused(self):
        state, rules = self.good()
        self.serve_endpoint(1, [])
        new, changed, err = self.poll(state)
        self.assertEqual((changed, new), (False, state))
        self.assertIn("older", err)
        self.assert_kept(state, rules)

    def test_tenant_file_missing(self):
        state, rules = self.good()
        os.remove(self.src + "/tenant.json")
        new, changed, err = self.poll(state)
        self.assertEqual((changed, new), (False, state))
        self.assertIn("tenant file missing", err)
        self.assert_kept(state, rules)

    def test_wrong_public_key(self):
        _, changed, err = self.poll(pubkey=self.other.pub)
        self.assertFalse(changed)
        self.assertIn("signature", err)
        self.assertEqual(os.listdir(self.out), [])

    def test_bad_token(self):
        _, changed, err = self.poll(token="nope")
        self.assertFalse(changed)
        self.assertIsNotNone(err)
        self.assertEqual(os.listdir(self.out), [])

    def test_server_gone_keeps_the_old_policy(self):
        state, rules = self.good()
        self.stop()
        new, changed, err = self.poll(state)
        self.assertEqual((changed, new), (False, state))
        self.assertIsNotNone(err)
        self.assert_kept(state, rules)

    def test_unwritable_directory(self):
        new, changed, err = self.poll(directory=self.t.name + "/missing")
        self.assertEqual((changed, new), (False, agent.new_state()))
        self.assertIsNotNone(err)

    def test_recovers_after_a_refusal(self):
        state, _ = self.good()
        self.serve_endpoint(1, [])
        state, _, err = self.poll(state)
        self.assertIsNotNone(err)
        self.serve_endpoint(4, [])
        state, changed, err = self.poll(state)
        self.assertEqual((changed, err, state["endpoint_version"]), (True, None, 4))


if __name__ == "__main__":
    unittest.main()
