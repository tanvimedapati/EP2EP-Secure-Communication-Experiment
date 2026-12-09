import json
import os
import subprocess
import tempfile
import unittest

import epcert
import backoff
import signer

LIFE_S = 360
ID_A = "ep-a.t42.vpn.1dome"
ID_B = "ep-b.t42.vpn.1dome"
TOK_A = "token-a"
TOK_B = "token-b"
NOW = 1_800_000_000
START = 1_000
END = 2_000


def sh(*cmd, out=None):
    p = subprocess.run(cmd, capture_output=True, check=True)
    if out:
        with open(out, "wb") as f:
            f.write(p.stdout)


class Env(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        d = self.t.name
        self.d = d
        sh("pki", "--gen", "--type", "ecdsa", "--size", "384", "--outform", "pem", out=d + "/ca.key")
        sh("pki", "--self", "--ca", "--lifetime", "2", "--in", d + "/ca.key", "--type", "ecdsa", "--dn", "C=IN, O=Test, CN=Test CA", "--outform", "pem", out=d + "/ca.crt")
        with open(d + "/tokens.json", "w") as f:
            json.dump({TOK_A: ID_A, TOK_B: ID_B}, f)
        self.deny = d + "/denied.txt"
        self.logs = []
        self.s = signer.Signer(d + "/ca.crt", d + "/ca.key", d + "/tokens.json", self.deny, LIFE_S, log=self.logs.append)

    def tearDown(self):
        self.t.cleanup()

    def ep(self, ident=ID_A, token=TOK_A):
        short = ident.split(".")[0]

        def transport(url, tok, csr, ca):
            return self.s.handle(signer.PATH, "Bearer " + tok, json.dumps({"csr_pem": csr.decode()}).encode())

        return epcert.Endpoint(ident, "u", token, self.d + "/ca.crt", "%s/%s.key" % (self.d, short), "%s/%s.crt" % (self.d, short), "true", transport)


class DueTest(unittest.TestCase):
    def test_before(self):
        self.assertFalse(epcert.due(START + 600, START, END, 0.667))

    def test_at(self):
        self.assertTrue(epcert.due(START + 667, START, END, 0.667))


class SignerTest(Env):
    def test_issues_for_the_token_identity(self):
        e = self.ep()
        self.assertTrue(e.renew())
        c = e.current()
        self.assertAlmostEqual(c["not_after_ts"] - c["not_before_ts"], LIFE_S + signer.BACKDATE_S, delta=2)
        self.assertEqual(c["cn"], ID_A)

    def test_cert_verifies_against_the_ca(self):
        e = self.ep()
        e.renew()
        sh("pki", "--verify", "--in", e.cert, "--cacert", self.d + "/ca.crt")

    def test_bad_token(self):
        code, _ = self.s.handle(signer.PATH, "Bearer nope", b"{}")
        self.assertEqual(code, 401)

    def test_no_auth_header(self):
        code, _ = self.s.handle(signer.PATH, "", b"{}")
        self.assertEqual(code, 401)

    def test_wrong_path(self):
        code, _ = self.s.handle("/x", "Bearer " + TOK_A, b"{}")
        self.assertEqual(code, 404)

    def test_request_for_another_identity_is_refused(self):
        e = self.ep(ID_B, TOK_A)
        self.assertFalse(e.renew())
        self.assertFalse(os.path.exists(e.cert))

    def test_denied_identity_is_refused(self):
        with open(self.deny, "w") as f:
            f.write(ID_A + "\n")
        e = self.ep()
        self.assertFalse(e.renew())
        self.assertFalse(os.path.exists(e.cert))
        self.assertEqual(self.logs[-1]["why"], "denied")

    def test_other_identity_unaffected_by_deny(self):
        with open(self.deny, "w") as f:
            f.write(ID_A + "\n")
        self.assertTrue(self.ep(ID_B, TOK_B).renew())

    def test_garbage_body(self):
        code, _ = self.s.handle(signer.PATH, "Bearer " + TOK_A, b"not json")
        self.assertEqual(code, 400)

    def test_garbage_csr(self):
        code, _ = self.s.handle(signer.PATH, "Bearer " + TOK_A, json.dumps({"csr_pem": "junk"}).encode())
        self.assertEqual(code, 400)

    def test_log_has_no_token_or_key(self):
        self.ep().renew()
        text = json.dumps(self.logs)
        self.assertNotIn(TOK_A, text)
        self.assertNotIn("PRIVATE", text)


class EndpointTest(Env):
    def test_needs_when_missing(self):
        self.assertTrue(self.ep().needs(NOW))

    def test_not_needed_right_after_install(self):
        e = self.ep()
        e.renew()
        self.assertFalse(e.needs(e.current()["not_before_ts"] + 10))

    def test_needed_after_the_fraction(self):
        e = self.ep()
        e.renew()
        c = e.current()
        self.assertTrue(e.needs(c["not_before_ts"] + 0.7 * (c["not_after_ts"] - c["not_before_ts"])))

    def test_key_is_kept_across_renewals(self):
        e = self.ep()
        e.renew()
        with open(e.key) as f:
            first = f.read()
        e.renew()
        with open(e.key) as f:
            self.assertEqual(first, f.read())

    def test_key_mode(self):
        e = self.ep()
        e.renew()
        self.assertEqual(os.stat(e.key).st_mode & 0o777, epcert.KEY_MODE)

    def test_new_cert_replaces_old(self):
        e = self.ep()
        e.renew()
        first = e.current()
        self.s.clock = lambda: NOW
        e.renew()
        self.assertGreater(e.current()["not_after_ts"], first["not_after_ts"])

    def test_loop_renews_once_then_waits(self):
        e = self.ep()
        calls = {"n": 0, "sleeps": []}

        def stop():
            calls["n"] += 1
            return calls["n"] > 3

        e.loop(stop=stop, sleep=calls["sleeps"].append, clock=lambda: e.current()["not_before_ts"] + 10 if e.current() else NOW)
        self.assertEqual(calls["sleeps"], [epcert.CHECK_S] * 3)
        self.assertIsNotNone(e.current())

    def test_loop_retries_fast_after_refusal(self):
        with open(self.deny, "w") as f:
            f.write(ID_A + "\n")
        e = self.ep()
        sleeps = []
        n = {"i": 0}

        def stop():
            n["i"] += 1
            return n["i"] > 2

        e.loop(stop=stop, sleep=sleeps.append, clock=lambda: NOW, rand=lambda: 1.0)
        self.assertEqual(sleeps, [backoff.BASE_S, backoff.BASE_S * backoff.FACTOR])

    def test_loop_forgets_failures_after_a_renewal(self):
        e = self.ep()
        results = iter([False, False, True, False])
        e.renew = lambda: next(results)
        sleeps = []
        e.loop(stop=lambda: len(sleeps) >= 4, sleep=sleeps.append, clock=lambda: NOW, rand=lambda: 1.0)
        self.assertEqual(sleeps, [backoff.BASE_S, backoff.BASE_S * backoff.FACTOR, epcert.CHECK_S, backoff.BASE_S])

    def test_load_command_failure_is_not_hidden(self):
        e = self.ep()
        e.load_cmd = "false"
        with self.assertRaises(RuntimeError):
            e.renew()


if __name__ == "__main__":
    unittest.main()
