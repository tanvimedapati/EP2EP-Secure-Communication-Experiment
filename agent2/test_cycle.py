import os
import subprocess
import tempfile
import time
import unittest
from unittest import mock

import agent
import test_poll as tpoll
import test_vici as tv
import vici_min

A = tpoll.A
B = tpoll.B
C = "ep-c.t42.vpn.1dome"
NOW = tpoll.NOW
FUTURE = tpoll.FUTURE
RULE = tpoll.RULE
HOUR_S = 3600
DAY_S = 86400
TOLERANCE_S = 120
CERT_OK = NOW + HOUR_S
CERT_GONE = NOW - 1


def sa(uid, remote=B, initiator="yes", est="30", state="ESTABLISHED"):
    return ("t1-b", {"uniqueid": uid, "state": state, "local-id": A, "remote-id": remote,
                     "initiator": initiator, "established": est})


class Cycled(tpoll.Polled):
    def setUp(self):
        super().setUp()
        self.sock = self.t.name + "/charon.vici"
        self.fake = None
        self.cert_time = mock.patch.object(agent, "own_not_after", lambda path: CERT_OK)
        self.cert_time.start()

    def tearDown(self):
        self.cert_time.stop()
        if self.fake:
            self.fake.close()
        super().tearDown()

    def charon(self, sas=(), terminate=tv.OK):
        self.fake = tv.FakeCharon(self.sock, sas=list(sas), terminate=terminate)
        return self.fake

    def run_cycle(self, state=None, now=NOW, cert="unused", **kw):
        cfg = {**self.cfg(**kw), "vici": self.sock, "cert": cert, "local_id": A}
        return agent.cycle(cfg, state or agent.new_state(), now)

    def killed(self):
        return [m["ike-id"] for n, m in self.fake.seen if n == "terminate"]


class DenyTest(Cycled):
    def test_denied_peer_is_closed(self):
        self.serve_tenant(2, [(B, FUTURE)])
        self.charon([sa("5")])
        _, closed, errors = self.run_cycle()
        self.assertEqual((errors, [c[0] for c in closed]), ([], ["5"]))
        self.assertEqual(self.killed(), ["5"])
        self.assertTrue(closed[0][1].startswith("denied :"))

    def test_allowed_peer_is_left_alone(self):
        self.charon([sa("5")])
        _, closed, errors = self.run_cycle()
        self.assertEqual((closed, errors, self.killed()), ([], [], []))

    def test_only_the_denied_pair_is_closed(self):
        self.serve_tenant(2, [(B, FUTURE)])
        self.charon([sa("5"), sa("6", remote=C)])
        self.run_cycle()
        self.assertEqual(self.killed(), ["5"])

    def test_group_rule_closes_the_session(self):
        self.serve_endpoint(2, [RULE])
        self.charon([sa("5")])
        _, closed, _ = self.run_cycle()
        self.assertIn("deny group:CORP-IT group:SCADA", closed[0][1])

    def test_new_rule_closes_an_open_tunnel_on_the_next_cycle(self):
        self.charon([sa("5")])
        state, closed, _ = self.run_cycle()
        self.assertEqual(closed, [])
        self.serve_tenant(2, [(B, FUTURE)])
        _, closed, _ = self.run_cycle(state)
        self.assertEqual([c[0] for c in closed], ["5"])

    def test_connecting_session_is_not_touched(self):
        self.serve_tenant(2, [(B, FUTURE)])
        self.charon([sa("5", state="CONNECTING")])
        self.assertEqual(self.run_cycle()[1], [])


class ExpiryTest(Cycled):
    def test_own_certificate_expired_closes_everything(self):
        self.charon([sa("5"), sa("6", remote=C)])
        with mock.patch.object(agent, "own_not_after", lambda path: CERT_GONE):
            _, closed, _ = self.run_cycle()
        self.assertEqual(sorted(self.killed()), ["5", "6"])
        self.assertTrue(all(c[1].startswith("own certificate expired") for c in closed))

    def test_certificate_file_unreadable_is_an_error_but_denies_still_work(self):
        self.cert_time.stop()
        self.serve_tenant(2, [(B, FUTURE)])
        self.charon([sa("5")])
        _, closed, errors = self.run_cycle(cert=self.t.name + "/missing.crt")
        self.cert_time.start()
        self.assertEqual([c[0] for c in closed], ["5"])
        self.assertTrue(any(e.startswith("own certificate") for e in errors))


class DuplicateTest(Cycled):
    def test_two_sessions_for_one_pair_leave_one(self):
        self.charon([sa("5", initiator="yes"), sa("6", initiator="no")])
        _, closed, _ = self.run_cycle()
        self.assertEqual(self.killed(), ["6"])
        self.assertTrue(closed[0][1].startswith("duplicate"))


class GraceTest(Cycled):
    def test_reauth_overlap_is_not_closed(self):
        self.charon([sa("5", initiator="yes", est="100"), sa("6", initiator="no", est="1")])
        _, closed, _ = self.run_cycle()
        self.assertEqual((closed, self.killed()), ([], []))

    def test_the_same_pair_is_closed_once_both_are_settled(self):
        self.charon([sa("5", initiator="yes", est="100"), sa("6", initiator="no", est="30")])
        _, closed, _ = self.run_cycle()
        self.assertEqual(self.killed(), ["6"])

    def test_grace_can_be_set_in_the_config(self):
        self.charon([sa("5", initiator="yes", est="100"), sa("6", initiator="no", est="30")])
        cfg = {**self.cfg(), "vici": self.sock, "cert": "unused", "local_id": A, "grace_s": 60}
        _, closed, _ = agent.cycle(cfg, agent.new_state(), NOW)
        self.assertEqual(closed, [])


class FailureTest(Cycled):
    def test_no_policy_yet_means_strongswan_is_not_contacted(self):
        self.stop()
        state, closed, errors = self.run_cycle()
        self.assertEqual(closed, [])
        self.assertEqual(len(errors), 1)
        self.assertFalse(any("strongSwan" in e for e in errors))
        self.assertIsNone(state["local"])

    def test_strongswan_down_is_an_error(self):
        state, closed, errors = self.run_cycle()
        self.assertEqual(closed, [])
        self.assertTrue(errors[0].startswith("strongSwan:"))
        self.assertEqual(state["tenant_version"], 1)

    def test_terminate_failure_is_reported(self):
        self.serve_tenant(2, [(B, FUTURE)])
        self.charon([sa("5")], terminate={"success": "no", "errmsg": "no matching SAs"})
        _, closed, errors = self.run_cycle()
        self.assertEqual(closed, [])
        self.assertIn("no matching SAs", errors[0])

    def test_refused_policy_keeps_enforcing_the_old_one(self):
        self.serve_tenant(2, [(B, FUTURE)])
        self.charon([])
        state, _, _ = self.run_cycle()
        self.serve_tenant(1, [])
        self.fake.sas = [sa("5")]
        state, closed, errors = self.run_cycle(state)
        self.assertEqual([c[0] for c in closed], ["5"])
        self.assertTrue(any("older" in e for e in errors))

    def test_poll_failure_still_checks_sessions_with_the_old_policy(self):
        self.serve_tenant(2, [(B, FUTURE)])
        self.charon([])
        state, _, _ = self.run_cycle()
        self.stop()
        self.fake.sas = [sa("5")]
        _, closed, errors = self.run_cycle(state)
        self.assertEqual([c[0] for c in closed], ["5"])
        self.assertEqual(len(errors), 1)

    def test_deny_lapses_and_the_tunnel_is_left_alone(self):
        self.serve_tenant(2, [(B, NOW + 60)])
        self.charon([sa("5")])
        state, closed, _ = self.run_cycle(now=NOW)
        self.assertEqual(len(closed), 1)
        self.fake.seen.clear()
        _, closed, _ = self.run_cycle(state, now=NOW + 120)
        self.assertEqual(closed, [])


class OwnCertTest(unittest.TestCase):
    def test_reads_the_expiry_of_a_real_certificate(self):
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes",
                            "-keyout", d + "/k", "-out", d + "/c", "-subj", "/CN=x", "-days", "1"],
                           capture_output=True, check=True)
            got = agent.own_not_after(d + "/c")
        self.assertLess(abs(got - (time.time() + DAY_S)), TOLERANCE_S)

    def test_missing_file(self):
        with self.assertRaises(subprocess.CalledProcessError):
            agent.own_not_after("/nonexistent.crt")


if __name__ == "__main__":
    unittest.main()
