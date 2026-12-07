import json
import os
import unittest
from unittest import mock

import agent
import test_cycle as tc

NOW = tc.NOW
FUTURE = tc.FUTURE
A = tc.A
B = tc.B
TOK_A = tc.tpoll.TOK_A
POLL_S = 60
SHORT_POLL_S = 10
MANY_FAILS = 20


def lines(path):
    with open(path) as f:
        return [json.loads(x) for x in f if x.strip()]


class Looped(tc.Cycled):
    def loop(self, cycles, poll_s=POLL_S, **kw):
        self.slept = []
        self.logged = []
        count = [0]

        def sleep(n):
            self.slept.append(n)
            count[0] += 1

        cfg = {**self.cfg(**kw), "vici": self.sock, "cert": "unused", "local_id": A, "poll_s": poll_s}
        agent.run(cfg, sleep=sleep, clock=lambda: NOW, stop=lambda: count[0] >= cycles, out=self.logged.append)

    def events(self, name):
        return [x for x in self.logged if x["event"] == name]

    def status(self):
        with open("%s/status-%s.json" % (self.src, A)) as f:
            return json.load(f)


class ReportTest(Looped):
    def cfg2(self):
        return {**self.cfg(), "vici": self.sock, "cert": "unused", "local_id": A}

    def test_status_reaches_the_epm(self):
        state, _, _ = self.run_cycle()
        self.assertIsNone(agent.report(self.cfg2(), state, [], []))
        self.assertEqual(self.status()["status"], {"tenant_version": 1, "endpoint_version": 1})

    def test_errors_are_included(self):
        state, _, _ = self.run_cycle()
        agent.report(self.cfg2(), state, [], ["strongSwan: down"])
        self.assertEqual(self.status()["status"]["errors"], ["strongSwan: down"])

    def test_each_closed_tunnel_becomes_an_event(self):
        state, _, _ = self.run_cycle()
        agent.report(self.cfg2(), state, [("5", "denied : x"), ("6", "duplicate")], [])
        recs = lines(self.t.name + "/events.log")
        self.assertEqual([(r["from"], r["event"]["unique_id"], r["event"]["type"]) for r in recs],
                         [(A, "5", "tunnel_closed"), (A, "6", "tunnel_closed")])
        self.assertEqual(recs[0]["event"]["reason"], "denied : x")

    def test_epm_down_gives_a_message_not_an_exception(self):
        self.stop()
        self.assertIsNotNone(agent.report(self.cfg2(), agent.new_state(), [], []))

    def test_bad_token_gives_a_message(self):
        cfg = {**self.cfg2(), "token": "nope"}
        self.assertIsNotNone(agent.report(cfg, agent.new_state(), [], []))


class WaitTest(unittest.TestCase):
    def test_no_failures_waits_the_poll_time(self):
        self.assertEqual(agent.wait_s(POLL_S, 0), POLL_S)

    def test_failures_back_off(self):
        self.assertEqual([agent.wait_s(POLL_S, n) for n in (1, 2, 3, 4)], [1, 2, 4, 8])

    def test_never_longer_than_the_poll_time(self):
        self.assertEqual(agent.wait_s(SHORT_POLL_S, MANY_FAILS), SHORT_POLL_S)


class RunTest(Looped):
    def test_runs_the_asked_number_of_cycles(self):
        self.charon([])
        self.loop(3)
        self.assertEqual(self.slept, [POLL_S] * 3)
        self.assertEqual(len(self.events("cycle")), 3)

    def test_cycle_line_has_versions_and_counts(self):
        self.charon([])
        self.loop(1)
        self.assertEqual(self.events("cycle")[0], {"event": "cycle", "tenant_version": 1, "endpoint_version": 1,
                                                    "closed": 0, "errors": 0})

    def test_denied_tunnel_is_closed_logged_and_reported(self):
        self.serve_tenant(2, [(B, FUTURE)])
        self.charon([tc.sa("5")])
        self.loop(1)
        self.assertEqual(self.killed(), ["5"])
        self.assertEqual(self.events("closed")[0]["unique_id"], "5")
        self.assertEqual(lines(self.t.name + "/events.log")[0]["event"]["unique_id"], "5")

    def test_status_is_reported_every_cycle(self):
        self.charon([])
        self.loop(1)
        self.assertEqual(self.status()["status"]["tenant_version"], 1)

    def test_errors_back_off_then_recover(self):
        state = agent.new_state()
        bad = (state, [], ["x"])
        good = (state, [], [])
        with mock.patch.object(agent, "cycle", side_effect=[bad, bad, bad, good]):
            self.loop(4)
        self.assertEqual(self.slept, [1, 2, 4, POLL_S])

    def test_failures_are_logged(self):
        self.charon([])
        self.stop()
        self.loop(1)
        self.assertTrue(self.events("error"))
        self.assertEqual(self.slept, [1])

    def test_epm_down_is_one_error_in_the_cycle_line(self):
        self.stop()
        self.loop(1)
        self.assertEqual(self.events("cycle")[0]["errors"], 2)

    def test_a_bug_in_one_cycle_does_not_stop_the_loop(self):
        state = agent.new_state()
        with mock.patch.object(agent, "cycle", side_effect=[RuntimeError("boom"), (state, [], [])]):
            self.loop(2)
        self.assertEqual(len(self.events("cycle")), 2)
        self.assertIn("unexpected", self.events("error")[0]["error"])

    def test_state_carries_over_so_a_later_rule_applies(self):
        self.charon([tc.sa("5")])
        self.loop(1)
        self.assertEqual(self.killed(), [])
        self.serve_tenant(2, [(B, FUTURE)])
        self.logged = []
        self.fake.seen.clear()
        self.slept = []
        count = [0]
        cfg = {**self.cfg(), "vici": self.sock, "cert": "unused", "local_id": A, "poll_s": POLL_S}
        state_holder = {}
        real = agent.cycle

        def spy(c, st, now):
            state_holder["state"] = st
            return real(c, st, now)

        with mock.patch.object(agent, "cycle", spy):
            agent.run(cfg, sleep=lambda n: count.__setitem__(0, count[0] + 1), clock=lambda: NOW,
                      stop=lambda: count[0] >= 1, out=self.logged.append)
        self.assertEqual(self.killed(), ["5"])


class MainTest(unittest.TestCase):
    ARGS = ["--base", "https://epm:8444", "--token-file", "TOKFILE", "--pubkey", "k.pub",
            "--local-id", A, "--cert", "c.crt"]

    def token_file(self, d, text):
        path = os.path.join(d, "tok")
        with open(path, "w") as f:
            f.write(text)
        return path

    def args(self, d, text="secret\n", extra=()):
        return [self.token_file(d, text) if a == "TOKFILE" else a for a in self.ARGS] + list(extra)

    def test_builds_the_config(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d, mock.patch.object(agent, "run") as r:
            agent.main(self.args(d))
        cfg = r.call_args[0][0]
        self.assertEqual((cfg["token"], cfg["base"], cfg["pubkey"], cfg["local_id"], cfg["cert"]),
                         ("secret", "https://epm:8444", "k.pub", A, "c.crt"))

    def test_defaults(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d, mock.patch.object(agent, "run") as r:
            agent.main(self.args(d))
        cfg = r.call_args[0][0]
        self.assertEqual((cfg["dir"], cfg["poll_s"], cfg["vici"], cfg["ca"]),
                         (agent.DEFAULT_DIR, POLL_S, agent.vici_min.VICI_SOCKET, ""))

    def test_options_override_the_defaults(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d, mock.patch.object(agent, "run") as r:
            agent.main(self.args(d, extra=["--poll-s", "5", "--dir", "/x", "--ca", "ca.crt", "--vici", "/s"]))
        cfg = r.call_args[0][0]
        self.assertEqual((cfg["poll_s"], cfg["dir"], cfg["ca"], cfg["vici"]), (5, "/x", "ca.crt", "/s"))

    def test_grace_default_and_override(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d, mock.patch.object(agent, "run") as r:
            agent.main(self.args(d))
            agent.main(self.args(d, extra=["--grace-s", "9"]))
        self.assertEqual([c[0][0]["grace_s"] for c in r.call_args_list], [agent.DUPLICATE_GRACE_S, 9])

    def test_token_is_not_taken_from_the_command_line(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d, self.assertRaises(SystemExit):
            agent.main(self.args(d, extra=["--token-value", "x"]))

    def test_missing_required_option(self):
        with self.assertRaises(SystemExit):
            agent.main(["--base", "x"])

    def test_missing_token_file(self):
        with self.assertRaises(OSError):
            agent.main([a if a != "TOKFILE" else "/nonexistent/tok" for a in self.ARGS])


if __name__ == "__main__":
    unittest.main()
