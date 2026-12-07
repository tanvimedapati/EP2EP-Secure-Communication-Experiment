import json
import os
import tempfile
import unittest

import alerts

NOW = 1_800_000_000
A = "ep-a.t42.vpn.1dome"
B = "ep-b.t42.vpn.1dome"
C = "ep-c.t42.vpn.1dome"
FRESH = NOW - 5
STALE = NOW - 600
MISS_S = 60
WINDOW_S = 900


def iso(t):
    import time
    return time.strftime(alerts.DATE_ISO, time.gmtime(t))


def kinds(result):
    return sorted(a["kind"] for a in result)


class MissedTest(unittest.TestCase):
    def test_all_reporting_is_quiet(self):
        self.assertEqual(alerts.evaluate(NOW, [A, B], {A: FRESH, B: FRESH}, []), [])

    def test_one_silent_of_two_is_critical(self):
        r = alerts.evaluate(NOW, [A, B], {A: FRESH, B: STALE}, [])
        self.assertEqual(kinds(r), ["missed_logins"])
        self.assertEqual((r[0]["missed"], r[0]["percent"], r[0]["level"]), ([B], 50.0, "CRITICAL"))

    def test_never_seen_counts_as_missed(self):
        r = alerts.evaluate(NOW, [A, B], {A: FRESH}, [])
        self.assertEqual(r[0]["missed"], [B])

    def test_exactly_at_the_limit_is_not_missed(self):
        self.assertEqual(alerts.evaluate(NOW, [A], {A: NOW - MISS_S}, [], miss_after_s=MISS_S), [])

    def test_just_past_the_limit_is_missed(self):
        self.assertEqual(kinds(alerts.evaluate(NOW, [A], {A: NOW - MISS_S - 1}, [], miss_after_s=MISS_S)), ["missed_logins"])

    def test_percentage_must_pass_the_threshold(self):
        active = ["e%d" % i for i in range(100)]
        seen = {e: FRESH for e in active}
        seen["e0"] = STALE
        self.assertEqual(alerts.evaluate(NOW, active, seen, [], missed_pct=5.0), [])
        seen["e1"] = STALE
        seen["e2"] = STALE
        seen["e3"] = STALE
        seen["e4"] = STALE
        self.assertEqual(alerts.evaluate(NOW, active, seen, [], missed_pct=5.0), [])
        seen["e5"] = STALE
        self.assertEqual(kinds(alerts.evaluate(NOW, active, seen, [], missed_pct=5.0)), ["missed_logins"])

    def test_no_active_endpoints(self):
        self.assertEqual(alerts.evaluate(NOW, [], {}, []), [])

    def test_reading_says_outage(self):
        r = alerts.evaluate(NOW, [A], {A: STALE}, [])
        self.assertIn("outage", r[0]["reading"])


class FailedTest(unittest.TestCase):
    def refusals(self, n, who=B, age=10):
        return [(NOW - age, who)] * n

    def test_at_the_limit_is_quiet(self):
        self.assertEqual(alerts.evaluate(NOW, [A], {A: FRESH}, self.refusals(5), fail_n=5), [])

    def test_over_the_limit_is_critical(self):
        r = alerts.evaluate(NOW, [A], {A: FRESH}, self.refusals(6), fail_n=5)
        self.assertEqual(kinds(r), ["failed_logins"])
        self.assertEqual((r[0]["failures"], r[0]["by_source"]), (6, {B: 6}))

    def test_old_failures_do_not_count(self):
        self.assertEqual(alerts.evaluate(NOW, [A], {A: FRESH}, self.refusals(20, age=WINDOW_S + 1), fail_window_s=WINDOW_S), [])

    def test_failure_exactly_at_the_window_edge_counts(self):
        r = alerts.evaluate(NOW, [A], {A: FRESH}, self.refusals(6, age=WINDOW_S), fail_window_s=WINDOW_S, fail_n=5)
        self.assertEqual(kinds(r), ["failed_logins"])

    def test_one_source_reading(self):
        r = alerts.evaluate(NOW, [A], {A: FRESH}, self.refusals(6), fail_n=5)
        self.assertIn("one source", r[0]["reading"])

    def test_spread_reading(self):
        refs = self.refusals(3, B) + self.refusals(3, C)
        r = alerts.evaluate(NOW, [A], {A: FRESH}, refs, fail_n=5)
        self.assertIn("spread over 2", r[0]["reading"])
        self.assertIn("attack", r[0]["reading"])

    def test_both_kinds_at_once(self):
        r = alerts.evaluate(NOW, [A, B], {A: FRESH, B: STALE}, self.refusals(9), fail_n=5)
        self.assertEqual(kinds(r), ["failed_logins", "missed_logins"])


class ReadTest(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.d = self.t.name

    def tearDown(self):
        self.t.cleanup()

    def write(self, name, text):
        with open(os.path.join(self.d, name), "w") as f:
            f.write(text)
        return os.path.join(self.d, name)

    def test_active_from_tokens(self):
        p = self.write("tokens.json", json.dumps({"t1": A, "t2": B, "t3": A}))
        self.assertEqual(alerts.read_active(p), [A, B])

    def test_last_seen_from_status_files(self):
        self.write("status-a.json", json.dumps({"ts": iso(NOW - 7), "id": A, "status": {}}))
        self.write("status-b.json", json.dumps({"ts": iso(NOW - 70), "id": B, "status": {}}))
        self.assertEqual(alerts.read_last_seen(self.d), {A: NOW - 7, B: NOW - 70})

    def test_broken_status_file_is_skipped(self):
        self.write("status-a.json", "not json")
        self.write("status-b.json", json.dumps({"ts": iso(NOW), "id": B}))
        self.assertEqual(alerts.read_last_seen(self.d), {B: NOW})

    def test_refusals_from_the_signer_log(self):
        log = self.write("signer.log", "\n".join([
            json.dumps({"ts": iso(NOW - 3), "event": "issued", "id": A}),
            json.dumps({"ts": iso(NOW - 2), "event": "refused", "id": B, "why": "denied"}),
            json.dumps({"ts": iso(NOW - 1), "event": "refused", "why": "bad token"}),
            "plain text line", ""]))
        self.assertEqual(alerts.read_refusals(log), [(NOW - 2, B), (NOW - 1, "unknown")])

    def test_missing_signer_log(self):
        self.assertEqual(alerts.read_refusals(self.d + "/none.log"), [])


class WatcherTest(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.d = self.t.name
        self.now = [NOW]
        with open(self.d + "/tokens.json", "w") as f:
            json.dump({"t1": A, "t2": B}, f)
        self.signer = self.d + "/signer.log"
        open(self.signer, "w").close()
        self.w = alerts.Watcher(self.d + "/tokens.json", self.d, self.signer, clock=lambda: self.now[0],
                                miss_after_s=MISS_S, fail_n=2)

    def tearDown(self):
        self.t.cleanup()

    def report(self, ident, t):
        with open("%s/status-%s.json" % (self.d, ident), "w") as f:
            json.dump({"ts": iso(t), "id": ident, "status": {}}, f)

    def test_quiet_when_everyone_reports(self):
        self.report(A, NOW)
        self.report(B, NOW)
        self.assertEqual(self.w.step(), [])

    def test_alert_once_not_every_step(self):
        self.report(A, NOW)
        self.report(B, NOW - 300)
        first = self.w.step()
        self.assertEqual([e["event"] for e in first], ["alert"])
        self.assertEqual(self.w.step(), [])

    def test_resolved_when_the_endpoint_comes_back(self):
        self.report(A, NOW)
        self.report(B, NOW - 300)
        self.w.step()
        self.report(B, NOW)
        ev = self.w.step()
        self.assertEqual(ev, [{"event": "resolved", "kind": "missed_logins"}])

    def test_failures_raise_an_alert(self):
        self.report(A, NOW)
        self.report(B, NOW)
        with open(self.signer, "w") as f:
            for _ in range(3):
                f.write(json.dumps({"ts": iso(NOW - 1), "event": "refused", "why": "bad token"}) + "\n")
        ev = self.w.step()
        self.assertEqual([(e["event"], e["kind"]) for e in ev], [("alert", "failed_logins")])

    def test_failures_age_out(self):
        self.report(A, NOW)
        self.report(B, NOW)
        with open(self.signer, "w") as f:
            for _ in range(3):
                f.write(json.dumps({"ts": iso(NOW - 1), "event": "refused", "why": "x"}) + "\n")
        self.w.step()
        self.now[0] = NOW + alerts.FAIL_WINDOW_S + 5
        self.report(A, self.now[0])
        self.report(B, self.now[0])
        self.assertEqual(self.w.step(), [{"event": "resolved", "kind": "failed_logins"}])


if __name__ == "__main__":
    unittest.main()
