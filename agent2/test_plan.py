import unittest

import ext_auth
import plan

NOW = 1_800_000_000
A = "ep-a.t42.vpn.1dome"
B = "ep-b.t42.vpn.1dome"
C = "ep-c.t42.vpn.1dome"
OPEN = {"deny": set(), "allow_only": set(), "rules": [], "groups": {}}
GROUPED = {"deny": set(), "allow_only": set(), "rules": ["deny group:CORP-IT group:SCADA"], "groups": {A: ["CORP-IT"], B: ["SCADA"]}}


def sess(uid, remote=B, local=A, initiator=True, age=30, state="ESTABLISHED", peer_exp=None):
    return {"unique_id": uid, "state": state, "local_id": local, "remote_id": remote, "initiator": initiator,
            "established_s": age, "peer_cert_not_after": peer_exp}


def ids(actions):
    return [a[1] for a in actions]


class BasicTest(unittest.TestCase):
    def test_nothing(self):
        self.assertEqual(plan.plan([], A, OPEN, NOW), [])

    def test_allowed_is_left_alone(self):
        self.assertEqual(plan.plan([sess("1")], A, OPEN, NOW), [])

    def test_not_established_is_ignored(self):
        local = {**OPEN, "deny": {B}}
        self.assertEqual(plan.plan([sess("1", state="CONNECTING")], A, local, NOW), [])

    def test_action_shape(self):
        local = {**OPEN, "deny": {B}}
        a = plan.plan([sess("1")], A, local, NOW)[0]
        self.assertEqual(a[:2], ("terminate", "1"))
        self.assertTrue(a[2].startswith("denied :"))

    def test_deterministic_and_sorted(self):
        local = {**OPEN, "deny": {B}}
        s = [sess("9"), sess("10"), sess("2")]
        self.assertEqual(ids(plan.plan(s, A, local, NOW)), sorted(["9", "10", "2"]))
        self.assertEqual(plan.plan(s, A, local, NOW), plan.plan(s, A, local, NOW))


class DenyTest(unittest.TestCase):
    def test_tenant_deny(self):
        a = plan.plan([sess("1")], A, {**OPEN, "deny": {B}}, NOW)
        self.assertIn("tenant deny list", a[0][2])

    def test_group_rule(self):
        a = plan.plan([sess("1")], A, GROUPED, NOW)
        self.assertEqual(ids(a), ["1"])
        self.assertIn("deny group:CORP-IT group:SCADA", a[0][2])

    def test_group_rule_from_the_other_side(self):
        a = plan.plan([sess("1", remote=A, local=B, initiator=False)], B, GROUPED, NOW)
        self.assertEqual(ids(a), ["1"])

    def test_only_the_denied_pair_is_closed(self):
        a = plan.plan([sess("1"), sess("2", remote=C)], A, GROUPED, NOW)
        self.assertEqual(ids(a), ["1"])

    def test_allow_only(self):
        local = {**OPEN, "allow_only": {C}}
        self.assertEqual(ids(plan.plan([sess("1"), sess("2", remote=C)], A, local, NOW)), ["1"])


class ExpiryTest(unittest.TestCase):
    def test_own_certificate_expired_closes_all(self):
        a = plan.plan([sess("1"), sess("2", remote=C)], A, OPEN, NOW, own_cert_not_after=NOW - 1)
        self.assertEqual(ids(a), ["1", "2"])
        self.assertTrue(all(x[2].startswith("own certificate expired") for x in a))

    def test_own_certificate_valid(self):
        self.assertEqual(plan.plan([sess("1")], A, OPEN, NOW, own_cert_not_after=NOW + 60), [])

    def test_own_certificate_unknown(self):
        self.assertEqual(plan.plan([sess("1")], A, OPEN, NOW, own_cert_not_after=None), [])

    def test_exactly_at_expiry_counts_as_expired(self):
        self.assertEqual(ids(plan.plan([sess("1")], A, OPEN, NOW, own_cert_not_after=NOW)), ["1"])

    def test_peer_certificate_expired(self):
        a = plan.plan([sess("1", peer_exp=NOW - 5), sess("2", remote=C, peer_exp=NOW + 5)], A, OPEN, NOW)
        self.assertEqual(ids(a), ["1"])
        self.assertTrue(a[0][2].startswith("peer certificate expired"))


class PriorityTest(unittest.TestCase):
    def test_denied_comes_before_expired(self):
        a = plan.plan([sess("1")], A, GROUPED, NOW, own_cert_not_after=NOW - 1)
        self.assertEqual(len(a), 1)
        self.assertTrue(a[0][2].startswith("denied :"))

    def test_expired_comes_before_duplicate(self):
        a = plan.plan([sess("1", age=10), sess("2", age=20)], A, OPEN, NOW, own_cert_not_after=NOW - 1)
        self.assertEqual(len(a), 2)
        self.assertTrue(all(x[2].startswith("own certificate expired") for x in a))

    def test_a_denied_session_is_not_counted_as_a_duplicate(self):
        a = plan.plan([sess("1"), sess("2", initiator=False)], A, GROUPED, NOW)
        self.assertEqual(sorted(ids(a)), ["1", "2"])
        self.assertTrue(all(x[2].startswith("denied :") for x in a))


class DuplicateTest(unittest.TestCase):
    def test_lower_identity_keeps_its_own_session_seen_from_a(self):
        a = plan.plan([sess("1", initiator=True), sess("2", initiator=False)], A, OPEN, NOW)
        self.assertEqual(ids(a), ["2"])
        self.assertTrue(a[0][2].startswith("duplicate"))

    def test_same_decision_seen_from_b(self):
        mirrored = [sess("7", local=B, remote=A, initiator=False), sess("8", local=B, remote=A, initiator=True)]
        self.assertEqual(ids(plan.plan(mirrored, B, OPEN, NOW)), ["8"])

    def test_two_started_by_the_lower_identity_keeps_the_newest(self):
        a = plan.plan([sess("1", age=50), sess("2", age=5), sess("3", initiator=False, age=1)], A, OPEN, NOW)
        self.assertEqual(ids(a), ["1", "3"])

    def test_none_started_by_the_lower_identity_keeps_the_newest(self):
        a = plan.plan([sess("1", initiator=False, age=50), sess("2", initiator=False, age=5)], A, OPEN, NOW)
        self.assertEqual(ids(a), ["1"])

    def test_single_session_is_kept(self):
        self.assertEqual(plan.plan([sess("1", initiator=False)], A, OPEN, NOW), [])

    def test_different_pairs_are_not_mixed(self):
        a = plan.plan([sess("1"), sess("2", remote=C), sess("3", remote=C, initiator=False)], A, OPEN, NOW)
        self.assertEqual(ids(a), ["3"])

    def test_one_remote_seen_by_two_local_identities_is_not_a_duplicate(self):
        a = plan.plan([sess("1", local=A), sess("2", local=C)], A, OPEN, NOW)
        self.assertEqual(ids(a), [])

    def test_each_local_identity_keeps_one_session_to_the_same_remote(self):
        a = plan.plan([sess("1", local=A), sess("2", local=A, age=5), sess("3", local=C), sess("4", local=C, age=5)], A, OPEN, NOW)
        self.assertEqual(ids(a), ["1", "3"])

    def test_a_connecting_session_is_not_a_duplicate(self):
        self.assertEqual(plan.plan([sess("1"), sess("2", state="CONNECTING")], A, OPEN, NOW), [])

    def test_three_sessions(self):
        a = plan.plan([sess("1", initiator=False), sess("2"), sess("3", initiator=False)], A, OPEN, NOW)
        self.assertEqual(ids(a), ["1", "3"])


class GraceTest(unittest.TestCase):
    GRACE_S = 5

    def reauth(self, old_by_lower=True, new_age=1):
        old = sess("1", initiator=old_by_lower, age=100)
        new = sess("2", initiator=not old_by_lower, age=new_age)
        return [old, new]

    def test_new_session_during_reauth_is_left_alone(self):
        self.assertEqual(plan.plan(self.reauth(), A, OPEN, NOW, duplicate_grace_s=self.GRACE_S), [])

    def test_the_dangerous_case_old_by_lower_id_new_by_the_other(self):
        self.assertEqual(plan.plan(self.reauth(old_by_lower=True), A, OPEN, NOW, duplicate_grace_s=self.GRACE_S), [])

    def test_without_grace_the_new_session_would_be_closed(self):
        self.assertEqual(ids(plan.plan(self.reauth(old_by_lower=True), A, OPEN, NOW)), ["2"])

    def test_a_real_duplicate_is_closed_once_it_is_old_enough(self):
        s = self.reauth(old_by_lower=True, new_age=self.GRACE_S + 1)
        self.assertEqual(ids(plan.plan(s, A, OPEN, NOW, duplicate_grace_s=self.GRACE_S)), ["2"])

    def test_exactly_the_grace_time_counts_as_settled(self):
        s = self.reauth(old_by_lower=True, new_age=self.GRACE_S)
        self.assertEqual(ids(plan.plan(s, A, OPEN, NOW, duplicate_grace_s=self.GRACE_S)), ["2"])

    def test_one_second_below_the_grace_time_waits(self):
        s = self.reauth(old_by_lower=True, new_age=self.GRACE_S - 1)
        self.assertEqual(plan.plan(s, A, OPEN, NOW, duplicate_grace_s=self.GRACE_S), [])

    def test_both_young_waits(self):
        s = [sess("1", age=1), sess("2", initiator=False, age=2)]
        self.assertEqual(plan.plan(s, A, OPEN, NOW, duplicate_grace_s=self.GRACE_S), [])

    def test_denied_is_not_delayed_by_the_grace(self):
        local = {**OPEN, "deny": {B}}
        s = [sess("1", age=1)]
        self.assertEqual(ids(plan.plan(s, A, local, NOW, duplicate_grace_s=self.GRACE_S)), ["1"])

    def test_expired_is_not_delayed_by_the_grace(self):
        s = [sess("1", age=1)]
        self.assertEqual(ids(plan.plan(s, A, OPEN, NOW, own_cert_not_after=NOW - 1, duplicate_grace_s=self.GRACE_S)), ["1"])

    def test_other_pairs_are_judged_separately(self):
        s = [sess("1", age=100), sess("2", initiator=False, age=1), sess("3", remote=C, age=100), sess("4", remote=C, initiator=False, age=90)]
        self.assertEqual(ids(plan.plan(s, A, OPEN, NOW, duplicate_grace_s=self.GRACE_S)), ["4"])

    def test_default_grace_is_zero_so_old_behaviour_is_unchanged(self):
        s = [sess("1", age=1), sess("2", initiator=False, age=1)]
        self.assertEqual(ids(plan.plan(s, A, OPEN, NOW)), ["2"])


if __name__ == "__main__":
    unittest.main()
