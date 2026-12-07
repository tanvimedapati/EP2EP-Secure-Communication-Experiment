import unittest

import guard

PEER = "10.200.5.59"


class Result:
    def __init__(self, code=0, err=b""):
        self.returncode = code
        self.stderr = err


class Runner:
    def __init__(self, *codes):
        self.codes = list(codes)
        self.calls = []

    def __call__(self, cmd, data=None):
        self.calls.append((cmd, data))
        code = self.codes.pop(0) if self.codes else 0
        return Result(code, b"boom" if code else b"")


class RulesetTest(unittest.TestCase):
    def test_icmp_rules(self):
        text = guard.ruleset("icmp")
        self.assertIn('ip daddr @peers meta l4proto icmp rt ipsec missing counter drop comment "fail-closed"', text)
        self.assertIn('ip saddr @peers meta l4proto icmp meta ipsec missing counter drop comment "fail-closed"', text)

    def test_all_traffic_rules(self):
        text = guard.ruleset("")
        self.assertIn('ip daddr @peers rt ipsec missing counter drop', text)
        self.assertIn('ip saddr @peers meta ipsec missing counter drop', text)
        self.assertNotIn("l4proto icmp", text)

    def test_key_exchange_and_esp_always_pass(self):
        text = guard.ruleset("icmp")
        for line in ("ip daddr @peers udp dport { 500, 4500 } accept", "ip saddr @peers udp sport { 500, 4500 } accept",
                     "ip daddr @peers meta l4proto esp accept", "ip saddr @peers meta l4proto esp accept"):
            self.assertIn(line, text)

    def test_exceptions_come_before_the_drop(self):
        text = guard.ruleset("icmp")
        self.assertLess(text.index("udp dport"), text.index("rt ipsec missing"))
        self.assertLess(text.index("udp sport"), text.index("meta ipsec missing"))

    def test_policy_stays_accept(self):
        self.assertEqual(guard.ruleset("icmp").count("policy accept"), 2)

    def test_own_table_only(self):
        self.assertIn("table inet onedome_od", guard.ruleset("icmp"))


class EnsureTest(unittest.TestCase):
    def test_loads_when_missing(self):
        r = Runner(1, 0)
        self.assertTrue(guard.ensure("icmp", r))
        self.assertEqual(r.calls[1][0], ["nft", "-f", "-"])
        self.assertEqual(r.calls[1][1], guard.ruleset("icmp").encode())

    def test_leaves_an_existing_table_alone(self):
        r = Runner(0)
        self.assertFalse(guard.ensure("icmp", r))
        self.assertEqual(len(r.calls), 1)

    def test_load_failure(self):
        with self.assertRaisesRegex(guard.GuardError, "load firewall: boom"):
            guard.ensure("icmp", Runner(1, 1))


class ProtectTest(unittest.TestCase):
    def test_adds_the_peer(self):
        r = Runner()
        guard.protect(PEER, r)
        self.assertEqual(r.calls[0][0], ["nft", "add", "element", "inet", "onedome_od", "peers", "{ %s }" % PEER])

    def test_leading_zeros_are_refused(self):
        r = Runner()
        with self.assertRaisesRegex(guard.GuardError, "not an address"):
            guard.protect("010.200.5.59", r)
        self.assertEqual(r.calls, [])

    def test_not_an_address(self):
        r = Runner()
        with self.assertRaisesRegex(guard.GuardError, "not an address"):
            guard.protect("a; drop", r)
        self.assertEqual(r.calls, [])

    def test_ipv6_is_refused_not_ignored(self):
        r = Runner()
        with self.assertRaisesRegex(guard.GuardError, "IPv6"):
            guard.protect("2001:db8::1", r)
        self.assertEqual(r.calls, [])

    def test_nft_failure(self):
        with self.assertRaisesRegex(guard.GuardError, "protect 10.200.5.59: boom"):
            guard.protect(PEER, Runner(1))


NET = "10.200.0.0/16"
OTHER = "172.16.6.0/24"
INNER = "10.200.5.0/24"


class ProtectedRulesTest(unittest.TestCase):
    def test_interval_set_is_declared(self):
        text = guard.ruleset("icmp")
        self.assertIn("set protected {\n        type ipv4_addr\n        flags interval\n    }", text)

    def test_peers_set_stays_plain(self):
        text = guard.ruleset("icmp")
        self.assertIn("set peers {\n        type ipv4_addr\n    }", text)
        self.assertEqual(text.count("flags interval"), 1)

    def test_every_rule_exists_for_both_sets(self):
        text = guard.ruleset("icmp")
        for name in ("peers", "protected"):
            for line in ("ip daddr @%s udp dport { 500, 4500 } accept", "ip saddr @%s udp sport { 500, 4500 } accept",
                         "ip daddr @%s meta l4proto esp accept", "ip saddr @%s meta l4proto esp accept",
                         'ip daddr @%s meta l4proto icmp rt ipsec missing counter drop comment "fail-closed"',
                         'ip saddr @%s meta l4proto icmp meta ipsec missing counter drop comment "fail-closed"'):
                self.assertIn(line % name, text)

    def test_exceptions_come_before_the_drop_for_protected(self):
        text = guard.ruleset("")
        self.assertLess(text.index("ip daddr @protected udp dport"), text.index("ip daddr @protected rt ipsec missing"))
        self.assertLess(text.index("ip saddr @protected udp sport"), text.index("ip saddr @protected meta ipsec missing"))

    def test_protected_rules_sit_in_the_right_chain(self):
        text = guard.ruleset("")
        out, inn = text.split("chain input")
        self.assertIn("ip daddr @protected", out)
        self.assertNotIn("ip saddr @protected", out)
        self.assertIn("ip saddr @protected", inn)
        self.assertNotIn("ip daddr @protected", inn)

    def test_policy_stays_accept(self):
        self.assertEqual(guard.ruleset("").count("policy accept"), 2)

    def test_first_packet_is_logged_for_both_sets(self):
        text = guard.ruleset("icmp")
        self.assertEqual(text.count("log group"), 2)
        for name in ("peers", "protected"):
            line = "ip daddr @%s meta l4proto icmp rt ipsec missing limit rate 20/second log group 1 snaplen 64" % name
            self.assertIn(line, text)

    def test_the_log_comes_after_the_exceptions_and_before_the_drop(self):
        text = guard.ruleset("")
        for name in ("peers", "protected"):
            at = text.index("ip daddr @%s rt ipsec missing limit" % name)
            self.assertLess(text.index("ip daddr @%s meta l4proto esp accept" % name), at)
            self.assertLess(at, text.index("ip daddr @%s rt ipsec missing counter drop" % name))

    def test_the_log_is_in_the_output_chain_only(self):
        out, inn = guard.ruleset("").split("chain input")
        self.assertIn("log group", out)
        self.assertNotIn("log group", inn)


class NatPortTest(unittest.TestCase):
    def test_key_exchange_passes_on_either_port_in_both_directions(self):
        text = guard.ruleset("")
        for name in ("peers", "protected"):
            for line in ("ip daddr @%s udp dport { 500, 4500 } accept", "ip daddr @%s udp sport { 500, 4500 } accept",
                         "ip saddr @%s udp sport { 500, 4500 } accept", "ip saddr @%s udp dport { 500, 4500 } accept"):
                self.assertIn(line % name, text)

    def test_the_new_exceptions_come_before_every_drop(self):
        text = guard.ruleset("")
        out, inn = text.split("chain input")
        for name in ("peers", "protected"):
            self.assertLess(out.index("ip daddr @%s udp sport" % name), out.index("ip daddr @%s rt ipsec missing" % name))
            self.assertLess(inn.index("ip saddr @%s udp dport" % name), inn.index("ip saddr @%s meta ipsec missing" % name))

    def test_only_key_exchange_ports_are_excepted(self):
        text = guard.ruleset("")
        self.assertEqual(text.count("udp sport { 500, 4500 } accept") + text.count("udp dport { 500, 4500 } accept"), 8)


class ParseNetsTest(unittest.TestCase):
    def test_networks_are_sorted(self):
        nets = guard.parse_nets([OTHER, NET])
        self.assertEqual([str(n) for n in nets], ["10.200.0.0/16", "172.16.6.0/24"])

    def test_overlaps_are_merged(self):
        nets = guard.parse_nets([NET, INNER])
        self.assertEqual([str(n) for n in nets], [NET])

    def test_adjacent_networks_are_merged(self):
        nets = guard.parse_nets(["10.200.4.0/24", "10.200.5.0/24"])
        self.assertEqual([str(n) for n in nets], ["10.200.4.0/23"])

    def test_single_address_is_a_host_network(self):
        self.assertEqual([str(n) for n in guard.parse_nets([PEER])], [PEER + "/32"])

    def test_host_bits_are_refused(self):
        with self.assertRaisesRegex(guard.GuardError, "not a network: 10.200.5.59/24"):
            guard.parse_nets(["10.200.5.59/24"])

    def test_leading_zeros_are_refused(self):
        with self.assertRaisesRegex(guard.GuardError, "not a network"):
            guard.parse_nets(["010.200.5.0/24"])

    def test_text_that_is_not_a_network(self):
        with self.assertRaisesRegex(guard.GuardError, "not a network"):
            guard.parse_nets(["a; drop"])

    def test_numbers_are_refused(self):
        with self.assertRaisesRegex(guard.GuardError, "not a network"):
            guard.parse_nets([167772160])

    def test_ipv6_is_refused_not_ignored(self):
        with self.assertRaisesRegex(guard.GuardError, "IPv6"):
            guard.parse_nets(["2001:db8::/32"])

    def test_empty_list(self):
        self.assertEqual(guard.parse_nets([]), [])


class SetProtectedTest(unittest.TestCase):
    def test_replaces_the_set_in_one_transaction(self):
        r = Runner()
        guard.set_protected([OTHER, NET], r)
        self.assertEqual(len(r.calls), 1)
        self.assertEqual(r.calls[0][0], ["nft", "-f", "-"])
        self.assertEqual(r.calls[0][1].decode(), "flush set inet onedome_od protected\n"
                         "add element inet onedome_od protected { 10.200.0.0/16, 172.16.6.0/24 }\n")

    def test_empty_list_only_flushes(self):
        r = Runner()
        self.assertEqual(guard.set_protected([], r), [])
        self.assertEqual(r.calls[0][1].decode(), "flush set inet onedome_od protected\n")

    def test_returns_the_merged_networks(self):
        nets = guard.set_protected([NET, INNER], Runner())
        self.assertEqual([str(n) for n in nets], [NET])

    def test_nothing_runs_for_a_bad_list(self):
        r = Runner()
        with self.assertRaises(guard.GuardError):
            guard.set_protected([NET, "nope"], r)
        self.assertEqual(r.calls, [])

    def test_nft_failure(self):
        with self.assertRaisesRegex(guard.GuardError, "set protected networks: boom"):
            guard.set_protected([NET], Runner(1))


if __name__ == "__main__":
    unittest.main()
