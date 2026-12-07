import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "agent2"))

import connector
import flow
import guard
import sign_policy
import vici_min

NOW = 1_800_000_000
VALID_S = 60
ME = "ep-c.t42.vpn.1dome"
PEER = "ep-d.t42.vpn.1dome"
OWN = "10.200.5.63"
THEIRS = "10.200.5.59"
OTHER_ADDR = "10.200.5.77"
OUTSIDE = "192.0.2.9"
NET = "10.200.5.0/24"
NETS = [flow.ipaddress.ip_network(NET)]
CONN = "od-" + ME + "-" + PEER
PEM = "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n"
PROTO = "icmp"


def sh(*cmd):
    return subprocess.run(cmd, capture_output=True, check=True).stdout


class Keys:
    def __init__(self, tmp, name):
        self.priv = os.path.join(tmp, name + ".key")
        self.pub = os.path.join(tmp, name + ".pub")
        sh("openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", self.priv)
        sh("openssl", "ec", "-in", self.priv, "-pubout", "-out", self.pub)


class Clock:
    def __init__(self):
        self.t = NOW

    def __call__(self):
        return self.t


class ParseTest(unittest.TestCase):
    def test_tcp(self):
        self.assertEqual(flow.parse_dest("IP 10.200.6.54.41522 > 10.200.5.59.8443: tcp 0"), THEIRS)

    def test_udp(self):
        self.assertEqual(flow.parse_dest("IP 10.200.6.54.45326 > 10.200.5.59.5353: UDP, length 1"), THEIRS)

    def test_icmp_has_no_port(self):
        self.assertEqual(flow.parse_dest("IP 10.200.6.54 > 10.200.5.59: ICMP echo request, id 1, seq 1, length 64"), THEIRS)

    def test_truncated_packet_still_names_the_destination(self):
        line = "IP truncated-ip - 20 bytes missing! 10.200.6.54 > 10.200.5.59: ICMP echo request, id 1, seq 1, length 64"
        self.assertEqual(flow.parse_dest(line), THEIRS)

    def test_ipv6_is_ignored(self):
        self.assertIsNone(flow.parse_dest("IP6 2001:db8::1.4000 > 2001:db8::2.80: tcp 0"))

    def test_other_protocols_are_ignored(self):
        self.assertIsNone(flow.parse_dest("ARP, Request who-has 10.200.5.59 tell 10.200.5.63, length 28"))

    def test_garbage_and_empty(self):
        self.assertIsNone(flow.parse_dest("garbage"))
        self.assertIsNone(flow.parse_dest(""))

    def test_out_of_range_octet(self):
        self.assertIsNone(flow.parse_dest("IP 10.200.6.54 > 10.200.5.999: ICMP echo request"))

    def test_leading_zeros(self):
        self.assertIsNone(flow.parse_dest("IP 10.200.6.54 > 010.200.5.59: ICMP echo request"))

    def test_line_must_start_with_ip(self):
        self.assertIsNone(flow.parse_dest("x IP 10.200.6.54 > 10.200.5.59: ICMP echo request"))


class InsideTest(unittest.TestCase):
    def test_inside(self):
        self.assertTrue(flow.inside(THEIRS, NETS))

    def test_first_and_last_address(self):
        self.assertTrue(flow.inside("10.200.5.0", NETS))
        self.assertTrue(flow.inside("10.200.5.255", NETS))

    def test_just_outside(self):
        self.assertFalse(flow.inside("10.200.4.255", NETS))
        self.assertFalse(flow.inside("10.200.6.0", NETS))

    def test_no_networks(self):
        self.assertFalse(flow.inside(THEIRS, []))


class HoldTest(unittest.TestCase):
    def test_free_at_first(self):
        self.assertFalse(flow.Hold().blocked(THEIRS, NOW))

    def test_blocked_until_the_time_is_up(self):
        h = flow.Hold()
        h.set(THEIRS, NOW, 5)
        self.assertTrue(h.blocked(THEIRS, NOW + 4))
        self.assertFalse(h.blocked(THEIRS, NOW + 5))

    def test_other_addresses_are_free(self):
        h = flow.Hold()
        h.set(THEIRS, NOW, 5)
        self.assertFalse(h.blocked(OTHER_ADDR, NOW))

    def test_size_is_bounded_and_the_oldest_go_first(self):
        h = flow.Hold()
        with mock.patch.object(flow, "MAX_HELD", 3):
            for n in range(5):
                h.set("10.0.0.%d" % n, NOW + n, 10)
        self.assertEqual(sorted(h.until), ["10.0.0.2", "10.0.0.3", "10.0.0.4"])

    def test_refusals_are_held_longer_than_openings(self):
        self.assertGreater(flow.DENY_HOLD_S, flow.OPEN_HOLD_S)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cp = Keys(self.tmp.name, "cp")
        self.other = Keys(self.tmp.name, "other")
        self.cfg = {"id": ME, "addr": OWN, "base": "https://cp", "token": "t", "ca": "ca.crt", "ca_pem": PEM,
                    "pubkey": self.cp.pub, "proto": PROTO, "vici": "sock"}
        self.clock = Clock()
        self.hold = flow.Hold()
        self.events = []
        self.lookups = []
        self.opens = []
        self.sas = []
        self.sas_error = None
        self.sas_calls = 0

    def sas_of(self, cfg):
        self.sas_calls += 1
        if self.sas_error:
            raise self.sas_error
        return [s for s in self.sas if flow.usable(s)]

    def answer(self, keys=None, **kw):
        obj = {"peer": PEER, "addr": THEIRS, "for": ME, "issued": NOW, "expires": NOW + VALID_S, **kw}
        return sign_policy.sign(obj, (keys or self.cp).priv)

    def lookup(self, obj=None, error=None):
        def fn(cfg, addr):
            self.lookups.append(addr)
            if error:
                raise error
            return obj if obj is not None else self.answer()
        return fn

    def opener(self, fresh=True, error=None):
        def fn(cfg, peer, now):
            self.opens.append((peer, now))
            if error:
                raise error
            return CONN, THEIRS, fresh
        return fn

    def react(self, addr=THEIRS, lookup=None, opener=None):
        flow.react(self.cfg, addr, self.clock, self.hold, self.events.append, lookup or self.lookup(), opener or self.opener(),
                   self.sas_of)


class ReactTest(Base):
    def test_opens_a_tunnel_for_a_known_address(self):
        self.react()
        self.assertEqual(self.opens, [(PEER, NOW)])
        self.assertEqual(self.events, [{"event": "flow_opened", "addr": THEIRS, "peer": PEER, "conn": CONN}])

    def test_a_tunnel_found_by_the_opener_is_reported_as_up(self):
        self.react(opener=self.opener(fresh=False))
        self.assertEqual(self.events, [{"event": "flow_already_up", "addr": THEIRS, "peer": PEER, "conn": CONN}])

    def test_forged_answer_opens_nothing(self):
        self.react(lookup=self.lookup(self.answer(self.other)))
        self.assertEqual(self.opens, [])
        self.assertEqual(self.events[0]["event"], "flow_refused")
        self.assertIn("not signed", self.events[0]["error"])

    def test_answer_for_another_address_opens_nothing(self):
        self.react(addr=OTHER_ADDR)
        self.assertEqual(self.opens, [])
        self.assertIn("another address", self.events[0]["error"])

    def test_expired_answer_opens_nothing(self):
        self.react(lookup=self.lookup(self.answer(expires=NOW)))
        self.assertEqual(self.opens, [])
        self.assertIn("expired", self.events[0]["error"])

    def test_directory_refusal(self):
        self.react(lookup=self.lookup(error=connector.PeerError("address not found")))
        self.assertEqual(self.opens, [])
        self.assertEqual(self.events, [{"event": "flow_refused", "addr": THEIRS, "error": "address not found"}])

    def test_network_error_is_a_refusal_not_a_crash(self):
        self.react(lookup=self.lookup(error=OSError("down")))
        self.assertEqual(self.events, [{"event": "flow_refused", "addr": THEIRS, "error": "down"}])

    def test_open_failure_is_a_refusal(self):
        self.react(opener=self.opener(error=connector.PeerError("strongSwan: boom")))
        self.assertEqual(self.events[0]["event"], "flow_refused")
        self.assertIn("boom", self.events[0]["error"])

    def test_no_repeat_while_the_opening_is_held(self):
        self.react()
        self.clock.t += flow.OPEN_HOLD_S - 1
        self.react()
        self.assertEqual(self.lookups, [THEIRS])

    def test_tries_again_when_the_opening_hold_ends(self):
        self.react()
        self.clock.t += flow.OPEN_HOLD_S
        self.react()
        self.assertEqual(self.lookups, [THEIRS, THEIRS])

    def test_no_repeat_while_the_refusal_is_held(self):
        self.react(lookup=self.lookup(error=connector.PeerError("no")))
        self.clock.t += flow.DENY_HOLD_S - 1
        self.react(lookup=self.lookup(error=connector.PeerError("no")))
        self.assertEqual(self.lookups, [THEIRS])

    def test_tries_again_when_the_refusal_hold_ends(self):
        self.react(lookup=self.lookup(error=connector.PeerError("no")))
        self.clock.t += flow.DENY_HOLD_S
        self.react()
        self.assertEqual(self.opens, [(PEER, NOW + flow.DENY_HOLD_S)])

    def test_addresses_are_independent(self):
        self.react(lookup=self.lookup(error=connector.PeerError("no")))
        self.react(addr=OTHER_ADDR, lookup=self.lookup(error=connector.PeerError("no")))
        self.assertEqual(self.lookups, [THEIRS, OTHER_ADDR])


class WatchTest(Base):
    def run_watch(self, lines):
        flow.watch(self.cfg, iter(lines), NETS, self.clock, self.events.append, self.lookup(), self.opener(), self.sas_of)

    def test_the_packet_that_triggered_it_is_logged(self):
        line = "IP 10.200.6.54.4000 > %s.80: tcp 0\n" % THEIRS
        self.run_watch([line])
        self.assertEqual(self.events[0]["trigger"], line.strip())

    def test_the_time_the_packet_was_seen_is_logged(self):
        self.run_watch(["IP 10.200.6.54.4000 > %s.80: tcp 0" % THEIRS])
        self.assertEqual(self.events[0]["seen_at"], round(self.clock(), flow.TIME_DIGITS))

    def test_a_long_line_is_cut(self):
        self.run_watch(["IP 10.200.6.54.4000 > %s.80: tcp 0 %s" % (THEIRS, "x" * 500)])
        self.assertEqual(len(self.events[0]["trigger"]), flow.TRIGGER_MAX)

    def test_a_refusal_names_the_packet_too(self):
        def lookup(cfg, addr):
            raise connector.PeerError("not allowed")
        flow.watch(self.cfg, iter(["IP 10.200.6.54 > %s: ICMP echo request" % THEIRS]), NETS, self.clock, self.events.append, lookup, self.opener(), self.sas_of)
        self.assertIn("ICMP echo request", self.events[0]["trigger"])

    def test_react_alone_adds_nothing(self):
        self.react()
        self.assertNotIn("trigger", self.events[0])

    def test_the_same_address_is_handled_once(self):
        self.run_watch(["IP 10.200.6.54.4000 > %s.80: tcp 0" % THEIRS] * 5)
        self.assertEqual(self.lookups, [THEIRS])

    def test_each_address_is_handled(self):
        self.run_watch(["IP 10.200.6.54 > %s: ICMP echo request" % THEIRS, "IP 10.200.6.54 > %s: ICMP echo request" % OTHER_ADDR])
        self.assertEqual(self.lookups, [THEIRS, OTHER_ADDR])

    def test_addresses_outside_the_protected_networks_are_ignored(self):
        self.run_watch(["IP 10.200.6.54 > %s: ICMP echo request" % OUTSIDE])
        self.assertEqual(self.lookups, [])
        self.assertEqual(self.events, [])

    def test_unreadable_lines_are_ignored(self):
        self.run_watch(["", "garbage", "IP6 2001:db8::1 > 2001:db8::2: ICMP6"])
        self.assertEqual(self.lookups, [])

    def test_a_refusal_does_not_stop_the_watch(self):
        results = iter([connector.PeerError("no"), None])

        def lookup(cfg, addr):
            self.lookups.append(addr)
            outcome = next(results)
            if outcome:
                raise outcome
            return self.answer(addr=OTHER_ADDR)

        lines = ["IP 10.200.6.54 > %s: ICMP echo request" % THEIRS, "IP 10.200.6.54 > %s: ICMP echo request" % OTHER_ADDR]
        flow.watch(self.cfg, iter(lines), NETS, self.clock, self.events.append, lookup, self.opener(), self.sas_of)
        self.assertEqual([e["event"] for e in self.events], ["flow_refused", "flow_opened"])


def sa(state=b"ESTABLISHED", host=THEIRS.encode(), rid=PEER.encode(), children=(b"INSTALLED",)):
    return {"state": state, "remote-host": host, "remote-id": rid,
            "child-sas": {"od-%d" % i: {"state": s} for i, s in enumerate(children)}}


class AlreadyUpTest(Base):
    def test_a_tunnel_to_the_address_needs_no_lookup(self):
        self.sas = [sa()]
        self.react()
        self.assertEqual((self.lookups, self.opens), ([], []))
        self.assertEqual(self.events, [{"event": "flow_already_up", "addr": THEIRS}])

    def test_text_values_work_as_well_as_bytes(self):
        self.sas = [sa(state="ESTABLISHED", host=THEIRS, rid=PEER, children=("INSTALLED",))]
        self.react()
        self.assertEqual(self.opens, [])

    def test_a_tunnel_found_by_peer_identity_after_the_lookup(self):
        self.sas = [sa(host=b"172.16.6.152")]
        self.react()
        self.assertEqual(self.lookups, [THEIRS])
        self.assertEqual(self.opens, [])
        self.assertEqual(self.events, [{"event": "flow_already_up", "addr": THEIRS, "peer": PEER}])

    def test_a_tunnel_started_by_the_peer_counts(self):
        self.sas = [sa(host=b"172.16.6.152", rid=PEER.encode())]
        self.react()
        self.assertEqual(self.opens, [])

    def test_no_tunnel_opens_one(self):
        self.react()
        self.assertEqual(self.opens, [(PEER, NOW)])

    def test_a_tunnel_without_an_installed_child_is_not_a_tunnel(self):
        self.sas = [sa(children=(b"INSTALLING",))]
        self.react()
        self.assertEqual(self.opens, [(PEER, NOW)])

    def test_a_tunnel_without_any_child_is_not_a_tunnel(self):
        self.sas = [sa(children=())]
        self.react()
        self.assertEqual(self.opens, [(PEER, NOW)])

    def test_a_tunnel_still_connecting_is_not_a_tunnel(self):
        self.sas = [sa(state=b"CONNECTING")]
        self.react()
        self.assertEqual(self.opens, [(PEER, NOW)])

    def test_a_tunnel_to_someone_else_is_ignored(self):
        self.sas = [sa(host=b"10.200.5.88", rid=b"ep-q.t42.vpn.1dome")]
        self.react()
        self.assertEqual(self.opens, [(PEER, NOW)])

    def test_strongswan_error_opens_nothing(self):
        self.sas_error = connector.PeerError("strongSwan: down")
        self.react()
        self.assertEqual((self.lookups, self.opens), ([], []))
        self.assertEqual(self.events, [{"event": "flow_refused", "addr": THEIRS, "error": "strongSwan: down"}])

    def test_checked_once_while_the_answer_is_held(self):
        self.sas = [sa()]
        self.react()
        self.clock.t += flow.OPEN_HOLD_S - 1
        self.react()
        self.assertEqual(self.sas_calls, 1)

    def test_opens_again_after_the_tunnel_has_gone(self):
        self.sas = [sa()]
        self.react()
        self.sas = []
        self.clock.t += flow.OPEN_HOLD_S
        self.react()
        self.assertEqual(self.opens, [(PEER, NOW + flow.OPEN_HOLD_S)])
        self.assertEqual([e["event"] for e in self.events], ["flow_already_up", "flow_opened"])

    def test_the_check_comes_before_every_open(self):
        self.react()
        self.clock.t += flow.OPEN_HOLD_S
        self.sas = [sa()]
        self.react()
        self.assertEqual(len(self.opens), 1)
        self.assertEqual(self.sas_calls, 2)


class DenyHoldTest(Base):
    def refuse(self):
        def lookup(cfg, addr):
            raise connector.PeerError("not allowed")
        self.react(lookup=lookup)

    def test_default_hold(self):
        self.refuse()
        self.clock.t += flow.DENY_HOLD_S - 1
        self.refuse()
        self.assertEqual(len(self.events), 1)

    def test_custom_hold_from_react(self):
        def lookup(cfg, addr):
            raise connector.PeerError("not allowed")
        flow.react(self.cfg, THEIRS, self.clock, self.hold, self.events.append, lookup, self.opener(), self.sas_of, 5)
        self.clock.t += 5
        flow.react(self.cfg, THEIRS, self.clock, self.hold, self.events.append, lookup, self.opener(), self.sas_of, 5)
        self.assertEqual(len(self.events), 2)

    def test_custom_hold_from_watch(self):
        def lookup(cfg, addr):
            raise connector.PeerError("not allowed")

        def lines():
            line = "IP 10.0.0.1 > %s: ICMP echo request, id 1, seq 1, length 64" % THEIRS
            yield line
            self.clock.t += 5
            yield line

        flow.watch(self.cfg, lines(), NETS, self.clock, self.events.append, lookup, self.opener(), self.sas_of,
                   deny_hold=5)
        self.assertEqual(len(self.events), 2)


class FakeVici:
    def __init__(self, messages=(), error=None, seen=None):
        self.messages = list(messages)
        self.error = error
        self.seen = seen
        self.session = self

    def list_sas(self):
        if self.error:
            raise self.error
        return iter(self.messages)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class LiveSasTest(unittest.TestCase):
    CFG = {"vici": "sock"}

    def test_usable_needs_established_and_an_installed_child(self):
        self.assertTrue(flow.usable(sa()))
        self.assertFalse(flow.usable(sa(state=b"REKEYING")))
        self.assertFalse(flow.usable(sa(children=(b"REKEYING",))))
        self.assertFalse(flow.usable({"state": b"ESTABLISHED"}))

    def test_one_installed_child_among_others_is_enough(self):
        self.assertTrue(flow.usable(sa(children=(b"REKEYING", b"INSTALLED"))))

    def test_only_usable_associations_are_returned(self):
        good, bad = sa(), sa(state=b"CONNECTING")
        client = FakeVici([{"a": good, "b": bad}, {"c": sa(host=b"10.0.0.9")}])
        got = flow.live_sas(self.CFG, lambda path: client)
        self.assertEqual(got, [good, client.messages[1]["c"]])

    def test_the_configured_socket_is_used(self):
        seen = []
        flow.live_sas(self.CFG, lambda path: (seen.append(path), FakeVici())[1])
        self.assertEqual(seen, ["sock"])

    def test_library_errors_become_peer_errors(self):
        with self.assertRaisesRegex(connector.PeerError, "strongSwan: 'x'"):
            flow.live_sas(self.CFG, lambda path: FakeVici(error=KeyError("x")))

    def test_socket_errors_become_peer_errors(self):
        with self.assertRaisesRegex(connector.PeerError, "strongSwan: no socket"):
            flow.live_sas(self.CFG, lambda path: FakeVici(error=OSError("no socket")))

    def test_every_library_error_type_is_covered(self):
        for kind in vici_min.LIBRARY_ERRORS:
            self.assertTrue(issubclass(kind, Exception))

    def test_matching(self):
        sas = [sa(host=b"10.0.0.9", rid=b"ep-z.t42.vpn.1dome")]
        self.assertTrue(flow.up_to_host(sas, "10.0.0.9"))
        self.assertFalse(flow.up_to_host(sas, "10.0.0.8"))
        self.assertTrue(flow.up_to_peer(sas, "ep-z.t42.vpn.1dome"))
        self.assertFalse(flow.up_to_peer(sas, PEER))
        self.assertFalse(flow.up_to_host([], "10.0.0.9"))


OTHER_PEER = "ep-c.t42.vpn.1dome"
IDLE = 20


class SweepTest(unittest.TestCase):
    def setUp(self):
        self.cfg = {"vici": "sock"}
        self.out = []
        self.state = {}
        self.sas = [(PEER, "od-me-" + PEER)]
        self.asked = []
        self.closed = []
        self.verdicts = {}

    def ask(self, cfg, peer):
        self.asked.append(peer)
        verdict = self.verdicts.get(peer)
        if verdict:
            raise verdict

    def close(self, cfg, peer):
        if self.close_error:
            raise self.close_error
        self.closed.append(peer)

    close_error = None

    def run_sweep(self):
        flow.sweep(self.cfg, self.out.append, self.state, lambda cfg: self.sas, self.ask, self.close)

    def test_allowed_tunnel_is_left_alone(self):
        self.run_sweep()
        self.assertEqual((self.asked, self.closed, self.out), ([PEER], [], []))

    def test_denied_tunnel_is_closed_and_logged(self):
        self.verdicts[PEER] = connector.Denied("not allowed: denied by tenant policy")
        self.run_sweep()
        self.assertEqual(self.closed, [PEER])
        self.assertEqual(self.out, [{"event": "tunnel_terminated", "peer": PEER,
                                     "reason": "not allowed: denied by tenant policy"}])

    def test_only_the_denied_peer_is_closed(self):
        self.sas.append((OTHER_PEER, "od-me-" + OTHER_PEER))
        self.verdicts[PEER] = connector.Denied("no")
        self.run_sweep()
        self.assertEqual((self.asked, self.closed), ([PEER, OTHER_PEER], [PEER]))

    def test_unknown_peer_is_not_a_denial(self):
        self.verdicts[PEER] = connector.PeerError("peer not found")
        self.run_sweep()
        self.assertEqual(self.closed, [])

    def test_directory_down_keeps_the_tunnel(self):
        self.verdicts[PEER] = OSError("down")
        self.run_sweep()
        self.assertEqual(self.closed, [])
        self.assertEqual(self.out, [{"event": "sweep_error", "error": "down"}])

    def test_the_same_error_is_logged_once(self):
        self.verdicts[PEER] = OSError("down")
        self.run_sweep()
        self.run_sweep()
        self.assertEqual(len(self.out), 1)

    def test_a_changed_error_is_logged_again(self):
        self.verdicts[PEER] = OSError("down")
        self.run_sweep()
        self.verdicts[PEER] = OSError("slow")
        self.run_sweep()
        self.assertEqual([o["error"] for o in self.out], ["down", "slow"])

    def test_recovery_resets_the_error(self):
        self.verdicts[PEER] = OSError("down")
        self.run_sweep()
        self.verdicts.clear()
        self.run_sweep()
        self.verdicts[PEER] = OSError("down")
        self.run_sweep()
        self.assertEqual(len(self.out), 2)

    def test_close_failure_is_reported_and_retried(self):
        self.verdicts[PEER] = connector.Denied("no")
        self.close_error = connector.PeerError("strongSwan: busy")
        self.run_sweep()
        self.assertEqual(self.out, [{"event": "sweep_error", "error": "strongSwan: busy"}])
        self.close_error = None
        self.run_sweep()
        self.assertEqual(self.closed, [PEER])

    def test_strongswan_error_is_reported(self):
        def broken(cfg):
            raise connector.PeerError("strongSwan: down")
        flow.sweep(self.cfg, self.out.append, self.state, broken, self.ask, self.close)
        self.assertEqual(self.out, [{"event": "sweep_error", "error": "strongSwan: down"}])
        self.assertEqual(self.asked, [])

    def test_no_tunnels_asks_nothing(self):
        self.sas = []
        self.run_sweep()
        self.assertEqual(self.asked, [])


class ManagedSasTest(unittest.TestCase):
    def test_only_our_usable_tunnels_are_listed(self):
        ours = sa(rid=PEER.encode())
        client = FakeVici([{"od-me-" + PEER: ours, "t1-b": sa(rid=b"ep-b.t42.vpn.1dome"),
                            "od-me-x": sa(state=b"CONNECTING")}])
        got = flow.managed_sas({"vici": "s"}, lambda path: client)
        self.assertEqual(got, [(PEER, "od-me-" + PEER)])

    def test_errors_become_peer_errors(self):
        with self.assertRaisesRegex(connector.PeerError, "strongSwan: x"):
            flow.managed_sas({"vici": "s"}, lambda path: FakeVici(error=OSError("x")))


class IdleTest(unittest.TestCase):
    def setUp(self):
        self.out = []
        self.state = {}
        self.clock = Clock()
        self.bytes = {(PEER, "od-me-" + PEER): 100}
        self.closed = []

    def close(self, cfg, peer):
        if self.fail:
            raise connector.PeerError("busy")
        self.closed.append(peer)

    fail = False

    def run_idle(self, wait=0):
        self.clock.t += wait
        flow.idle_sweep({}, self.out.append, self.state, IDLE, self.clock, lambda cfg: self.bytes, self.close)

    def test_a_fresh_tunnel_is_not_closed(self):
        self.run_idle()
        self.assertEqual(self.closed, [])

    def test_unchanged_counters_close_after_the_limit(self):
        self.run_idle()
        self.run_idle(IDLE)
        self.assertEqual(self.closed, [PEER])
        self.assertEqual(self.out, [{"event": "tunnel_idle_closed", "peer": PEER, "idle_s": IDLE}])

    def test_just_under_the_limit_stays(self):
        self.run_idle()
        self.run_idle(IDLE - 1)
        self.assertEqual(self.closed, [])

    def test_traffic_restarts_the_clock(self):
        self.run_idle()
        self.run_idle(IDLE - 1)
        self.bytes[(PEER, "od-me-" + PEER)] = 200
        self.run_idle(IDLE - 1)
        self.assertEqual(self.closed, [])
        self.run_idle(IDLE)
        self.assertEqual(self.closed, [PEER])

    def test_a_counter_drop_counts_as_traffic(self):
        self.run_idle()
        self.bytes[(PEER, "od-me-" + PEER)] = 5
        self.run_idle(IDLE)
        self.assertEqual(self.closed, [])

    def test_only_the_idle_tunnel_closes(self):
        other = (OTHER_PEER, "od-me-" + OTHER_PEER)
        self.bytes[other] = 1
        self.run_idle()
        self.bytes[other] = 2
        self.run_idle(IDLE)
        self.assertEqual(self.closed, [PEER])

    def test_a_gone_tunnel_is_forgotten(self):
        self.run_idle()
        self.bytes.clear()
        self.run_idle(IDLE)
        self.bytes[(PEER, "od-me-" + PEER)] = 100
        self.run_idle(IDLE - 1)
        self.assertEqual(self.closed, [])

    def test_closed_tunnel_gets_a_fresh_clock(self):
        self.run_idle()
        self.run_idle(IDLE)
        self.run_idle(1)
        self.assertEqual(self.closed, [PEER])

    def test_close_failure_is_reported_and_retried(self):
        self.run_idle()
        self.fail = True
        self.run_idle(IDLE)
        self.assertEqual(self.out, [{"event": "sweep_error", "error": "busy"}])
        self.fail = False
        self.run_idle(1)
        self.assertEqual(self.closed, [PEER])

    def test_strongswan_error_is_reported(self):
        def broken(cfg):
            raise connector.PeerError("strongSwan: down")
        flow.idle_sweep({}, self.out.append, self.state, IDLE, self.clock, broken, self.close)
        self.assertEqual(self.out, [{"event": "sweep_error", "error": "strongSwan: down"}])


class TrafficOfTest(unittest.TestCase):
    def test_bytes_are_summed_per_tunnel(self):
        ours = sa(rid=PEER.encode())
        ours["child-sas"] = {"a": {"state": b"INSTALLED", "bytes-in": b"10", "bytes-out": b"5"}}
        client = FakeVici([{"od-me-" + PEER: ours, "t1-b": sa()}])
        got = flow.traffic_of({"vici": "s"}, lambda path: client)
        self.assertEqual(got, {(PEER, "od-me-" + PEER): 15})

    def test_missing_counters_count_as_zero(self):
        client = FakeVici([{"od-me-" + PEER: sa()}])
        self.assertEqual(flow.traffic_of({"vici": "s"}, lambda path: client), {(PEER, "od-me-" + PEER): 0})

    def test_errors_become_peer_errors(self):
        with self.assertRaisesRegex(connector.PeerError, "strongSwan: x"):
            flow.traffic_of({"vici": "s"}, lambda path: FakeVici(error=OSError("x")))


class SweeperForTest(unittest.TestCase):
    def test_idle_off_runs_only_the_policy_sweep(self):
        with mock.patch.object(flow, "sweep") as s, mock.patch.object(flow, "idle_sweep") as i:
            flow.sweeper_for(flow.IDLE_OFF)({}, [].append, {})
        self.assertEqual((s.call_count, i.call_count), (1, 0))

    def test_idle_on_runs_both(self):
        with mock.patch.object(flow, "sweep") as s, mock.patch.object(flow, "idle_sweep") as i:
            flow.sweeper_for(IDLE)({}, [].append, {})
        self.assertEqual((s.call_count, i.call_count), (1, 1))


class SweepLoopTest(unittest.TestCase):
    def test_runs_until_stopped(self):
        waits = iter([False, False, True])
        calls = []
        flow.sweep_loop({}, [].append, None, flow.SWEEP_S, lambda s: next(waits), lambda cfg, out, state: calls.append(state))
        self.assertEqual(len(calls), 2)
        self.assertIs(calls[0], calls[1])

    def test_waits_the_sweep_interval(self):
        seen = []
        flow.sweep_loop({}, [].append, None, flow.SWEEP_S, lambda s: (seen.append(s), True)[1], lambda *a: None)
        self.assertEqual(seen, [flow.SWEEP_S])

    def test_a_custom_interval_is_used(self):
        seen = []
        flow.sweep_loop({}, [].append, None, 5, lambda s: (seen.append(s), True)[1], lambda *a: None)
        self.assertEqual(seen, [5])


class DeniedAskTest(unittest.TestCase):
    def test_403_is_a_denial(self):
        with self.assertRaises(connector.Denied):
            connector.ask({"base": "b", "token": "t", "ca": "c"}, PEER, lambda *a: (403, {"error": "not allowed"}))

    def test_404_is_not(self):
        with self.assertRaises(connector.PeerError) as cm:
            connector.ask({"base": "b", "token": "t", "ca": "c"}, PEER, lambda *a: (404, {"error": "peer not found"}))
        self.assertNotIsInstance(cm.exception, connector.Denied)


class FakeProc:
    def __init__(self, lines=(), err=""):
        self.stdout = iter(lines)
        self.stderr = io.StringIO(err)
        self.stops = 0

    def terminate(self):
        self.stops += 1


class StampTest(Base):
    def test_adds_the_time_in_milliseconds(self):
        logged = []
        with mock.patch.object(connector, "log", logged.append), mock.patch.object(flow.time, "time", return_value=1764831041.25449):
            flow.stamped({"event": "x"})
        self.assertEqual(logged, [{"event": "x", "at": 1764831041.254}])


class MainTest(Base):
    def setUp(self):
        super().setUp()
        token = os.path.join(self.tmp.name, "token")
        trust = os.path.join(self.tmp.name, "trust.pem")
        with open(token, "w") as f:
            f.write("t\n")
        with open(trust, "w") as f:
            f.write(PEM)
        self.argv = ["--id", ME, "--addr", OWN, "--base", "https://cp", "--token-file", token, "--ca", "ca.crt",
                     "--trust", trust, "--pubkey", self.cp.pub, "--protected", NET]
        self.logged = []
        self.patches = [mock.patch.object(connector, "log", self.logged.append)]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def test_capture_command_uses_the_guards_log_group(self):
        self.assertIn("nflog:%d" % guard.LOG_GROUP, flow.LOG_COMMAND)

    def test_protected_networks_are_required(self):
        argv = self.argv[:-2]
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
            flow.main(argv)
        self.assertEqual(raised.exception.code, 2)

    def test_firewall_failure_starts_nothing(self):
        with mock.patch.object(guard, "ensure", side_effect=guard.GuardError("no nft")), \
                mock.patch.object(flow.subprocess, "Popen") as popen:
            self.assertEqual(flow.main(self.argv), flow.FAILED)
        popen.assert_not_called()
        self.assertEqual(self.logged, [{"event": "failed", "error": "no nft"}])

    def test_bad_network_starts_nothing(self):
        argv = self.argv[:-1] + ["10.200.5.59/24"]
        with mock.patch.object(guard, "ensure", return_value=False), mock.patch.object(flow.subprocess, "Popen") as popen:
            self.assertEqual(flow.main(argv), flow.FAILED)
        popen.assert_not_called()
        self.assertIn("not a network", self.logged[0]["error"])

    def test_the_protected_set_is_replaced_before_capture_starts(self):
        order = []
        with mock.patch.object(guard, "ensure", side_effect=lambda p: order.append("ensure")), \
                mock.patch.object(guard, "set_protected", side_effect=lambda n: (order.append("set"), NETS)[1]), \
                mock.patch.object(flow.subprocess, "Popen", side_effect=lambda *a, **k: (order.append("capture"), FakeProc())[1]):
            flow.main(self.argv)
        self.assertEqual(order, ["ensure", "set", "capture"])

    def test_capture_that_ends_is_a_failure_with_its_message(self):
        proc = FakeProc(err="tcpdump: boom\n")
        with mock.patch.object(guard, "ensure", return_value=False), mock.patch.object(guard, "set_protected", return_value=NETS), \
                mock.patch.object(flow.subprocess, "Popen", return_value=proc):
            self.assertEqual(flow.main(self.argv), flow.FAILED)
        self.assertEqual(self.logged[0], {"event": "watching", "networks": [NET]})
        self.assertEqual(self.logged[1], {"event": "failed", "error": "log capture ended: tcpdump: boom"})
        self.assertEqual(proc.stops, 1)

    def test_capture_that_ends_without_a_message(self):
        with mock.patch.object(guard, "ensure", return_value=False), mock.patch.object(guard, "set_protected", return_value=NETS), \
                mock.patch.object(flow.subprocess, "Popen", return_value=FakeProc()):
            flow.main(self.argv)
        self.assertEqual(self.logged[1]["error"], "log capture ended: no output")

    def test_interrupt_is_a_clean_stop(self):
        proc = FakeProc()
        with mock.patch.object(guard, "ensure", return_value=False), mock.patch.object(guard, "set_protected", return_value=NETS), \
                mock.patch.object(flow.subprocess, "Popen", return_value=proc), \
                mock.patch.object(flow, "watch", side_effect=KeyboardInterrupt):
            self.assertEqual(flow.main(self.argv), flow.OK)
        self.assertGreaterEqual(proc.stops, 1)


if __name__ == "__main__":
    unittest.main()
