import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "agent2"))

import backoff
import connector
import guard
import sign_policy
import vici_min

NOW = 1_800_000_000
VALID_S = 60
ME = "ep-c.t42.vpn.1dome"
PEER = "ep-d.t42.vpn.1dome"
OWN = "10.200.5.63"
THEIRS = "10.200.5.59"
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


class FakeSession:
    def __init__(self, fail=None, up=False, loaded=True):
        self.calls = []
        self.fail = fail
        self.up = up
        self.loaded = loaded

    def list_conns(self, filters=None):
        self.calls.append(("list_conns", filters))
        return iter([{filters["ike"]: {}}] if self.loaded else [])

    def list_sas(self, filters=None):
        self.calls.append(("list_sas", filters))
        return iter([{filters["ike"]: {"state": b"ESTABLISHED"}}] if self.up else [])

    def load_conn(self, conn):
        self.calls.append(("load_conn", conn))

    def initiate(self, sa):
        self.calls.append(("initiate", sa))
        if self.fail:
            raise self.fail
        return iter([])

    def terminate(self, sa):
        self.calls.append(("terminate", sa))
        return iter([])

    def unload_conn(self, name):
        self.calls.append(("unload_conn", name))


class FakeClient:
    def __init__(self, session=None, refuse=None):
        self.session = session or FakeSession()
        self.refuse = refuse

    def __call__(self, path):
        if self.refuse:
            raise self.refuse
        return self

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeFw:
    def __init__(self, order=None, fail=None):
        self.calls = []
        self.order = order if order is not None else self.calls
        self.fail = fail

    def ensure(self, proto):
        self.order.append(("ensure", proto))
        if self.fail == "ensure":
            raise guard.GuardError("no nft")

    def protect(self, addr):
        self.order.append(("protect", addr))
        if self.fail == "protect":
            raise guard.GuardError("no room")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cp = Keys(self.tmp.name, "cp")
        self.other = Keys(self.tmp.name, "other")
        self.cfg = {"id": ME, "addr": OWN, "base": "https://cp", "token": "t", "ca": "ca.crt", "ca_pem": PEM,
                    "pubkey": self.cp.pub, "proto": PROTO, "vici": "sock"}

    def answer(self, keys=None, **kw):
        obj = {"peer": PEER, "addr": THEIRS, "for": ME, "issued": NOW, "expires": NOW + VALID_S, **kw}
        return sign_policy.sign(obj, (keys or self.cp).priv)


class PickTest(unittest.TestCase):
    def test_same_network_uses_the_claimed_address(self):
        self.assertEqual(connector.pick_addr(OWN, THEIRS, {"seen": "172.16.6.152"}), THEIRS)

    def test_other_network_uses_the_seen_address(self):
        self.assertEqual(connector.pick_addr(OWN, "10.200.6.54", {"seen": "172.16.6.132"}), "172.16.6.132")

    def test_no_seen_address_uses_the_claimed_one(self):
        self.assertEqual(connector.pick_addr(OWN, "10.200.6.54", {}), "10.200.6.54")

    def test_bad_seen_address_uses_the_claimed_one(self):
        self.assertEqual(connector.pick_addr(OWN, "10.200.6.54", {"seen": "nope"}), "10.200.6.54")


class AnswerTest(Base):
    def check(self, obj, peer=PEER, now=NOW):
        return connector.check_answer(obj, self.cp.pub, ME, peer, now)

    def test_good(self):
        self.assertEqual(self.check(self.answer()), THEIRS)

    def test_signed_by_someone_else(self):
        with self.assertRaisesRegex(connector.PeerError, "not signed"):
            self.check(self.answer(self.other))

    def test_tampered(self):
        obj = self.answer()
        obj["addr"] = "6.6.6.6"
        with self.assertRaisesRegex(connector.PeerError, "not signed"):
            self.check(obj)

    def test_unsigned(self):
        obj = self.answer()
        del obj["signature"]
        with self.assertRaises(connector.PeerError):
            self.check(obj)

    def test_wrong_peer(self):
        with self.assertRaisesRegex(connector.PeerError, "someone else"):
            self.check(self.answer(), peer="ep-z.t42.vpn.1dome")

    def test_for_someone_else(self):
        with self.assertRaisesRegex(connector.PeerError, "someone else"):
            self.check(self.answer(**{"for": "ep-q.t42.vpn.1dome"}))

    def test_expired(self):
        with self.assertRaisesRegex(connector.PeerError, "expired"):
            self.check(self.answer(), now=NOW + VALID_S + 1)

    def test_exactly_at_expiry_is_expired(self):
        with self.assertRaisesRegex(connector.PeerError, "expired"):
            self.check(self.answer(), now=NOW + VALID_S)

    def test_one_second_before_expiry(self):
        self.assertEqual(self.check(self.answer(), now=NOW + VALID_S - 1), THEIRS)

    def test_bad_address(self):
        with self.assertRaisesRegex(connector.PeerError, "valid address"):
            self.check(self.answer(addr="nope"))


class ShapeTest(unittest.TestCase):
    def test_selector_with_proto(self):
        self.assertEqual(connector.selector(OWN, "icmp"), OWN + "/32[icmp]")

    def test_selector_any(self):
        self.assertEqual(connector.selector(OWN, ""), OWN + "/32")

    def test_selector_v6(self):
        self.assertEqual(connector.selector("2001:db8::1", ""), "2001:db8::1/128")

    def test_conn_shape(self):
        conn = connector.conn_for(ME, OWN, PEER, THEIRS, PROTO, PEM)
        body = conn[connector.conn_name(ME, PEER)]
        self.assertEqual(body["local"]["id"], ME)
        self.assertEqual(body["remote"]["id"], PEER)
        self.assertEqual(body["remote"]["cacerts"], [PEM])
        self.assertEqual(body["remote_addrs"], [THEIRS])
        self.assertEqual(body["local_addrs"], [OWN])
        child = body["children"][connector.CHILD]
        self.assertEqual((child["local_ts"], child["remote_ts"]), ([OWN + "/32[icmp]"], [THEIRS + "/32[icmp]"]))
        self.assertEqual(child["mode"], "transport")
        self.assertEqual(child["updown"], connector.UPDOWN)

    def test_two_identities_on_one_host_get_different_names(self):
        self.assertNotEqual(connector.conn_name(ME, PEER), connector.conn_name("ep-q.t42.vpn.1dome", PEER))

    def test_one_identity_with_two_peers_gets_different_names(self):
        self.assertNotEqual(connector.conn_name(ME, PEER), connector.conn_name(ME, "ep-z.t42.vpn.1dome"))

    def test_reauthentication_is_hours_not_minutes(self):
        self.assertEqual(connector.REAUTH_TIME, "4h")
        body = connector.conn_for(ME, OWN, PEER, THEIRS, PROTO, PEM)[connector.conn_name(ME, PEER)]
        self.assertEqual(body["reauth_time"], connector.REAUTH_TIME)

    def test_dead_peer_check_is_minutes_not_seconds(self):
        self.assertEqual(connector.DPD_DELAY, "5m")
        body = connector.conn_for(ME, OWN, PEER, THEIRS, PROTO, PEM)[connector.conn_name(ME, PEER)]
        self.assertEqual(body["dpd_delay"], connector.DPD_DELAY)

    def test_dead_peer_check_can_be_set(self):
        body = connector.conn_for(ME, OWN, PEER, THEIRS, PROTO, PEM, dpd="10m")[connector.conn_name(ME, PEER)]
        self.assertEqual(body["dpd_delay"], "10m")

    def test_reauthentication_time_can_be_set(self):
        body = connector.conn_for(ME, OWN, PEER, THEIRS, PROTO, PEM, reauth="8h")[connector.conn_name(ME, PEER)]
        self.assertEqual(body["reauth_time"], "8h")

    def test_post_quantum_exchange(self):
        body = connector.conn_for(ME, OWN, PEER, THEIRS, PROTO, PEM)[connector.conn_name(ME, PEER)]
        self.assertIn("ke1_mlkem768", body["proposals"][0])
        self.assertIn("ke1_mlkem768", body["children"][connector.CHILD]["esp_proposals"][0])


class OpenTest(Base):
    def run_open(self, client, obj=None, now=NOW, fw=None):
        return connector.open_tunnel(self.cfg, PEER, now, ask=lambda c, p: obj or self.answer(), connect=client,
                                     fw=fw or FakeFw())

    def test_loads_then_initiates(self):
        client = FakeClient()
        name, addr, fresh = self.run_open(client)
        self.assertEqual((name, addr, fresh), (connector.conn_name(ME, PEER), THEIRS, True))
        self.assertEqual([c[0] for c in client.session.calls], ["list_sas", "load_conn", "initiate"])
        self.assertEqual(client.session.calls[2][1], {"child": connector.CHILD, "ike": name})

    def test_already_up_is_left_alone(self):
        client = FakeClient(FakeSession(up=True))
        name, addr, fresh = self.run_open(client)
        self.assertFalse(fresh)
        self.assertEqual([c[0] for c in client.session.calls], ["list_sas", "list_conns"])

    def test_up_but_connection_was_unloaded_reloads_without_initiating(self):
        client = FakeClient(FakeSession(up=True, loaded=False))
        name, addr, fresh = self.run_open(client)
        self.assertFalse(fresh)
        self.assertEqual([c[0] for c in client.session.calls], ["list_sas", "list_conns", "load_conn"])

    def test_already_up_still_checks_the_answer(self):
        client = FakeClient(FakeSession(up=True))
        with self.assertRaises(connector.PeerError):
            self.run_open(client, obj=self.answer(self.other))
        self.assertEqual(client.session.calls, [])

    def test_bad_answer_touches_nothing(self):
        client = FakeClient()
        with self.assertRaises(connector.PeerError):
            self.run_open(client, obj=self.answer(self.other))
        self.assertEqual(client.session.calls, [])

    def test_ask_failure_touches_nothing(self):
        client = FakeClient()

        def refuse(c, p):
            raise connector.PeerError("peer not found")

        with self.assertRaisesRegex(connector.PeerError, "peer not found"):
            connector.open_tunnel(self.cfg, PEER, NOW, ask=refuse, connect=client)
        self.assertEqual(client.session.calls, [])

    def test_strongswan_refuses(self):
        client = FakeClient(FakeSession(fail=vici_min.vici_exception.CommandException("no route")))
        with self.assertRaises(connector.PeerError):
            self.run_open(client)

    def test_strongswan_down(self):
        with self.assertRaisesRegex(connector.PeerError, "strongSwan"):
            self.run_open(FakeClient(refuse=FileNotFoundError("socket")))

    def test_peer_is_protected_before_anything_else(self):
        order = []
        fw = FakeFw(order)
        client = FakeClient()
        client.session.calls = order
        self.run_open(client, fw=fw)
        self.assertEqual(order[0], ("ensure", PROTO))
        self.assertEqual(order[1], ("protect", THEIRS))
        self.assertEqual(order[2][0], "list_sas")

    def test_peer_is_protected_even_if_the_tunnel_is_refused(self):
        order = []
        client = FakeClient(FakeSession(fail=vici_min.vici_exception.CommandException("denied")))
        with self.assertRaises(connector.PeerError):
            self.run_open(client, fw=FakeFw(order))
        self.assertIn(("protect", THEIRS), order)

    def test_bad_answer_protects_nothing(self):
        order = []
        with self.assertRaises(connector.PeerError):
            self.run_open(FakeClient(), obj=self.answer(self.other), fw=FakeFw(order))
        self.assertEqual(order, [])

    def test_firewall_failure_stops_the_open(self):
        client = FakeClient()
        for stage in ("ensure", "protect"):
            with self.assertRaisesRegex(connector.PeerError, "firewall"):
                self.run_open(client, fw=FakeFw(fail=stage))
        self.assertEqual(client.session.calls, [])

    def test_close(self):
        client = FakeClient(FakeSession(up=True))
        name = connector.close_tunnel(self.cfg, PEER, connect=client)
        self.assertEqual([c[0] for c in client.session.calls], ["list_sas", "terminate", "list_conns", "unload_conn"])
        self.assertEqual(client.session.calls[-1][1], {"name": name})

    def test_close_when_the_other_side_already_closed(self):
        client = FakeClient(FakeSession(up=False))
        connector.close_tunnel(self.cfg, PEER, connect=client)
        self.assertEqual([c[0] for c in client.session.calls], ["list_sas", "list_conns", "unload_conn"])

    def test_close_when_nothing_is_loaded(self):
        client = FakeClient(FakeSession(up=False, loaded=False))
        connector.close_tunnel(self.cfg, PEER, connect=client)
        self.assertEqual([c[0] for c in client.session.calls], ["list_sas", "list_conns"])


class WireTest(Base):
    def test_register_sends_address(self):
        seen = []

        def send(base, path, token, ca, method, body=None):
            seen.append((path, method, body))
            return 200, {}

        connector.register(self.cfg, send)
        self.assertEqual(seen, [(connector.PATH_REGISTER, "POST", {"addr": OWN})])

    def test_register_refused(self):
        with self.assertRaisesRegex(connector.PeerError, "bad token"):
            connector.register(self.cfg, lambda *a, **k: (401, {"error": "bad token"}))

    def test_ask_refused(self):
        with self.assertRaisesRegex(connector.PeerError, "peer not found"):
            connector.ask(self.cfg, PEER, lambda *a, **k: (404, {"error": "peer not found"}))

    def test_ask_path(self):
        seen = []

        def send(base, path, token, ca, method, body=None):
            seen.append((path, method))
            return 200, {"x": 1}

        self.assertEqual(connector.ask(self.cfg, PEER, send), {"x": 1})
        self.assertEqual(seen, [(connector.PATH_PEER + PEER, "GET")])


SEEN = "172.16.6.152"


class WhoisTest(Base):
    def peer(self, obj, addr=THEIRS, now=NOW):
        return connector.peer_of(obj, self.cp.pub, ME, addr, now)

    def test_claimed_address(self):
        self.assertEqual(self.peer(self.answer()), PEER)

    def test_seen_address(self):
        self.assertEqual(self.peer(self.answer(seen=SEEN), addr=SEEN), PEER)

    def test_another_address(self):
        with self.assertRaisesRegex(connector.PeerError, "another address"):
            self.peer(self.answer(), addr="10.200.5.1")

    def test_signed_by_someone_else(self):
        with self.assertRaisesRegex(connector.PeerError, "not signed"):
            self.peer(self.answer(self.other))

    def test_tampered_peer(self):
        obj = self.answer()
        obj["peer"] = "ep-z.t42.vpn.1dome"
        with self.assertRaisesRegex(connector.PeerError, "not signed"):
            self.peer(obj)

    def test_for_someone_else(self):
        with self.assertRaisesRegex(connector.PeerError, "someone else"):
            self.peer(self.answer(**{"for": "ep-q.t42.vpn.1dome"}))

    def test_expired(self):
        with self.assertRaisesRegex(connector.PeerError, "expired"):
            self.peer(self.answer(), now=NOW + VALID_S)

    def test_peer_name_with_a_path_is_refused(self):
        with self.assertRaisesRegex(connector.PeerError, "no valid peer"):
            self.peer(self.answer(peer="../etc/passwd"))

    def test_peer_name_that_is_not_text_is_refused(self):
        with self.assertRaisesRegex(connector.PeerError, "no valid peer"):
            self.peer(self.answer(peer=7))

    def test_missing_peer_is_refused(self):
        obj = {"addr": THEIRS, "for": ME, "issued": NOW, "expires": NOW + VALID_S}
        with self.assertRaisesRegex(connector.PeerError, "no valid peer"):
            self.peer(sign_policy.sign(obj, self.cp.priv))

    def test_asks_the_whois_path(self):
        seen = []

        def send(base, path, token, ca, method, body=None):
            seen.append((base, path, token, ca, method, body))
            return 200, {"peer": PEER}

        self.assertEqual(connector.whois(self.cfg, THEIRS, send), {"peer": PEER})
        self.assertEqual(seen, [("https://cp", "/v1/vpn/directory/whois/" + THEIRS, "t", "ca.crt", "GET", None)])

    def test_refusal_is_reported(self):
        with self.assertRaisesRegex(connector.PeerError, "address not found"):
            connector.whois(self.cfg, THEIRS, lambda *a, **k: (404, {"error": "address not found"}))

    def test_refusal_without_a_message(self):
        with self.assertRaisesRegex(connector.PeerError, "status 500"):
            connector.whois(self.cfg, THEIRS, lambda *a, **k: (500, {}))


class ServeTest(Base):
    def test_firewall_is_set_up_before_the_first_registration(self):
        order = []
        sent = []
        connector.serve(self.cfg, sleep=lambda s: None, stop=lambda: len(sent) >= 1, out=lambda r: None,
                        send=lambda *a, **k: (sent.append(1), (200, {}))[1], fw=FakeFw(order))
        self.assertEqual(order, [("ensure", PROTO)])

    def test_firewall_failure_stops_serving(self):
        with self.assertRaisesRegex(connector.PeerError, "firewall"):
            connector.serve(self.cfg, sleep=lambda s: None, stop=lambda: False, out=lambda r: None,
                            send=lambda *a, **k: (200, {}), fw=FakeFw(fail="ensure"))

    def loop(self, sends, rounds):
        waits, events = [], []
        count = {"n": 0}
        results = iter(sends)

        def send(*a, **k):
            return next(results)

        def sleep(s):
            waits.append(s)
            count["n"] += 1

        connector.serve(self.cfg, sleep=sleep, stop=lambda: count["n"] >= rounds, out=events.append, send=send, fw=FakeFw(), rand=lambda: 0.5)
        return waits, events

    def test_registers_and_waits(self):
        waits, events = self.loop([(200, {})], 1)
        self.assertEqual(waits, [connector.REG_S])
        self.assertEqual(events[0]["event"], "registered")

    def test_refusal_retries_sooner(self):
        waits, events = self.loop([(401, {"error": "bad token"}), (200, {})], 2)
        self.assertEqual(waits, [backoff.wait_s(1, lambda: 0.5), connector.REG_S])
        self.assertEqual(events[0]["event"], "error")

    def test_network_error_retries_sooner(self):
        def boom(*a, **k):
            raise OSError("down")

        waits, events = [], []
        count = {"n": 0}

        def sleep(s):
            waits.append(s)
            count["n"] += 1

        connector.serve(self.cfg, sleep=sleep, stop=lambda: count["n"] >= 1, out=events.append, send=boom, fw=FakeFw(), rand=lambda: 0.5)
        self.assertEqual(waits, [backoff.wait_s(1, lambda: 0.5)])
        self.assertIn("down", events[0]["error"])

    def fail_waits(self, rounds, rand=lambda: 1.0):
        waits = []
        connector.serve(self.cfg, sleep=waits.append, stop=lambda: len(waits) >= rounds, out=lambda r: None,
                        send=lambda *a, **k: (500, {}), fw=FakeFw(), rand=rand)
        return waits

    def test_repeated_failures_wait_longer_each_time(self):
        waits = self.fail_waits(4)
        self.assertEqual(waits, [backoff.BASE_S * backoff.FACTOR ** i for i in range(4)])

    def test_failure_wait_stops_growing_at_the_cap(self):
        self.assertEqual(self.fail_waits(30)[-1], backoff.MAX_S)

    def test_failure_wait_is_spread(self):
        low = self.fail_waits(3, rand=lambda: 0.0)
        high = self.fail_waits(3, rand=lambda: 1.0)
        self.assertTrue(all(a < b for a, b in zip(low, high)))

    def test_success_resets_the_failure_count(self):
        results = iter([(500, {}), (500, {}), (200, {}), (500, {})])
        waits = []
        connector.serve(self.cfg, sleep=waits.append, stop=lambda: len(waits) >= 4, out=lambda r: None,
                        send=lambda *a, **k: next(results), fw=FakeFw(), rand=lambda: 1.0)
        self.assertEqual((waits[0], waits[1]), (backoff.BASE_S, backoff.BASE_S * backoff.FACTOR))
        self.assertEqual(waits[3], backoff.BASE_S)

    def test_error_event_says_when_it_will_retry(self):
        events = []
        connector.serve(self.cfg, sleep=lambda s: None, stop=lambda: len(events) >= 1, out=events.append,
                        send=lambda *a, **k: (500, {}), fw=FakeFw(), rand=lambda: 1.0)
        self.assertEqual(events[0]["retry_in_s"], backoff.BASE_S)

    def wait_for(self, rand):
        waits = []
        connector.serve(self.cfg, sleep=waits.append, stop=lambda: bool(waits), out=lambda r: None,
                        send=lambda *a, **k: (200, {}), fw=FakeFw(), rand=lambda: rand)
        return waits[0]

    def test_refresh_is_spread_below(self):
        self.assertAlmostEqual(self.wait_for(0.0), connector.REG_S * (1 - connector.REG_SPREAD))

    def test_refresh_is_spread_above(self):
        self.assertAlmostEqual(self.wait_for(1.0), connector.REG_S * (1 + connector.REG_SPREAD))

    def test_refresh_is_hours_not_seconds(self):
        self.assertGreaterEqual(connector.REG_S, 3600)


if __name__ == "__main__":
    unittest.main()
