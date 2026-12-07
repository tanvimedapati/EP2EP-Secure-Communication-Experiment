import os
import socket
import tempfile
import threading
import unittest

import fake_wire as w
import vici_min as v
import vici.protocol as official

SA_A = {"uniqueid": "5", "state": "ESTABLISHED", "local-id": "ep-a.t42.vpn.1dome", "remote-id": "ep-b.t42.vpn.1dome",
        "initiator": "yes", "established": "42", "child-sas": {"t1-b-1": {"state": "INSTALLED"}}}
SA_B = {"uniqueid": "6", "state": "CONNECTING", "local-id": "ep-a.t42.vpn.1dome", "remote-id": "ep-c.t42.vpn.1dome",
        "initiator": "no"}
SA_OLD = {"uniqueid": "7", "state": "ESTABLISHED", "local-id": "ep-a.t42.vpn.1dome", "remote-id": "ep-b.t42.vpn.1dome"}
OK = {"success": "yes"}


class CodecTest(unittest.TestCase):
    MSG = {"a": "1", "s": {"k": "v", "t": {"deep": "x"}}, "l": ["p", "q"]}

    def test_key_value_bytes(self):
        self.assertEqual(w.encode({"a": "bc"}), b"\x03\x01a\x00\x02bc")

    def test_helper_round_trip(self):
        self.assertEqual(w.decode(w.encode(self.MSG)), self.MSG)

    def test_official_codec_reads_what_the_helper_writes(self):
        got = official.Message.deserialize(official.FiniteStream(w.encode(self.MSG)))
        self.assertEqual(got["s"]["t"]["deep"], b"x")
        self.assertEqual(got["l"], [b"p", b"q"])

    def test_helper_reads_what_the_official_codec_writes(self):
        back = w.decode(official.Message.serialize(self.MSG))
        self.assertEqual(back, self.MSG)

    def test_packets_are_the_same(self):
        official_packet = official.Packet.request("terminate", official.Message.serialize({"ike-id": "5"}))
        self.assertEqual(w.packet(w.CMD_REQUEST, "terminate", {"ike-id": "5"})[4:], official_packet)


class FakeCharon:
    def __init__(self, path, sas=(), terminate=OK, known=True):
        self.sas = sas
        self.terminate = terminate
        self.known = known
        self.seen = []
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(path)
        self.srv.listen(5)
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while True:
            try:
                conn, _ = self.srv.accept()
            except OSError:
                return
            self.talk(conn)

    def talk(self, conn):
        with conn:
            while True:
                try:
                    kind, body = w.read_packet(conn)
                except w.ViciError:
                    return
                name, pos = w.take_name(body, 0)
                if kind in (w.EVENT_REGISTER, w.EVENT_UNREGISTER):
                    self.seen.append(("event", name))
                    conn.sendall(w.packet(w.EVENT_CONFIRM, None, None))
                    continue
                msg = w.decode(body[pos:])
                self.seen.append((name, msg))
                if not self.known:
                    conn.sendall(w.packet(w.CMD_UNKNOWN, None, None))
                elif name == w.LIST_SAS:
                    for conn_name, sa in self.sas:
                        conn.sendall(w.packet(w.EVENT, w.LIST_SA_EVENT, {conn_name: sa}))
                    conn.sendall(w.packet(w.CMD_RESPONSE, None, None))
                else:
                    conn.sendall(w.packet(w.CMD_RESPONSE, None, self.terminate))

    def close(self):
        self.srv.close()


class Live(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.path = self.t.name + "/charon.vici"
        self.fakes = []

    def tearDown(self):
        for f in self.fakes:
            f.close()
        self.t.cleanup()

    def connect(self, **kw):
        self.fake = FakeCharon(self.path, **kw)
        self.fakes.append(self.fake)
        return v.Client(self.path, timeout=2)


class SessionsTest(Live):
    def test_listing(self):
        with self.connect(sas=[("t1-b", SA_A), ("t1-b", SA_B)]) as c:
            s = v.sessions(c)
        self.assertEqual([x["unique_id"] for x in s], ["5", "6"])

    def test_fields(self):
        with self.connect(sas=[("t1-b", SA_A)]) as c:
            s = v.sessions(c)[0]
        self.assertEqual(s, {"unique_id": "5", "state": "ESTABLISHED", "conn": "t1-b", "local_id": "ep-a.t42.vpn.1dome",
                             "remote_id": "ep-b.t42.vpn.1dome", "initiator": True, "established_s": 42,
                             "peer_cert_not_after": None})

    def test_responder_and_connecting(self):
        with self.connect(sas=[("t1-b", SA_B)]) as c:
            s = v.sessions(c)[0]
        self.assertEqual((s["initiator"], s["state"], s["established_s"]), (False, "CONNECTING", 0))

    def test_missing_initiator_field_means_responder(self):
        with self.connect(sas=[("t1-b", SA_OLD)]) as c:
            self.assertFalse(v.sessions(c)[0]["initiator"])

    def test_no_sessions(self):
        with self.connect() as c:
            self.assertEqual(v.sessions(c), [])

    def test_event_is_registered_and_released(self):
        with self.connect(sas=[("t1-b", SA_A)]) as c:
            v.sessions(c)
        self.assertEqual([x[0] for x in self.fake.seen], ["event", "list-sas", "event"])
        self.assertEqual(self.fake.seen[0][1], "list-sa")

    def test_two_listings_on_one_connection(self):
        with self.connect(sas=[("t1-b", SA_A)]) as c:
            self.assertEqual(len(v.sessions(c)), 1)
            self.assertEqual(len(v.sessions(c)), 1)

    def test_output_feeds_the_planner(self):
        import plan
        local = {"deny": {"ep-b.t42.vpn.1dome"}, "allow_only": set(), "rules": [], "groups": {}}
        with self.connect(sas=[("t1-b", SA_A)]) as c:
            acts = plan.plan(v.sessions(c), "ep-a.t42.vpn.1dome", local, 1_800_000_000)
        self.assertEqual([a[1] for a in acts], ["5"])


class TerminateTest(Live):
    def test_request_names_the_session(self):
        with self.connect() as c:
            v.terminate(c, "5")
        self.assertIn(("terminate", {"ike-id": "5", "force": "yes"}), self.fake.seen)
        self.assertEqual(self.fake.seen[0], ("event", "control-log"))

    def test_failure_raises_with_the_reason(self):
        with self.connect(terminate={"success": "no", "errmsg": "no matching SAs"}) as c:
            with self.assertRaises(v.ViciError) as e:
                v.terminate(c, "5")
        self.assertIn("no matching SAs", str(e.exception))

    def test_unknown_command_raises(self):
        with self.connect(known=False) as c:
            with self.assertRaises(v.ViciError):
                v.terminate(c, "5")


class ConnectTest(unittest.TestCase):
    def test_no_socket(self):
        with self.assertRaises(OSError):
            v.Client("/nonexistent/charon.vici")

    def test_server_closes_midway(self):
        with tempfile.TemporaryDirectory() as t:
            path = t + "/s"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(path)
            srv.listen(1)
            c = v.Client(path, timeout=2)
            conn, _ = srv.accept()
            conn.close()
            with self.assertRaises((v.ViciError, OSError)):
                v.sessions(c)
            c.close()
            srv.close()


if __name__ == "__main__":
    unittest.main()
