import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "agent2"))

import directory
import policy
import sign_policy

T0 = 1_800_000_000
FRESH_S = 120
VALID_S = 60
C = "ep-c.t42.vpn.1dome"
D = "ep-d.t42.vpn.1dome"
X = "ep-x.t99.vpn.1dome"
TOK_C = "tok-c"
TOK_D = "tok-d"
TOK_X = "tok-x"
ADDR_C = "10.200.5.63"
ADDR_D = "10.200.5.59"


def sh(*cmd):
    return subprocess.run(cmd, capture_output=True, check=True).stdout


class Clock:
    def __init__(self):
        self.t = T0

    def __call__(self):
        return self.t


class DirectoryBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.priv = os.path.join(self.tmp.name, "p.key")
        self.pub = os.path.join(self.tmp.name, "p.pub")
        sh("openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", self.priv)
        sh("openssl", "ec", "-in", self.priv, "-pubout", "-out", self.pub)
        self.tokens = os.path.join(self.tmp.name, "tokens.json")
        self.write_tokens({TOK_C: C, TOK_D: D, TOK_X: X})
        self.clock = Clock()
        self.logs = []
        self.d = directory.Directory(self.tokens, self.priv, self.clock, FRESH_S, VALID_S, self.logs.append)

    def write_tokens(self, obj):
        with open(self.tokens, "w") as f:
            json.dump(obj, f)

    def reg(self, token, addr, source="1.2.3.4"):
        return self.d.handle("POST", directory.PATH_REGISTER, "Bearer " + token, json.dumps({"addr": addr}).encode(), source)

    def ask(self, token, peer):
        return self.d.handle("GET", directory.PATH_PEER + peer, "Bearer " + token, b"", "1.2.3.4")


class DirectoryTest(DirectoryBase):
    def test_bad_token(self):
        self.assertEqual(self.reg("nope", ADDR_C)[0], 401)

    def test_no_token(self):
        self.assertEqual(self.d.handle("GET", directory.PATH_PEER + D, "", b"", "x")[0], 401)

    def test_register(self):
        self.assertEqual(self.reg(TOK_C, ADDR_C)[0], 200)

    def test_bad_address(self):
        self.assertEqual(self.reg(TOK_C, "not-an-ip")[0], 400)

    def test_missing_address(self):
        self.assertEqual(self.d.handle("POST", directory.PATH_REGISTER, "Bearer " + TOK_C, b"{}", "x")[0], 400)

    def test_unknown_peer(self):
        self.assertEqual(self.ask(TOK_C, D)[0], 404)

    def test_answer_is_signed(self):
        self.reg(TOK_D, ADDR_D)
        code, obj = self.ask(TOK_C, D)
        self.assertEqual(code, 200)
        self.assertTrue(policy.verify_signature(obj, self.pub))

    def test_answer_content(self):
        self.reg(TOK_D, ADDR_D)
        _, obj = self.ask(TOK_C, D)
        self.assertEqual((obj["peer"], obj["addr"], obj["for"]), (D, ADDR_D, C))
        self.assertEqual((obj["issued"], obj["expires"]), (T0, T0 + VALID_S))

    def test_answer_carries_the_address_the_request_came_from(self):
        self.reg(TOK_D, ADDR_D, source="172.16.6.152")
        _, obj = self.ask(TOK_C, D)
        self.assertEqual(obj["seen"], "172.16.6.152")

    def test_tampered_answer_fails(self):
        self.reg(TOK_D, ADDR_D)
        _, obj = self.ask(TOK_C, D)
        obj["addr"] = "6.6.6.6"
        self.assertFalse(policy.verify_signature(obj, self.pub))

    def test_stale_registration(self):
        self.reg(TOK_D, ADDR_D)
        self.clock.t += FRESH_S + 1
        self.assertEqual(self.ask(TOK_C, D)[0], 404)

    def who(self, token, addr):
        return self.d.handle("GET", directory.PATH_WHOIS + addr, "Bearer " + token, b"", "1.2.3.4")

    def test_whois_by_claimed_address(self):
        self.reg(TOK_D, ADDR_D)
        code, obj = self.who(TOK_C, ADDR_D)
        self.assertEqual(code, 200)
        self.assertEqual((obj["peer"], obj["addr"], obj["for"]), (D, ADDR_D, C))
        self.assertEqual((obj["issued"], obj["expires"]), (T0, T0 + VALID_S))

    def test_whois_by_seen_address(self):
        self.reg(TOK_D, ADDR_D, source="172.16.6.152")
        code, obj = self.who(TOK_C, "172.16.6.152")
        self.assertEqual((code, obj["peer"], obj["seen"]), (200, D, "172.16.6.152"))

    def test_whois_answer_is_signed(self):
        self.reg(TOK_D, ADDR_D)
        _, obj = self.who(TOK_C, ADDR_D)
        self.assertTrue(policy.verify_signature(obj, self.pub))

    def test_whois_needs_a_token(self):
        self.assertEqual(self.d.handle("GET", directory.PATH_WHOIS + ADDR_D, "", b"", "x")[0], 401)

    def test_whois_unknown_address(self):
        code, _ = self.who(TOK_C, ADDR_D)
        self.assertEqual(code, 404)
        self.assertEqual(self.logs[-1]["event"], "unknown_address")

    def test_whois_bad_address(self):
        self.assertEqual(self.who(TOK_C, "not-an-ip")[0], 400)

    def test_whois_stale_registration(self):
        self.reg(TOK_D, ADDR_D)
        self.clock.t += FRESH_S + 1
        self.assertEqual(self.who(TOK_C, ADDR_D)[0], 404)

    def test_whois_exactly_fresh_is_kept(self):
        self.reg(TOK_D, ADDR_D)
        self.clock.t += FRESH_S
        self.assertEqual(self.who(TOK_C, ADDR_D)[0], 200)

    def test_whois_other_tenant_looks_like_unknown(self):
        self.reg(TOK_X, ADDR_D)
        code, obj = self.who(TOK_C, ADDR_D)
        self.assertEqual((code, obj), (404, {"error": "address not found"}))

    def test_whois_own_address_is_not_a_peer(self):
        self.reg(TOK_C, ADDR_C)
        self.assertEqual(self.who(TOK_C, ADDR_C)[0], 404)

    def test_whois_ambiguous_address(self):
        self.write_tokens({TOK_C: C, TOK_D: D, "tok-e": "ep-e.t42.vpn.1dome"})
        self.reg(TOK_D, ADDR_D)
        self.reg("tok-e", ADDR_D)
        code, obj = self.who(TOK_C, ADDR_D)
        self.assertEqual((code, obj), (409, {"error": "address is ambiguous"}))
        self.assertEqual(self.logs[-1]["count"], 2)

    def test_whois_picks_the_right_one_among_many(self):
        self.write_tokens({TOK_C: C, TOK_D: D, "tok-e": "ep-e.t42.vpn.1dome"})
        self.reg(TOK_D, ADDR_D)
        self.reg("tok-e", "10.200.5.77")
        _, obj = self.who(TOK_C, "10.200.5.77")
        self.assertEqual(obj["peer"], "ep-e.t42.vpn.1dome")

    def test_exactly_fresh_is_kept(self):
        self.reg(TOK_D, ADDR_D)
        self.clock.t += FRESH_S
        self.assertEqual(self.ask(TOK_C, D)[0], 200)

    def test_reregister_refreshes(self):
        self.reg(TOK_D, ADDR_D)
        self.clock.t += FRESH_S - 1
        self.reg(TOK_D, ADDR_D)
        self.clock.t += FRESH_S - 1
        self.assertEqual(self.ask(TOK_C, D)[0], 200)

    def test_new_address_replaces_old(self):
        self.reg(TOK_D, ADDR_D)
        self.reg(TOK_D, "10.9.9.9")
        self.assertEqual(self.ask(TOK_C, D)[1]["addr"], "10.9.9.9")

    def test_other_tenant_refused(self):
        self.reg(TOK_X, "10.1.1.1")
        self.assertEqual(self.ask(TOK_C, X)[0], 403)

    def test_other_tenant_not_disclosed_either_way(self):
        self.reg(TOK_C, ADDR_C)
        self.assertEqual(self.ask(TOK_X, C)[0], 403)

    def test_bad_peer_name(self):
        self.assertEqual(self.ask(TOK_C, "a b;c")[0], 400)

    def test_answer_is_for_the_asker(self):
        self.reg(TOK_D, ADDR_D)
        self.reg(TOK_C, ADDR_C)
        self.assertEqual(self.ask(TOK_C, D)[1]["for"], C)
        self.assertEqual(self.ask(TOK_D, C)[1]["for"], D)

    def test_tokens_are_read_per_request(self):
        self.write_tokens({})
        self.assertEqual(self.reg(TOK_C, ADDR_C)[0], 401)
        self.write_tokens({TOK_C: C})
        self.assertEqual(self.reg(TOK_C, ADDR_C)[0], 200)

    def test_unknown_path(self):
        self.assertEqual(self.d.handle("GET", "/other", "Bearer " + TOK_C, b"", "x")[0], 404)

    def test_wrong_method(self):
        self.assertEqual(self.d.handle("GET", directory.PATH_REGISTER, "Bearer " + TOK_C, b"", "x")[0], 404)

    def test_log_records_source(self):
        self.reg(TOK_C, ADDR_C, source="9.9.9.9")
        self.assertEqual(self.logs[0]["source"], "9.9.9.9")

    def test_tenant_of(self):
        self.assertEqual(directory.tenant_of(C), "t42")
        self.assertEqual(directory.tenant_of("plain"), "")


FAR = 4_000_000_000
PAST = 1


class StateFileTest(DirectoryBase):
    def setUp(self):
        super().setUp()
        self.state = os.path.join(self.tmp.name, "state.json")

    def fresh(self):
        return directory.Directory(self.tokens, self.priv, self.clock, FRESH_S, VALID_S, self.logs.append,
                                   state_file=self.state)

    def test_registration_survives_a_restart(self):
        first = self.fresh()
        first.handle("POST", directory.PATH_REGISTER, "Bearer " + TOK_D, json.dumps({"addr": ADDR_D}).encode(), "1.2.3.4")
        self.d = self.fresh()
        self.assertEqual(self.ask(TOK_C, D)[1]["addr"], ADDR_D)

    def test_restore_is_logged_with_the_count(self):
        first = self.fresh()
        first.handle("POST", directory.PATH_REGISTER, "Bearer " + TOK_D, json.dumps({"addr": ADDR_D}).encode(), "1.2.3.4")
        self.fresh()
        self.assertIn({"event": "restored", "count": 1}, self.logs)

    def test_no_state_file_starts_empty(self):
        self.assertEqual(self.fresh().seen, {})

    def test_state_file_is_private(self):
        self.fresh().handle("POST", directory.PATH_REGISTER, "Bearer " + TOK_D, json.dumps({"addr": ADDR_D}).encode(), "1.2.3.4")
        self.assertEqual(os.stat(self.state).st_mode & 0o777, directory.STATE_MODE)

    def test_restored_entry_still_expires(self):
        first = self.fresh()
        first.handle("POST", directory.PATH_REGISTER, "Bearer " + TOK_D, json.dumps({"addr": ADDR_D}).encode(), "1.2.3.4")
        self.d = self.fresh()
        self.clock.t += FRESH_S + 1
        self.assertEqual(self.ask(TOK_C, D)[0], 404)

    def test_without_a_state_file_nothing_is_written(self):
        self.reg(TOK_D, ADDR_D)
        self.assertFalse(os.path.exists(self.state))

    def test_default_freshness_covers_the_certificate_cycle(self):
        self.assertGreaterEqual(directory.FRESH_S, 24 * 3600)


class PolicyEnforcementTest(DirectoryBase):
    def setUp(self):
        super().setUp()
        self.pdir = os.path.join(self.tmp.name, "policy")
        os.mkdir(self.pdir)
        self.d = directory.Directory(self.tokens, self.priv, self.clock, FRESH_S, VALID_S, self.logs.append,
                                     policy_dir=self.pdir, pubkey=self.pub)
        self.reg(TOK_C, ADDR_C)
        self.reg(TOK_D, ADDR_D)

    def put(self, name, obj, signed=True):
        obj = sign_policy.sign(obj, self.priv) if signed else obj
        with open(os.path.join(self.pdir, name), "w") as f:
            json.dump(obj, f)

    def tenant(self, denied=(), **extra):
        self.put("tenant.json", {"tenant_id": "t42", "scope": "tenant", "policy_version": 1,
                                 "denied_peers": [{"ike_identity": i, "until": FAR} for i in denied], **extra})

    def endpoint(self, ident, rules):
        self.put("endpoint-%s.json" % ident, {"tenant_id": "t42", "endpoint_id": ident, "policy_version": 1,
                                              "rules": rules, "groups": {}})

    def test_open_tenant_allows(self):
        self.tenant()
        self.assertEqual(self.ask(TOK_C, D)[0], 200)

    def test_peer_denied_by_tenant(self):
        self.tenant([D])
        code, obj = self.ask(TOK_C, D)
        self.assertEqual((code, obj["error"]), (403, "not allowed: denied by tenant policy"))

    def test_requester_denied_by_tenant(self):
        self.tenant([C])
        self.assertEqual(self.ask(TOK_C, D)[0], 403)

    def test_expired_tenant_denial_is_ignored(self):
        self.put("tenant.json", {"tenant_id": "t42", "scope": "tenant", "policy_version": 1,
                                 "denied_peers": [{"ike_identity": D, "until": PAST}]})
        self.assertEqual(self.ask(TOK_C, D)[0], 200)

    def test_allow_only_blocks_others(self):
        self.tenant()
        self.endpoint(C, [{"action": "allow_only", "peers": ["endpoint:" + X]}])
        code, obj = self.ask(TOK_C, D)
        self.assertEqual((code, obj["error"]), (403, "not allowed: denied by endpoint policy"))

    def test_allow_only_lets_the_listed_peer(self):
        self.tenant()
        self.endpoint(C, [{"action": "allow_only", "peers": ["endpoint:" + D]}])
        self.assertEqual(self.ask(TOK_C, D)[0], 200)

    def test_deny_rule_blocks(self):
        self.tenant()
        self.endpoint(C, [{"action": "deny", "scope": "peer", "peer": D}])
        self.assertEqual(self.ask(TOK_C, D)[0], 403)

    def test_deny_beats_allow_only(self):
        self.tenant()
        self.endpoint(C, [{"action": "allow_only", "peers": [D]}, {"action": "deny", "scope": "peer", "peer": D}])
        self.assertEqual(self.ask(TOK_C, D)[0], 403)

    def test_the_targets_own_policy_applies_too(self):
        self.tenant()
        self.endpoint(D, [{"action": "deny", "scope": "peer", "peer": C}])
        self.assertEqual(self.ask(TOK_C, D)[0], 403)

    def test_unrelated_endpoint_rule_does_not_block(self):
        self.tenant()
        self.endpoint(C, [{"action": "deny", "scope": "peer", "peer": X}])
        self.assertEqual(self.ask(TOK_C, D)[0], 200)

    def test_missing_tenant_file_fails_closed(self):
        self.assertEqual(self.ask(TOK_C, D)[0], 403)

    def test_bad_signature_fails_closed(self):
        self.tenant()
        path = os.path.join(self.pdir, "tenant.json")
        with open(path) as f:
            obj = json.load(f)
        obj["policy_version"] = 2
        with open(path, "w") as f:
            json.dump(obj, f)
        self.assertEqual(self.ask(TOK_C, D)[1]["error"], "not allowed: policy file has a bad signature")

    def test_unsigned_endpoint_file_fails_closed(self):
        self.tenant()
        self.put("endpoint-%s.json" % C, {"rules": []}, signed=False)
        self.assertEqual(self.ask(TOK_C, D)[0], 403)

    def test_garbage_file_fails_closed(self):
        with open(os.path.join(self.pdir, "tenant.json"), "w") as f:
            f.write("not json")
        self.assertEqual(self.ask(TOK_C, D)[1]["error"], "not allowed: policy file unreadable")

    def test_unknown_rule_action_fails_closed(self):
        self.tenant()
        self.endpoint(C, [{"action": "maybe"}])
        self.assertEqual(self.ask(TOK_C, D)[1]["error"], "not allowed: policy file is invalid")

    def test_whois_follows_the_same_rules(self):
        self.tenant([D])
        self.assertEqual(self.d.handle("GET", directory.PATH_WHOIS + ADDR_D, "Bearer " + TOK_C, b"", "1.2.3.4")[0], 403)

    def test_changes_apply_without_restart(self):
        self.tenant()
        self.assertEqual(self.ask(TOK_C, D)[0], 200)
        self.tenant([D])
        self.assertEqual(self.ask(TOK_C, D)[0], 403)
        self.tenant()
        self.assertEqual(self.ask(TOK_C, D)[0], 200)

    def test_refusal_is_logged(self):
        self.tenant([D])
        self.ask(TOK_C, D)
        self.assertIn({"event": "refused", "id": C, "peer": D, "why": "denied by tenant policy"}, self.logs)

    def test_without_a_policy_dir_nothing_changes(self):
        plain = directory.Directory(self.tokens, self.priv, self.clock, FRESH_S, VALID_S)
        plain.handle("POST", directory.PATH_REGISTER, "Bearer " + TOK_D, json.dumps({"addr": ADDR_D}).encode(), "1.2.3.4")
        self.assertEqual(plain.handle("GET", directory.PATH_PEER + D, "Bearer " + TOK_C, b"", "1.2.3.4")[0], 200)


    def test_repeat_lookup_verifies_once(self):
        self.tenant()
        calls = []
        real = policy.verify_signature
        policy.verify_signature = lambda *a: calls.append(a) or real(*a)
        self.addCleanup(setattr, policy, "verify_signature", real)
        directory.VERIFIED.clear()
        self.ask(TOK_C, D)
        first = len(calls)
        self.ask(TOK_C, D)
        self.assertEqual((first, len(calls)), (1, 1))

    def test_changed_file_is_verified_again(self):
        self.tenant()
        self.assertEqual(self.ask(TOK_C, D)[0], 200)
        self.put("tenant.json", {"tenant_id": "t42", "scope": "tenant", "policy_version": 2,
                                 "denied_peers": []}, signed=False)
        code, obj = self.ask(TOK_C, D)
        self.assertEqual((code, obj["error"]), (403, "not allowed: policy file has a bad signature"))

    def test_changed_denial_applies_at_once(self):
        self.tenant()
        self.assertEqual(self.ask(TOK_C, D)[0], 200)
        self.tenant([D])
        self.assertEqual(self.ask(TOK_C, D)[0], 403)

class TokenFileTest(DirectoryBase):
    def test_removed_token_is_refused_after_the_file_changes(self):
        self.reg(TOK_D, ADDR_D)
        self.assertEqual(self.ask(TOK_C, D)[0], 200)
        self.write_tokens({TOK_D: D, TOK_X: X})
        self.assertEqual(self.ask(TOK_C, D)[0], 401)

    def test_added_token_is_accepted_after_the_file_changes(self):
        self.write_tokens({TOK_C: C, TOK_D: D, TOK_X: X, "tok-new": "ep-n.t42.vpn.1dome"})
        self.assertEqual(self.reg("tok-new", ADDR_C)[0], 200)


class DeferredSaveTest(DirectoryBase):
    def setUp(self):
        super().setUp()
        self.state = os.path.join(self.tmp.name, "state.json")
        self.d = directory.Directory(self.tokens, self.priv, self.clock, FRESH_S, VALID_S, self.logs.append,
                                     state_file=self.state, save_s=directory.SAVE_S)

    def saved(self):
        with open(self.state) as f:
            return json.load(f)

    def test_registration_is_written_at_the_flush(self):
        self.reg(TOK_D, ADDR_D)
        self.assertFalse(os.path.exists(self.state))
        self.d.flush()
        self.assertIn(D, self.saved())

    def test_flush_without_a_change_writes_nothing(self):
        self.d.flush()
        self.assertFalse(os.path.exists(self.state))

    def test_saver_flushes_after_each_wait(self):
        self.reg(TOK_D, ADDR_D)
        waits = []

        def stop(s):
            waits.append(s)
            if len(waits) > 1:
                raise KeyboardInterrupt

        with self.assertRaises(KeyboardInterrupt):
            self.d.saver(stop)
        self.assertEqual(waits, [directory.SAVE_S, directory.SAVE_S])
        self.assertIn(D, self.saved())


CLIENT_WAIT_S = 5


class TlsServerTest(DirectoryBase):
    def setUp(self):
        super().setUp()
        self.cert = os.path.join(self.tmp.name, "tls.crt")
        key = os.path.join(self.tmp.name, "tls.key")
        sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", key,
           "-out", self.cert, "-subj", "/CN=localhost", "-days", "1", "-addext", "subjectAltName=IP:127.0.0.1")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.cert, key)
        self.srv = directory.Server(("127.0.0.1", 0), directory.make_handler(self.d))
        self.srv.tls = ctx
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.port = self.srv.server_address[1]
        self.reg(TOK_D, ADDR_D)

    def get(self, token, peer):
        req = urllib.request.Request("https://127.0.0.1:%d%s%s" % (self.port, directory.PATH_PEER, peer),
                                     headers={"Authorization": "Bearer " + token})
        ctx = ssl.create_default_context(cafile=self.cert)
        with urllib.request.urlopen(req, timeout=CLIENT_WAIT_S, context=ctx) as r:
            return r.status, json.loads(r.read())

    def test_lookup_over_tls(self):
        code, obj = self.get(TOK_C, D)
        self.assertEqual((code, obj["addr"]), (200, ADDR_D))

    def test_a_stalled_client_does_not_block_others(self):
        stalled = socket.create_connection(("127.0.0.1", self.port))
        self.addCleanup(stalled.close)
        self.assertEqual(self.get(TOK_C, D)[0], 200)

    def test_a_client_that_drops_the_handshake_is_survived(self):
        socket.create_connection(("127.0.0.1", self.port)).close()
        self.assertEqual(self.get(TOK_C, D)[0], 200)


if __name__ == "__main__":
    unittest.main()
