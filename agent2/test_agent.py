import json
import tempfile
import threading
import unittest
import urllib.error
from http.server import ThreadingHTTPServer

import agent
import epm

A = "ep-a.t42.vpn.1dome"
B = "ep-b.t42.vpn.1dome"
TOK_A = "token-a"
TOK_B = "token-b"
LOCALHOST = "127.0.0.1"
FREE_PORT = 0
NO_CA = ""


def put(path, obj):
    with open(path, "w") as f:
        json.dump(obj, f)


class Served(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        d = self.t.name
        put(d + "/tokens.json", {TOK_A: A, TOK_B: B})
        put(d + "/tenant.json", {"scope": "tenant", "policy_version": 4})
        put(d + "/endpoint-%s.json" % A, {"endpoint_id": A, "policy_version": 7})
        e = epm.Epm(d + "/tokens.json", d, d + "/events.log")
        self.srv = ThreadingHTTPServer((LOCALHOST, FREE_PORT), epm.make_handler(e))
        self.base = "http://%s:%d" % (LOCALHOST, self.srv.server_address[1])
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.t.cleanup()

    def get(self, path, token=TOK_A, etag=""):
        return agent.fetch(self.base + path, token, NO_CA, etag)


class FetchTest(Served):
    def test_new_file(self):
        code, etag, obj = self.get(epm.PATH_TENANT)
        self.assertEqual((code, etag, obj["policy_version"]), (200, '"4"', 4))

    def test_endpoint_file(self):
        code, etag, obj = self.get(epm.PATH_ENDPOINT)
        self.assertEqual((code, etag, obj["endpoint_id"]), (200, '"7"', A))

    def test_same_etag_means_no_change(self):
        self.assertEqual(self.get(epm.PATH_TENANT, etag='"4"'), (304, "", None))

    def test_old_etag_gets_the_file(self):
        self.assertEqual(self.get(epm.PATH_TENANT, etag='"3"')[0], 200)

    def test_endpoint_without_a_file(self):
        self.assertEqual(self.get(epm.PATH_ENDPOINT, token=TOK_B), (404, "", None))

    def test_etag_round_trip(self):
        _, etag, _ = self.get(epm.PATH_TENANT)
        self.assertEqual(self.get(epm.PATH_TENANT, etag=etag)[0], 304)

    def test_bad_token_raises(self):
        with self.assertRaises(urllib.error.HTTPError) as c:
            self.get(epm.PATH_TENANT, token="nope")
        self.assertEqual(c.exception.code, 401)

    def test_unknown_path_looks_like_no_file(self):
        self.assertEqual(self.get("/v1/vpn/other"), (404, "", None))


class DownTest(unittest.TestCase):
    def test_server_not_running_raises(self):
        with self.assertRaises(urllib.error.URLError):
            agent.fetch("http://%s:1/x" % LOCALHOST, TOK_A, NO_CA)


if __name__ == "__main__":
    unittest.main()
