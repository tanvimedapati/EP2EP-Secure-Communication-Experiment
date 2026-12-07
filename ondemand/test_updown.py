import os
import stat
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "updown.sh")
PEER = "10.200.5.59"
FAKE_NFT = "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$NFT_LOG\"\nexit ${NFT_EXIT:-0}\n"


class UpdownTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.log = os.path.join(self.tmp.name, "nft.log")
        nft = os.path.join(self.tmp.name, "nft")
        with open(nft, "w") as f:
            f.write(FAKE_NFT)
        os.chmod(nft, os.stat(nft).st_mode | stat.S_IXUSR)

    def run_script(self, verb, peer=PEER, code=0):
        env = {"PATH": self.tmp.name + ":/usr/bin:/bin", "NFT_LOG": self.log, "NFT_EXIT": str(code)}
        if verb is not None:
            env["PLUTO_VERB"] = verb
        if peer is not None:
            env["PLUTO_PEER"] = peer
        return subprocess.run([SCRIPT], env=env, capture_output=True).returncode

    def calls(self):
        try:
            with open(self.log) as f:
                return f.read().splitlines()
        except FileNotFoundError:
            return []

    def test_up_host_protects_the_peer(self):
        self.assertEqual(self.run_script("up-host"), 0)
        self.assertEqual(self.calls(), ["add element inet onedome_od peers { %s }" % PEER])

    def test_up_client_protects_the_peer(self):
        self.run_script("up-client")
        self.assertEqual(len(self.calls()), 1)

    def test_down_does_nothing(self):
        for verb in ("down-host", "down-client", "route-host", None):
            self.assertEqual(self.run_script(verb), 0)
        self.assertEqual(self.calls(), [])

    def test_nft_failure_is_reported(self):
        self.assertEqual(self.run_script("up-host", code=3), 3)


if __name__ == "__main__":
    unittest.main()
