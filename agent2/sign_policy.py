import base64
import json
import os
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

import policy

ALG = "ECDSA-P384"
KEY_ID = "cp-policy-test"
HASH = hashes.SHA384()
KEYS = {}


def load_key(path):
    stamp = os.stat(path).st_mtime_ns
    hit = KEYS.get(path)
    if hit is None or hit[0] != stamp:
        with open(path, "rb") as f:
            hit = (stamp, serialization.load_pem_private_key(f.read(), password=None))
        KEYS[path] = hit
    return hit[1]


def sign(obj, key_path, key_id=KEY_ID):
    body = {k: v for k, v in obj.items() if k != policy.SIG_KEY}
    raw = load_key(key_path).sign(policy.canonical(body), ec.ECDSA(HASH))
    sig = {"alg": ALG, "key_id": key_id, "value": policy.B64_PREFIX + base64.b64encode(raw).decode()}
    return {**body, policy.SIG_KEY: sig}


def main(argv):
    if len(argv) != 4:
        print("usage: sign_policy.py KEY IN.json OUT.json", file=sys.stderr)
        return 2
    with open(argv[2]) as f:
        obj = json.load(f)
    with open(argv[3], "w") as f:
        json.dump(sign(obj, argv[1]), f, indent=2)
        f.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
