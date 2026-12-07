import base64
import json
import subprocess
import sys

import policy

ALG = "ECDSA-P384"
KEY_ID = "cp-policy-test"


def sign(obj, key_path, key_id=KEY_ID):
    body = {k: v for k, v in obj.items() if k != policy.SIG_KEY}
    raw = subprocess.run(["openssl", "dgst", policy.DIGEST, "-sign", key_path],
                         input=policy.canonical(body), capture_output=True, check=True).stdout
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
