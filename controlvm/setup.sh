#!/bin/bash
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
DIR=$HOME/onedome-cp
HOST=""
SIGNER_PORT=8443
DIRECTORY_PORT=8451
CA_DAYS=3650
TLS_DAYS=825
TOKEN_BYTES=32
INSTALL=no
IDS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --host) HOST=$2; shift 2;;
    --dir) DIR=$2; shift 2;;
    --endpoint) IDS+=("$2"); shift 2;;
    --install) INSTALL=yes; shift;;
    *) echo "unknown option $1" >&2; exit 2;;
  esac
done
[ -n "$HOST" ] && [ ${#IDS[@]} -gt 0 ] || { echo "usage: setup.sh --host ADDRESS --endpoint ID [--endpoint ID ...] [--dir DIR] [--install]" >&2; exit 2; }
command -v pki >/dev/null || { echo "pki (strongSwan) is needed" >&2; exit 2; }
mkdir -p "$DIR/tokens" "$DIR/dir-policy"
cd "$DIR"
umask 077
[ -f ca.key ] || pki --gen --type ecdsa --size 384 --outform pem > ca.key
[ -f ca.crt ] || pki --self --ca --lifetime $CA_DAYS --in ca.key --dn "CN=1DOME PoC VPN CA" --outform pem > ca.crt
[ -f signer-tls.key ] || pki --gen --type ecdsa --size 384 --outform pem > signer-tls.key
[ -f signer-tls.crt ] || pki --pub --in signer-tls.key | pki --issue --cacert ca.crt --cakey ca.key --dn "CN=$HOST" --san "$HOST" --flag serverAuth --lifetime $TLS_DAYS --outform pem > signer-tls.crt
[ -f policy-sign.key ] || openssl ecparam -name secp384r1 -genkey -noout -out policy-sign.key
[ -f policy-sign.pub ] || openssl ec -in policy-sign.key -pubout -out policy-sign.pub 2>/dev/null
IDS_JOINED=$(IFS=,; echo "${IDS[*]}") DIR="$DIR" TOKEN_BYTES=$TOKEN_BYTES python3 - <<'P'
import json, os, secrets
d = os.environ["DIR"]
path = os.path.join(d, "tokens.json")
tokens = json.load(open(path)) if os.path.exists(path) else {}
have = set(tokens.values())
for ident in os.environ["IDS_JOINED"].split(","):
    if ident in have:
        continue
    t = secrets.token_urlsafe(int(os.environ["TOKEN_BYTES"]))
    tokens[t] = ident
    with open(os.path.join(d, "tokens", ident + ".token"), "w") as f:
        f.write(t)
with open(path, "w") as f:
    json.dump(tokens, f, indent=2)
P
chmod 644 ca.crt policy-sign.pub signer-tls.crt
for u in signer directory; do
  sed -e "s|@ROOT@|$ROOT|g" -e "s|@DIR@|$DIR|g" -e "s|@SIGNER_PORT@|$SIGNER_PORT|g" -e "s|@DIRECTORY_PORT@|$DIRECTORY_PORT|g" -e "s|@USER@|$(id -un)|g" "$HERE/onedome-$u.service" > "$DIR/onedome-$u.service"
done
if [ $INSTALL = yes ]; then
  sudo cp "$DIR"/onedome-signer.service "$DIR"/onedome-directory.service /etc/systemd/system/
  sudo systemctl daemon-reload
  sudo systemctl enable --now onedome-signer onedome-directory
fi
echo "Control Plane files are in $DIR"
echo "Give each endpoint: $DIR/ca.crt, $DIR/policy-sign.pub and its token from $DIR/tokens/"
for i in "${IDS[@]}"; do
  echo "  endpoint $i: sudo ./onedome-ep/install.sh --id $i --addr ENDPOINT_ADDRESS --base https://$HOST:$DIRECTORY_PORT --token-file /etc/onedome/enrol.token --ca /etc/swanctl/x509ca/vpn-ca.crt --pubkey /etc/onedome/policy-sign.pub --protected PROTECTED_NETWORK"
done
