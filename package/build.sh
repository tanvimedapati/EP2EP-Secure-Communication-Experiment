#!/bin/bash
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
OUT=${1:-$ROOT/dist}
NAME=onedome-ep
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/$NAME/ondemand" "$STAGE/$NAME/agent2" "$STAGE/$NAME/lifecycle" "$OUT"
cp "$HERE/$NAME/install.sh" "$STAGE/$NAME/"
for f in connector.py flow.py guard.py policy.py updown.sh; do
  [ ! -f "$ROOT/ondemand/$f" ] || cp "$ROOT/ondemand/$f" "$STAGE/$NAME/ondemand/"
done
for f in policy.py sign_policy.py vici_min.py; do
  cp "$ROOT/agent2/$f" "$STAGE/$NAME/agent2/"
done
cp -r "$ROOT/agent2/vendor" "$STAGE/$NAME/agent2/"
for f in epcert.py der.py; do
  cp "$ROOT/lifecycle/$f" "$STAGE/$NAME/lifecycle/"
done
find "$STAGE" -name __pycache__ -prune -exec rm -rf {} +
chmod 755 "$STAGE/$NAME/install.sh" "$STAGE/$NAME/ondemand/updown.sh"
tar -C "$STAGE" -czf "$OUT/$NAME.tgz" "$NAME"
echo "built $OUT/$NAME.tgz"
tar -tzf "$OUT/$NAME.tgz"
