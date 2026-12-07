#!/bin/bash
set -eu
VERSION=6.1.0
TARBALL=strongswan-$VERSION.tar.bz2
URL=https://download.strongswan.org/$TARBALL
WORK=${WORK:-$HOME/strongswan-build}
PREFIX=${PREFIX:-/usr}
SYSCONF=${SYSCONF:-/etc}
JOBS=${JOBS:-$(nproc)}
mkdir -p "$WORK"
cd "$WORK"
[ -f "$TARBALL" ] || curl -fLO "$URL"
[ -d "strongswan-$VERSION" ] || tar -xjf "$TARBALL"
cd "strongswan-$VERSION"
./configure --prefix="$PREFIX" --sysconfdir="$SYSCONF" --enable-swanctl --enable-systemd \
  --enable-ml --enable-openssl --enable-ext-auth --enable-counters \
  --enable-error-notify --disable-gmp --disable-stroke --disable-xauth-generic ${EXTRA_FLAGS:-}
make -j"$JOBS"
if [ "$PREFIX" = /usr ]; then sudo make install; else make install; fi
echo "strongSwan $VERSION installed in $PREFIX"
