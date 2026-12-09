#!/bin/bash
set -eu
PREFIX=/opt/onedome-od
PROTO=""
SWANCTL_DIR=/etc/swanctl
UNIT_DIR=/etc/systemd/system
CHARON_UNIT=strongswan.service
UNIT=onedome-od-connector
FLOW_UNIT=onedome-od-flow
CERT_UNIT=onedome-epcert
CERT_URL=""
CERT_PORT=8443
PROTECTED=""
SWEEP_S=15
IDLE_S=0
REAUTH=4h
DPD=5m
NEED="id addr token_file base ca pubkey"
while [ $# -gt 0 ]; do
  case "$1" in
    --id) ID=$2;; --addr) ADDR=$2;; --token-file) TOKEN_FILE=$2;; --base) BASE=$2;;
    --ca) CA=$2;; --pubkey) PUBKEY=$2;; --prefix) PREFIX=$2;; --proto) PROTO=$2;;
    --swanctl-dir) SWANCTL_DIR=$2;; --unit-dir) UNIT_DIR=$2;; --protected) PROTECTED=$2;; --cert-url) CERT_URL=$2;; --sweep-s) SWEEP_S=$2;; --idle-s) IDLE_S=$2;; --reauth-time) REAUTH=$2;; --dpd-delay) DPD=$2;; --charon-unit) CHARON_UNIT=$2;;
    *) echo "unknown option $1" >&2; exit 2;;
  esac
  shift 2
done
for v in $NEED; do
  n=$(echo "$v" | tr a-z A-Z)
  [ -n "${!n:-}" ] || { echo "missing --$(echo "$v" | tr _ -)" >&2; exit 2; }
done
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$PREFIX"
cp -r "$HERE/ondemand" "$HERE/agent2" "$HERE/lifecycle" "$PREFIX/"
chmod 755 "$PREFIX/ondemand/updown.sh"
SEL=""; [ -z "$PROTO" ] || SEL="[$PROTO]"
CONF="$SWANCTL_DIR/conf.d/onedome-any.conf"
cat > "$CONF" <<C
connections {
    onedome-any {
        version = 2
        dpd_delay = $DPD
        reauth_time = $REAUTH
        proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem768
        local {
            auth = pubkey
            id = $ID
        }
        remote {
            auth = pubkey
            id = %any
            cacerts = $(basename "$CA")
        }
        children {
            any {
                mode = transport
                updown = $PREFIX/ondemand/updown.sh
                local_ts = dynamic$SEL
                remote_ts = dynamic$SEL
                esp_proposals = aes256gcm16-ecp384-ke1_mlkem768
            }
        }
    }
}
C
swanctl --load-conns
cat > "$UNIT_DIR/$UNIT.service" <<C
[Unit]
Description=1DOME on-demand tunnel connector ($ID)
After=$CHARON_UNIT network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/bin/python3 $PREFIX/ondemand/connector.py serve --id $ID --addr $ADDR --base $BASE --token-file $TOKEN_FILE --ca $CA --trust $CA --pubkey $PUBKEY ${PROTO:+--proto $PROTO} --reauth-time $REAUTH --dpd-delay $DPD
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
C
[ -n "$CERT_URL" ] || CERT_URL="https://$(echo "$BASE" | sed -E 's|^https?://([^/:]+).*|\1|'):$CERT_PORT/v1/vpn/cert"
cat > "$UNIT_DIR/$CERT_UNIT.service" <<C
[Unit]
Description=1DOME endpoint certificate renewal ($ID)
After=$CHARON_UNIT network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/bin/python3 $PREFIX/lifecycle/epcert.py loop --id $ID --url $CERT_URL --token-file $TOKEN_FILE --ca $CA --key $SWANCTL_DIR/private/$ID.key --cert $SWANCTL_DIR/x509/$ID.crt
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
C
COMMON="--id $ID --addr $ADDR --base $BASE --token-file $TOKEN_FILE --ca $CA --trust $CA --pubkey $PUBKEY ${PROTO:+--proto $PROTO} --reauth-time $REAUTH --dpd-delay $DPD"
if [ -n "$PROTECTED" ]; then
cat > "$UNIT_DIR/$FLOW_UNIT.service" <<C
[Unit]
Description=1DOME on-demand watcher ($ID)
After=$CHARON_UNIT $UNIT.service

[Service]
ExecStart=/usr/bin/python3 $PREFIX/ondemand/flow.py $COMMON --protected $PROTECTED --sweep-s $SWEEP_S --idle-s $IDLE_S
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
C
fi
systemctl daemon-reload
systemctl enable --now "$CERT_UNIT" "$UNIT"
[ -z "$PROTECTED" ] || systemctl enable --now "$FLOW_UNIT"
echo "installed $ID: code in $PREFIX, responder in $CONF, service $UNIT"
