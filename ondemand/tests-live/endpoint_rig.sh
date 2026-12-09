#!/bin/bash
set -eu
SS=${SS:-/opt/ss-master}
ROOT=${ROOT:-/tmp/sc}
N=${N:-200}
REAUTH=${REAUTH:-2m}
HUB_ADDR=10.77.0.2
THREADS=${THREADS:-16}
FLEET_ADDR=10.77.0.1
HUB_NS=sc-hub
FLEET_NS=sc-fleet
HUB_ID=ep-hub.t42.vpn.1dome
PER_OCTET=250
PROPOSALS="aes256gcm16-prfsha384-ecp384-ke1_mlkem768"
ESP="aes256gcm16-ecp384-ke1_mlkem768"
PKI=$SS/bin/pki
SWANCTL=$SS/sbin/swanctl
CHARON=$SS/libexec/ipsec/charon
SIDES="hub fleet"

addr_of() { echo "198.18.$(( ($1 - 1) / PER_OCTET )).$(( ($1 - 1) % PER_OCTET + 1 ))"; }

conf_for() {
  cat > $ROOT/$1/strongswan.conf <<EOF
charon {
  threads = $THREADS
  load_modular = yes
  plugins {
    include $SS/etc/strongswan.d/charon/*.conf
    vici { socket = unix://$ROOT/$1/vici.sock }
  }
}
EOF
}

sock() { echo "unix://$ROOT/$1/vici.sock"; }
swh() { SWANCTL_DIR=$ROOT/hub/swanctl ip netns exec $HUB_NS $SWANCTL "$@" --uri $(sock hub); }
swf() { SWANCTL_DIR=$ROOT/fleet/swanctl ip netns exec $FLEET_NS $SWANCTL "$@" --uri $(sock fleet); }

up() {
  down 2>/dev/null || true
  mkdir -p $ROOT/ca; for s in $SIDES; do mkdir -p $ROOT/$s/swanctl/{x509,x509ca,x509ac,x509aa,x509crl,x509ocsp,private,pubkey,rsa,ecdsa,pkcs8,pkcs12,conf.d}; done
  cd $ROOT/ca
  $PKI --gen --type ecdsa --size 384 --outform pem > ca.key 2>/dev/null
  $PKI --self --ca --lifetime 30 --in ca.key --dn "CN=scale test CA" --outform pem > ca.crt 2>/dev/null
  cat > $ROOT/issue.sh <<EOF
#!/bin/bash
id=\$1; dir=\$2
$PKI --gen --type ecdsa --size 384 --outform pem > \$dir/private/\$id.key 2>/dev/null
$PKI --pub --in \$dir/private/\$id.key 2>/dev/null | $PKI --issue --cacert $ROOT/ca/ca.crt --cakey $ROOT/ca/ca.key --dn "CN=\$id" --san "\$id" --flag serverAuth --flag clientAuth --lifetime 30 --outform pem > \$dir/x509/\$id.crt 2>/dev/null
EOF
  chmod +x $ROOT/issue.sh
  $ROOT/issue.sh $HUB_ID $ROOT/hub/swanctl
  for i in $(seq 1 $N); do echo "ep-$i.t42.vpn.1dome"; done | xargs -P 8 -I{} $ROOT/issue.sh {} $ROOT/fleet/swanctl
  cp ca.crt $ROOT/hub/swanctl/x509ca/; cp ca.crt $ROOT/fleet/swanctl/x509ca/
  ip netns add $HUB_NS; ip netns add $FLEET_NS
  ip link add sc-h type veth peer name sc-f
  ip link set sc-h netns $HUB_NS; ip link set sc-f netns $FLEET_NS
  ip -n $HUB_NS addr add $HUB_ADDR/24 dev sc-h; ip -n $HUB_NS link set sc-h up; ip -n $HUB_NS link set lo up
  ip -n $FLEET_NS addr add $FLEET_ADDR/24 dev sc-f; ip -n $FLEET_NS link set sc-f up; ip -n $FLEET_NS link set lo up
  ip -n $HUB_NS route add 198.18.0.0/16 via $FLEET_ADDR
  for i in $(seq 1 $N); do echo "addr add $(addr_of $i)/32 dev lo"; done | ip -n $FLEET_NS -batch -
  cat > $ROOT/hub/swanctl/conf.d/hub.conf <<EOF
connections {
  hub {
    version = 2
    dpd_delay = 10s
    reauth_time = $REAUTH
    local_addrs = $HUB_ADDR
    proposals = $PROPOSALS
    local { auth = pubkey
            certs = $HUB_ID.crt
            id = $HUB_ID }
    remote { auth = pubkey
             id = %any
             cacerts = ca.crt }
    children { any { mode = transport
                     local_ts = dynamic
                     remote_ts = dynamic
                     esp_proposals = $ESP } }
  }
}
EOF
  : > $ROOT/fleet/swanctl/conf.d/fleet.conf
  for i in $(seq 1 $N); do
    id="ep-$i.t42.vpn.1dome"; a=$(addr_of $i)
    cat >> $ROOT/fleet/swanctl/conf.d/fleet.conf <<EOF
connections { c$i { version = 2
  dpd_delay = 10s
  reauth_time = $REAUTH
  local_addrs = $a
  remote_addrs = $HUB_ADDR
  proposals = $PROPOSALS
  local { auth = pubkey
          certs = $id.crt
          id = $id }
  remote { auth = pubkey
           id = $HUB_ID
           cacerts = ca.crt }
  children { od { mode = transport
                  local_ts = $a/32
                  remote_ts = $HUB_ADDR/32
                  esp_proposals = $ESP } } } }
EOF
  done
  for s in $SIDES; do conf_for $s; mkdir -p $ROOT/$s/run; echo 'include conf.d/*.conf' > $ROOT/$s/swanctl/swanctl.conf; done
  start hub $HUB_NS; start fleet $FLEET_NS
  sleep 2
  for s in $SIDES; do [ -S $ROOT/$s/vici.sock ] || { echo "rig charon $s has no socket, not loading anything" >&2; exit 1; }; done
  swh --load-all --noprompt >/dev/null; swf --load-all --noprompt >/dev/null
  echo "rig up: $N identities, reauth $REAUTH"
}

start() {
  nohup ip netns exec $2 unshare --mount --propagation private bash -c "mount --bind $ROOT/$1/run /run && exec env STRONGSWAN_CONF=$ROOT/$1/strongswan.conf $CHARON" > $ROOT/$1/charon.log 2>&1 &
  echo $! > $ROOT/$1/launcher.pid
}

pid_of() { ip netns pids $1 | head -1; }

down() {
  for ns in $HUB_NS $FLEET_NS; do
    for p in $(ip netns pids $ns 2>/dev/null); do kill $p 2>/dev/null || true; done
  done
  sleep 1
  ip netns del $HUB_NS 2>/dev/null || true
  ip netns del $FLEET_NS 2>/dev/null || true
  rm -rf $ROOT
}

ticks() { awk '{print $14+$15}' /proc/$1/stat; }
rss() { awk '/VmRSS/{print int($2/1024)}' /proc/$1/status; }
thr() { awk '/Threads/{print $2}' /proc/$1/status; }

stat() {
  for side in hub fleet; do
    ns=$([ $side = hub ] && echo $HUB_NS || echo $FLEET_NS)
    p=$(pid_of $ns)
    echo "$side charon: RSS $(rss $p) MB, threads $(thr $p), cpu ticks $(ticks $p), established IKE SAs $(sw_$side --list-sas 2>/dev/null | grep -c ESTABLISHED), ESP states $(ip -n $ns xfrm state | grep -c '^src')"
  done
}

sw_hub() { swh "$@"; }
sw_fleet() { swf "$@"; }

open() {
  local k=$1
  cat > $ROOT/one.sh <<EOF
#!/bin/bash
SWANCTL_DIR=$ROOT/fleet/swanctl ip netns exec $FLEET_NS $SWANCTL --initiate --child od --ike c\$1 --uri unix://$ROOT/fleet/vici.sock --timeout 15 >/dev/null 2>&1 && echo ok || echo fail
EOF
  chmod +x $ROOT/one.sh
  local t0=$(date +%s.%N)
  seq 1 $N | xargs -P $k -I{} $ROOT/one.sh {} > $ROOT/open.out
  local t1=$(date +%s.%N)
  echo "opened $(grep -c ok $ROOT/open.out) of $N with $k at a time, failed $(grep -c fail $ROOT/open.out), wall $(echo "$t1 - $t0" | bc) s, rate $(echo "scale=1; $N / ($t1 - $t0)" | bc) per s"
}

hold() {
  local secs=$1 step=${2:-30}
  local hp=$(pid_of $HUB_NS) fp=$(pid_of $FLEET_NS)
  local h0=$(ticks $hp) f0=$(ticks $fp) t0=$(date +%s)
  local sleeps=$((secs / step))
  for i in $(seq 1 $sleeps); do
    sleep $step
    local h1=$(ticks $hp) f1=$(ticks $fp) t1=$(date +%s)
    echo "t+$((t1 - t0)) s: hub $(awk -v a=$h0 -v b=$h1 -v d=$((t1 - t0)) 'BEGIN{printf "%.0f", (b-a)/d}')% of a core (average since start), fleet $(awk -v a=$f0 -v b=$f1 -v d=$((t1 - t0)) 'BEGIN{printf "%.0f", (b-a)/d}')%, SAs on hub $(swh --list-sas 2>/dev/null | grep -c ESTABLISHED)"
  done
}

"$@"
