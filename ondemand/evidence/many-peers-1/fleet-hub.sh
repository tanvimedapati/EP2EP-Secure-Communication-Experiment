set -u
N=${1:-50}
HC=172.16.6.116
HUB=ep-hub.t42.vpn.1dome
echo "fleet of $N peers: $N identities on C call one hub (own strongSwan in its own network namespace on C), recorded $(date -u +%FT%TZ)"
ssh -o BatchMode=yes $HC "sudo bash -s" <<INNER
mem() { p=\$1; echo "\$2 charon: RSS=\$(awk '/VmRSS/{print \$2}' /proc/\$p/status) kB, threads=\$(awk '/Threads/{print \$2}' /proc/\$p/status), cpu_ticks=\$(awk '{print \$14+\$15}' /proc/\$p/stat)"; }
HUBPID=\$(systemctl show -p MainPID --value onedome-lab-hub)
FLEETPID=\$(systemctl show -p MainPID --value onedome-lab-charon)
HS="/opt/ss-master/sbin/swanctl --uri unix:///opt/onedome-lab/hub/vici.sock"
echo; echo "## before"; mem \$FLEETPID "fleet"; mem \$HUBPID "hub  "
echo "hub IKE SAs: \$(\$HS --list-sas | grep -c ESTABLISHED)"
echo; echo "## opening $N tunnels one after another (each: directory lookup, signed answer, connection load, handshake)"
ok=0; fail=0; already=0; : > /tmp/fleet-times.txt
start=\$(date +%s.%N)
for i in \$(seq 1 $N); do
  t0=\$(date +%s.%N)
  if python3 /opt/onedome-lab/ondemand/connector.py open $HUB --id ep-p\$i.t42.vpn.1dome --addr 198.18.5.\$i --base https://172.16.6.43:8452 --token-file /opt/onedome-lab/fixtures/tokens/ep-p\$i.token --ca /opt/ss-master/etc/swanctl/x509ca/vpn-ca.crt --trust /opt/ss-master/etc/swanctl/x509ca/vpn-ca.crt --pubkey /opt/onedome-lab/policy-sign.pub --proto icmp >/tmp/fleet-last.txt 2>&1; then if grep -q already_open /tmp/fleet-last.txt; then already=\$((already+1)); else ok=\$((ok+1)); fi; else fail=\$((fail+1)); echo "ep-p\$i FAILED: \$(tail -1 /tmp/fleet-last.txt | cut -c1-150)"; fi
  t1=\$(date +%s.%N); echo "\$(echo "\$t1 - \$t0" | bc)" >> /tmp/fleet-times.txt
done
end=\$(date +%s.%N)
echo "newly opened: \$ok  already open: \$already  failed: \$fail  total wall time: \$(echo "\$end - \$start" | bc) s"
sort -n /tmp/fleet-times.txt | awk '{a[NR]=\$1} END{printf "per open (whole command, incl. python start): min %.2f  median %.2f  max %.2f s\n", a[1], a[int((NR+1)/2)], a[NR]}'
echo; echo "## after"; mem \$FLEETPID "fleet"; mem \$HUBPID "hub  "
echo "fleet side: IKE SAs=\$(/opt/ss-master/sbin/swanctl --list-sas | grep -c ESTABLISHED), kernel ESP states=\$(ip xfrm state | grep -c '^src'), policies=\$(ip xfrm policy | grep -c '^src')"
echo "hub side:   IKE SAs=\$(\$HS --list-sas | grep -c ESTABLISHED), kernel ESP states=\$(ip netns exec od-hub ip xfrm state | grep -c '^src'), policies=\$(ip netns exec od-hub ip xfrm policy | grep -c '^src')"
echo "protected peers (fleet firewall set): \$(nft list set inet onedome_od peers | grep -o '[0-9]*\.[0-9]*\.[0-9]*\.[0-9]*' | wc -l)"
INNER
