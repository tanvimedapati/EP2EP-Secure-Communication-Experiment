ssh -o BatchMode=yes 172.16.6.116 'sudo bash -s' <<'INNER'
HS="/opt/ss-master/sbin/swanctl --uri unix:///opt/onedome-lab/hub/vici.sock"
HUBPID=$(systemctl show -p MainPID --value onedome-lab-hub); FLEETPID=$(systemctl show -p MainPID --value onedome-lab-charon)
echo "watch of the 50-peer fleet: sample every 15 s for 7 minutes, started $(date -u +%FT%TZ)"
echo "time | fleet IKE SAs | hub IKE SAs | fleet ESP states | hub RSS kB | fleet RSS kB | pings answered of 50"
end=$(( $(date +%s) + 420 ))
while [ $(date +%s) -lt $end ]; do
  ok=0; for i in $(seq 1 50); do ping -q -c1 -W1 -I 198.18.5.$i 198.18.9.1 >/dev/null 2>&1 && ok=$((ok+1)); done
  echo "$(date -u +%T) | $(/opt/ss-master/sbin/swanctl --list-sas | grep -c ESTABLISHED) | $($HS --list-sas | grep -c ESTABLISHED) | $(ip xfrm state | grep -c '^src') | $(awk '/VmRSS/{print $2}' /proc/$HUBPID/status) | $(awk '/VmRSS/{print $2}' /proc/$FLEETPID/status) | $ok"
  sleep 8
done
echo "ended $(date -u +%FT%TZ)"
echo "log lines: fleet charon 'no private key': $(grep -c 'no private key' /var/log/onedome-lab/charon.log), hub 'deleting half open': $(grep -c 'half open' /var/log/onedome-lab/hub.log)"
echo "epcert renewals in the window: $(grep -c cert_installed /var/log/onedome-lab/epcert.log)"
INNER
