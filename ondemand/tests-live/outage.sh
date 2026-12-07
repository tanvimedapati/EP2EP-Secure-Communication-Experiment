set -u
S=$(cd "$(dirname "$0")" && pwd); source "$S/lib.sh"
CP="onedome-signer onedome-lb onedome-epm@8446 onedome-epm@8447 onedome-directory"
PAIRS="a:c b:d c:d a:d"
LIMIT_S=540
STEP_S=10
echo "Control Plane outage across the four machines, recorded $(date -u +%FT%TZ)"
echo "certificates here live 6 minutes, so the longest wait is about 6 minutes"
clean
echo; echo "## before : four tunnels between strangers, plus the fixed ${NAME[a]} to ${NAME[b]} tunnel"
open a c; open b d; open c d; open a d
echo "  fixed tunnel ${NAME[a]} to ${NAME[b]}: $(ssh -o BatchMode=yes ${HOST[a]} "sudo $(sw a) --list-sas" | grep -c "$FIXED_CONN: .*ESTABLISHED") session"
drops() { ssh -o BatchMode=yes ${HOST[$1]} "sudo nft list chain inet onedome_od output" | grep -o 'packets [0-9]*' | head -1; }
echo; echo "## the Control Plane stops (signer, load balancer, both EPMs, directory)"
sudo systemctl stop $CP; T0=$(date +%s); echo "  stopped at $(date -u +%T)"
sleep 20
echo "  after 20 s, tunnels still up:"; for pr in $PAIRS; do x=${pr%%:*}; y=${pr##*:}; echo "    ${NAME[$x]} - ${NAME[$y]}: $(sas $x $y) session"; done
echo "  a new tunnel is asked for while the directory is down:"; open b c
echo "  agent on ${NAME[a]}, last events: $(ssh -o BatchMode=yes ${HOST[a]} "sudo tail -2 ${AGENT_LOG[a]}" | cut -c1-110 | tr '\n' ' ')"
declare -A CLOSED
echo; echo "## waiting for certificates to run out (checking every ${STEP_S} s)"
while :; do
  left=0
  for pr in $PAIRS; do
    x=${pr%%:*}; y=${pr##*:}
    if [ -z "${CLOSED[$pr]:-}" ]; then
      if [ "$(sas $x $y)" -eq 0 ] && [ "$(sas $y $x)" -eq 0 ]; then CLOSED[$pr]=$(( $(date +%s) - T0 )); echo "  ${NAME[$x]} - ${NAME[$y]} closed after ${CLOSED[$pr]} s"; else left=1; fi
    fi
  done
  [ $left = 0 ] && break
  [ $(( $(date +%s) - T0 )) -ge $LIMIT_S ] && { echo "  limit reached"; break; }
  sleep $STEP_S
done
echo; echo "## fail-closed while the Control Plane is down"
b1=$(drops a); ssh -o BatchMode=yes ${HOST[a]} "ping -q -c3 -W1 ${HOST[c]} | sed -n 's/.* \([0-9]*\) received.*/  plain ping from ${NAME[a]} to ${NAME[c]}, answered: \1 of 3/p'"
echo "  ${NAME[a]} firewall drops before: $b1, after: $(drops a)"
echo; echo "## the Control Plane returns"
sudo systemctl start onedome-signer onedome-lb onedome-epm@8446 onedome-epm@8447 onedome-directory; R0=$(date +%s); echo "  started at $(date -u +%T)"
for pr in $PAIRS; do
  x=${pr%%:*}; y=${pr##*:}; n=0
  while ! open $x $y >/tmp/out-$$.txt 2>&1; do n=$((n+1)); [ $n -ge 30 ] && break; sleep 5; done
  echo "  ${NAME[$x]} -> ${NAME[$y]}: $(cat /tmp/out-$$.txt | tr -d '\n' | sed 's/^ *//') (after $(( $(date +%s) - R0 )) s)"
done
echo "  agent errors since restart: ${NAME[a]} $(ssh -o BatchMode=yes ${HOST[a]} "sudo tail -3 ${AGENT_LOG[a]}" | grep -c '"errors":0'), ${NAME[c]} $(ssh -o BatchMode=yes ${HOST[c]} "sudo tail -3 ${AGENT_LOG[c]}" | grep -c '"errors":0') of 3 clean cycles"
