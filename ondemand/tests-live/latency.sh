set -u
S=$(cd "$(dirname "$0")" && pwd)
source <(sed '/^run() {/,$d' $S/matrix.sh)
DELAY_MS=140
JITTER_MS=10
LOSS_PCT=1
RUNS=10
PEER_ADDR=${HOST[c]}
shape() { ssh -o BatchMode=yes ${HOST[a]} "sudo tc qdisc del dev $IFACE root 2>/dev/null; sudo tc qdisc add dev $IFACE root handle 1: prio && sudo tc qdisc add dev $IFACE parent 1:3 handle 30: netem delay ${DELAY_MS}ms ${JITTER_MS}ms $1 && sudo tc filter add dev $IFACE protocol ip parent 1: prio 3 u32 match ip dst $PEER_ADDR/32 flowid 1:3"; }
unshape() { ssh -o BatchMode=yes ${HOST[a]} "sudo tc qdisc del dev $IFACE root 2>/dev/null; sudo tc qdisc replace dev $IFACE root fq_codel"; }
trap unshape EXIT
round() {
  local label=$1 ok=0 fail=0 times=""
  for i in $(seq $RUNS); do
    ssh -o BatchMode=yes ${HOST[a]} "sudo $(cmd a close $(id c))" >/dev/null 2>&1
    ssh -o BatchMode=yes ${HOST[c]} "sudo $(cmd c close $(id a))" >/dev/null 2>&1
    sleep 1
    t0=$(date +%s.%N)
    out=$(ssh -o BatchMode=yes ${HOST[a]} "sudo $(cmd a open $(id c))" 2>&1 | tail -1)
    t1=$(date +%s.%N)
    if echo "$out" | grep -q '"event":"opened"'; then ok=$((ok+1)); times="$times $(echo "$t1 - $t0" | bc)"; else fail=$((fail+1)); fi
  done
  local rtt; rtt=$(ssh -o BatchMode=yes ${HOST[a]} "ping -q -c5 -W3 $PEER_ADDR | sed -n 's/.*= [0-9.]*\/\([0-9.]*\)\/.*/\1/p'")
  echo "$times" | tr ' ' '\n' | grep . | sort -n | awk -v l="$label" -v ok=$ok -v f=$fail -v rtt="$rtt" '{a[NR]=$1} END{printf "%-34s opened %d of %d | ping round trip %s ms | open time: min %.2f s, median %.2f s, max %.2f s\n", l, ok, ok+f, rtt, a[1], a[int((NR+1)/2)], a[NR]}'
}
echo "long-distance link emulated between ${NAME[a]} and ${NAME[c]}, recorded $(date -u +%FT%TZ)"
echo "added on ${NAME[a]} only, only for traffic to ${NAME[c]} (${DELAY_MS} ms delay, ${JITTER_MS} ms jitter), removed at the end"
unshape; round "no delay (baseline)"
shape ""; round "${DELAY_MS} ms delay"
shape "loss ${LOSS_PCT}%"; round "${DELAY_MS} ms delay and ${LOSS_PCT}% loss"
unshape
echo "traffic shaping on ${NAME[a]} after the test: $(ssh -o BatchMode=yes ${HOST[a]} "sudo tc qdisc show dev $IFACE" | head -1 | cut -c1-40)"
