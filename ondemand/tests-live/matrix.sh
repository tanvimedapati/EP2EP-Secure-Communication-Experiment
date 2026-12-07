set -u
S=${S:-$(cd "$(dirname "$0")" && pwd)}
source "${LAB_ENV:-$S/lab.env}"
export TENANT POLICY_DIR POLICY_KEY
id() { echo "ep-$1.$TENANT.vpn.1dome"; }
cmd() { echo "python3 ${CODE[$1]}/connector.py $2 $3 --id $(id $1) --addr ${PRIV[$1]} --base $DIR_URL --token-file ${TOKEN[$1]} --ca ${CA[$1]} --trust ${CA[$1]} --pubkey ${PUBKEY[$1]} --proto icmp"; }
sw() { echo "${SWAN[$1]}"; }
counters() {
  ssh -o BatchMode=yes ${HOST[$1]} "sudo $(sw $1) --list-sas" | awk -v id="'$(id $2)'" '$0 ~ "remote +" id {f=1} f && /^ +in /{i=$0; sub(/.*bytes, +/,"",i); sub(/ packets.*/,"",i)} f && /^ +out /{o=$0; sub(/.*bytes, +/,"",o); sub(/ packets.*/,"",o); print i " in / " o " out"; exit}'
}
run() {
  local x=$1 y=$2
  ssh -o BatchMode=yes ${HOST[$x]} "sudo $(cmd $x close $(id $y))" >/dev/null 2>&1
  ssh -o BatchMode=yes ${HOST[$y]} "sudo $(cmd $y close $(id $x))" >/dev/null 2>&1
  sleep 1
  local t0=$(date +%s.%N)
  local out; out=$(ssh -o BatchMode=yes ${HOST[$x]} "sudo $(cmd $x open $(id $y))" 2>&1 | tail -1)
  local t1=$(date +%s.%N)
  local addr; addr=$(echo "$out" | sed -n 's/.*"addr":"\([^"]*\)".*/\1/p')
  if [ -z "$addr" ]; then echo "${NAME[$x]} -> ${NAME[$y]}: FAILED: $(echo "$out" | cut -c1-160)"; return; fi
  local ping; ping=$(ssh -o BatchMode=yes ${HOST[$x]} "ping -q -c3 -W2 $addr" | sed -n 's/.* \([0-9]*\) received.*/\1/p')
  local cx cy; cx=$(counters $x $y); cy=$(counters $y $x)
  printf "%-12s -> %-12s opened via %-13s in %.2fs | pings %s/3 | initiator ESP %s | responder ESP %s\n" "${NAME[$x]}" "${NAME[$y]}" "$addr" "$(echo "$t1 - $t0" | bc)" "${ping:-0}" "$cx" "$cy"
}
echo "four-way matrix, recorded $(date -u +%FT%TZ)"
echo "each line: a stranger opens a tunnel to another from nothing (directory lookup, IKEv2, policy on both ends), pings 3 times, and both ends show the ESP packets"
for pair in "a c" "a d" "b c" "b d" "c d"; do set -- $pair; run $1 $2; run $2 $1; done
for p in a b c d; do ssh -o BatchMode=yes ${HOST[$p]} "sudo $(cmd $p close $(id a))" >/dev/null 2>&1; done
