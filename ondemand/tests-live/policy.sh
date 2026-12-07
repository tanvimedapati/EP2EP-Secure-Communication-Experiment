set -u
S=$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)
source <(sed '/^run() {/,$d' $S/matrix.sh)
PUB="python3 $S/pub.py"
sas() { ssh -o BatchMode=yes ${HOST[$1]} "sudo $(sw $1) --list-sas" | grep -c "remote '$(id $2)'"; }
open() { local out; out=$(ssh -o BatchMode=yes ${HOST[$1]} "sudo $(cmd $1 open $(id $2))" 2>&1 | tail -1); local a; a=$(echo "$out" | sed -n 's/.*"addr":"\([^"]*\)".*/\1/p'); if [ -z "$a" ]; then echo "  ${NAME[$1]} -> ${NAME[$2]}: REFUSED ($(echo "$out" | sed -n 's/.*"error":"\([^"]*\)".*/\1/p' | cut -c1-90))"; return 1; fi
  local p; p=$(ssh -o BatchMode=yes ${HOST[$1]} "ping -q -c2 -W2 $a" | sed -n 's/.* \([0-9]*\) received.*/\1/p'); echo "  ${NAME[$1]} -> ${NAME[$2]}: up, pings ${p:-0}/2"; }
clean() { for x in a b c d; do for y in a b c d; do [ $x = $y ] && continue; case "$x$y" in ab|ba) continue;; esac; ssh -o BatchMode=yes ${HOST[$x]} "sudo $(cmd $x close $(id $y))" >/dev/null 2>&1; done; done; sleep 2; }
gone_after() { local t0=$1; shift; local lim=60; while :; do local up=0; for pr in "$@"; do local x=${pr%%:*} y=${pr##*:}; [ "$(sas $x $y)" -gt 0 ] && up=1; done; [ $up = 0 ] && { echo $(( $(date +%s) - t0 )); return; }; [ $(( $(date +%s) - t0 )) -ge $lim ] && { echo ">$lim"; return; }; sleep 1; done; }
echo "policy across the four machines, recorded $(date -u +%FT%TZ)"; clean

echo; echo "## P1 : a rule on ${NAME[c]} (the responder) denies ${NAME[a]} while their tunnel is open"
open a c
$PUB @c next '["deny endpoint:@a endpoint:@c"]' '{}'; T=$(date +%s)
echo "  published rule at $(date -u +%T); tunnel closed on both ends after $(gone_after $T a:c c:a) s"
open a c; open c a
echo "  other pairs are not affected:"; open a d; open b c
$PUB @c next '[]' '{}'; sleep 14
echo "  rule lifted:"; open a c

clean
echo; echo "## P2 : a rule on ${NAME[a]} (the side that did not open it) denies ${NAME[d]}"
open d a
$PUB @a next '["deny endpoint:@a endpoint:@d"]' '{"@a":["CORP-IT"],"@b":["SCADA"]}'; T=$(date +%s)
echo "  published rule at $(date -u +%T); tunnel closed on both ends after $(gone_after $T d:a a:d) s"
open d a; open a d
$PUB @a next '[]' '{"@a":["CORP-IT"],"@b":["SCADA"]}'; sleep 14
echo "  rule lifted:"; open d a

clean
echo; echo "## P3 : a group rule (CORP-IT may not reach SCADA) between strangers: ${NAME[a]} is CORP-IT, ${NAME[d]} is SCADA"
open a d; open a c
$PUB @d next '["deny group:CORP-IT group:SCADA"]' '{"@a":["CORP-IT"],"@d":["SCADA"]}'; T=$(date +%s)
echo "  published rule at $(date -u +%T); a-d tunnel closed after $(gone_after $T a:d d:a) s; a-c still up: $(sas a c) session"
open a d
$PUB @d next '[]' '{}'; sleep 14
echo "  rule lifted:"; open a d

clean
echo; echo "## P4 : the Control Plane denies ${NAME[c]} for the whole tenant"
open a c; open b c; open d c; open a d
V=$(python3 -c "import json;print(json.load(open('$POLICY_DIR/tenant.json'))['policy_version'])")
$PUB tenant $((V+1)) @c; T=$(date +%s)
echo "  published tenant deny at $(date -u +%T); all tunnels of ${NAME[c]} closed after $(gone_after $T a:c b:c d:c c:a c:b c:d) s; a-d still up: $(sas a d) session"
open a c; open d c
$PUB tenant $((V+2)); sleep 14
echo "  deny lifted:"; open a c; open b c
clean
echo; echo "restoring the original endpoint files (same content, higher versions)"
$PUB @a next '[]' '{"@a":["CORP-IT"],"@b":["SCADA"]}'
$PUB @c next '[]' '{}'
$PUB @d next '[]' '{}'
