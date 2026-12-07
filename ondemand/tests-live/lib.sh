set -u
S=$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)
source <(sed '/^run() {/,$d' $S/matrix.sh)
PUB="python3 $S/pub.py"
sas() { ssh -o BatchMode=yes ${HOST[$1]} "sudo $(sw $1) --list-sas" | grep -c "remote '$(id $2)'"; }
open() { local out; out=$(ssh -o BatchMode=yes ${HOST[$1]} "sudo $(cmd $1 open $(id $2))" 2>&1 | tail -1); local a; a=$(echo "$out" | sed -n 's/.*"addr":"\([^"]*\)".*/\1/p'); if [ -z "$a" ]; then echo "  ${NAME[$1]} -> ${NAME[$2]}: REFUSED ($(echo "$out" | sed -n 's/.*"error":"\([^"]*\)".*/\1/p' | cut -c1-90))"; return 1; fi
  local p; p=$(ssh -o BatchMode=yes ${HOST[$1]} "ping -q -c2 -W2 $a" | sed -n 's/.* \([0-9]*\) received.*/\1/p'); echo "  ${NAME[$1]} -> ${NAME[$2]}: up, pings ${p:-0}/2"; }
clean() { for x in a b c d; do for y in a b c d; do [ $x = $y ] && continue; case "$x$y" in ab|ba) continue;; esac; ssh -o BatchMode=yes ${HOST[$x]} "sudo $(cmd $x close $(id $y))" >/dev/null 2>&1; done; done; sleep 2; }
gone_after() { local t0=$1; shift; local lim=60; while :; do local up=0; for pr in "$@"; do local x=${pr%%:*} y=${pr##*:}; [ "$(sas $x $y)" -gt 0 ] && up=1; done; [ $up = 0 ] && { echo $(( $(date +%s) - t0 )); return; }; [ $(( $(date +%s) - t0 )) -ge $lim ] && { echo ">$lim"; return; }; sleep 1; done; }
