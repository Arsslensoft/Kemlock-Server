#!/bin/bash
# One whole round: every lane of round.list at the same time, the scripts of a lane one after the other, one table at the end.
#   round.sh [lane...]     all lanes, or the named ones. ONLY="x02 x03" runs only scripts whose name starts so.
# A line of round.list: lane, port of its driver, seconds it may take, seconds to pause after it, script. A name with "phone/" is a shell script.
D=$(cd "$(dirname "$0")/.." && pwd); W=$HOME/.cache/klavidor-sim; O=$W/round/$(date +%m%d-%H%M%S); mkdir -p "$O"; ln -sfn "$O" $W/round/last
lane() {
  grep -E "^$1 " "$D/drive/round.list" | while read -r _ port max pause name; do
    if [ -n "$ONLY" ]; then hit=; for o in $ONLY; do case "${name#phone/}" in $o*) hit=1;; esac; done; [ -n "$hit" ] || continue; fi
    log="$O/${name//\//-}.log"; t=$(date +%s)
    case $name in phone/*) timeout "$max" bash "$D/$name.sh" > "$log" 2>&1 < /dev/null; [ $? = 0 ] || echo "!! ended with an error or took over $max s" >> "$log";;
      *) curl -sN -m "$max" --data-binary @"$D/scenarios/$name.js" "http://127.0.0.1:$port/" > "$log" 2>&1; [ $? = 0 ] || echo "!! no answer, or over $max s" >> "$log";; esac
    bad=$(grep -cE '^(FAIL|!!)' "$log"); [ "$bad" = 0 ] && r=pass || r=FAIL
    printf '%-5s %-28s %4ss %s\n' "$r" "$name" $(($(date +%s) - t)) "$(grep -E '^(FAIL|!!|page errors)' "$log" | head -2 | tr '\n' ' ' | cut -c1-260)" | tee -a "$O/$1.table"
    sleep "$pause"
  done
}
for l in ${@:-$(cut -d' ' -f1 "$D/drive/round.list" | grep -v '^#' | sort -u)}; do lane "$l" & done; wait
echo "== $(cat "$O"/*.table | grep -c ^pass) pass, $(cat "$O"/*.table | grep -c ^FAIL) fail, logs in $O"
