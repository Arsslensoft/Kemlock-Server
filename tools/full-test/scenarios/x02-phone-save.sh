#!/bin/bash
# X-02 (from the phone): presses Save on the form that is open, and says how long the web and the extension took to show the item.
W=$HOME/.cache/klavidor-sim; D=$(dirname "$0")
(echo 'globalThis.secs=14;'; cat $D/x02-watch.js) | T=22 $W/w > $W/tmp/watch.txt & w=$!
sleep 2.5; t=$($W/u btn "${1:-Save}" -- now | tail -1); wait $w; n=${2:-.}
awk -v t="$t" -v n="$n" '$0 ~ n && $NF > t-2500 {v=$NF; $NF=""; print "phone ->", $0, v-t " ms after the tap"} /FAIL|!!/' $W/tmp/watch.txt
