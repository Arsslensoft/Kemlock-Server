#!/bin/bash
# X-02 (phone): prints when each item of the vault list comes up on the phone's screen. $1: how long, $2: the names' first letter
W=$HOME/.cache/klavidor-sim; end=$((SECONDS + $1)); declare -A seen
while [ $SECONDS -lt $end ]; do
  s=$($W/u l); now=$(date +%s%3N)
  for n in Login Code Recovery Note File Card Identity Contact Certificate SSH PGP Passkey; do
    [ -z "${seen[$n]}" ] && grep -q "$2 $n" <<<"$s" && { seen[$n]=1; m=$(awk -F'\t' -v n="$2 $n" '$1==n{t=$2} END{print t}' $W/tmp/made.txt); echo "phone: $2 $n $((now - ${m:-now})) ms after it was saved"; }
  done
done
