#!/bin/bash
# Stops or starts one server of the test network: one.sh a|b|c|d|e|f stop|start (start stays in the front).
# a and b belong to net.sh; c to f are for a lane of its own: https://localhost:9445 to 9448, with an empty data folder at first.
W=$HOME/.cache/klavidor-sim; cd $W/srv; s=$1; port=$((9443 + $(printf '%d' "'$s") - 97))
if [ "$2" = stop ]; then
  for p in $(pgrep -x kemlock-relay); do tr '\0' '\n' < /proc/$p/environ | grep -qx "KEMLOCK_PORT=1$port" && kill $p && echo "server $s stopped"; done; exit
fi
for v in $(grep -oP '^common="\K[^"]+' $W/net.sh); do export "$(eval echo "$v")"; done
mkdir -m 700 -p data-$s; export KEMLOCK_DOMAIN=https://localhost:$port KEMLOCK_DATA_FOLDER=$W/srv/data-$s KEMLOCK_PORT=1$port KEMLOCK_OPERATOR_NAME="Server ${s^^}"
[ $s = b ] || export KEMLOCK_SMTP_HOST=127.0.0.1 KEMLOCK_SMTP_PORT=2525 KEMLOCK_SMTP_SECURITY=off KEMLOCK_SMTP_FROM=klavidor@example.co
ss -ltn | grep -q "127.0.0.1:$port " || { node proxy.js $port 1$port > proxy-$s.log 2>&1 & trap "kill $!" EXIT; }
$W/server.sh >> server-$s.log 2>&1
