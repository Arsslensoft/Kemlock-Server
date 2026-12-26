#!/bin/bash
# (re)starts a browser driver. LANE and PORT give a second one its own people, extension and port: LANE=f PORT=7778 SERVER_A=https://localhost:9445 webd.sh
W=$HOME/.cache/klavidor-sim; cd $W/web; export PORT=${PORT:-7777} L=${LANE:+-$LANE}; LOG=webd$L.log
export REPO=${REPO:-$HOME/src/Kemlock/wt/klavidor-server}; P=$(ss -ltnp | grep ":$PORT " | grep -oE 'pid=[0-9]+' | cut -d= -f2); [ -n "$P" ] && kill -9 $P
pkill -9 -f "klavidor-sim/tmp/ext-profile$L( |$)"; for i in $(seq 40); do ss -ltn | grep -q ":$PORT " || break; sleep 0.1; done
rm -f $LOG; setsid nohup node webd.mjs > $LOG 2>&1 &
for i in $(seq 60); do grep -q ready $LOG 2>/dev/null && break; sleep 0.2; done; cat $LOG
