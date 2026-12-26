#!/bin/bash
# S-16: takes a backup of server A while it runs, checks it, restores it into an empty folder and starts that as
# server C on 9445. Server B is stopped meanwhile: the copy has A's own identity and must not call it.
# restore.sh start | stop
W=$HOME/.cache/klavidor-sim; C=$W/srv/data-c; K=$W/srv/keys-c; cli=$HOME/.cache/klavidor-rust/target/debug/kemlock-cli
if [ "$1" = stop ]; then
  for p in $(pgrep -x kemlock-relay); do tr '\0' '\n' < /proc/$p/environ | grep -qx "KEMLOCK_PORT=19445" && kill $p; done; [ -f $K/proxy.pid ] && kill "$(cat $K/proxy.pid)"
  rm -rf "$C" "$K"; (cd $W; setsid nohup ./one.sh b start >/dev/null 2>&1 &); exit
fi
set -e; mkdir -p "$K" "$W/srv/backup-c"; for v in $(grep -oP '^common="\K[^"]+' $W/net.sh); do export "$(eval echo "$v")"; done
age-keygen -pq=false -o "$K/identity.txt" 2> "$K/out"; to=$(grep -o 'age1[a-z0-9]*' "$K/identity.txt" | head -1)
export KEMLOCK_DOMAIN=https://localhost:9443 KEMLOCK_DATA_FOLDER=$W/srv/data-a
rm -f $W/srv/backup-c/*; "$cli" backup --to $W/srv/backup-c --recipient "$to"; f=$(ls $W/srv/backup-c/* | head -1); ls -la "$f"
"$cli" restore --check "$f" --identity "$K/identity.txt" --server-key $W/srv/data-a/server.key
$W/one.sh b stop; mkdir -p "$C"; export KEMLOCK_DOMAIN=https://localhost:9445 KEMLOCK_DATA_FOLDER=$C KEMLOCK_PORT=19445 KEMLOCK_OPERATOR_NAME="Server C"
"$cli" restore "$f" --identity "$K/identity.txt" --server-key $W/srv/data-a/server.key --yes
(setsid nohup $W/server.sh > $W/srv/server-c.log 2>&1 &); (cd $W/srv; setsid nohup node proxy.js 9445 19445 > /dev/null 2>&1 & echo $! > "$K/proxy.pid"); sleep 4; curl -sk https://localhost:9445/kem/v1/config | head -c 200; echo
