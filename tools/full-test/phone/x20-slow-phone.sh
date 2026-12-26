#!/bin/bash
# X-20: run scenarios/x20-invite.js first, so that a space is new to the phone. Holds the emulator back as a slow phone would be, opens
# "Shared spaces" and says whether the list came. The proxy in front of the server must close idle connections after 5 seconds, as net/proxy.js does.
# The invitation stands first in the list, so its row is the one to look for.
here=$(cd "$(dirname "$0")" && pwd); cd "${SIM:-$HOME/.cache/klavidor-sim}"
emulator=$(pgrep -f "qemu-system-x86_64 -avd klavidor_sim" | head -1); [ -n "$emulator" ] || { echo "the emulator isn't running"; exit 1; }
"$here/open.sh"; ./u tap 'Settings' >/dev/null 2>&1; ./u to 'Shared spaces' >/dev/null 2>&1
# Stopped for 0.45 s, running for 0.08 s, for a minute
( trap 'kill -CONT $emulator' EXIT; for _ in $(seq 110); do kill -STOP "$emulator"; sleep 0.45; kill -CONT "$emulator"; sleep 0.08; done ) & holding=$!
trap 'kill $holding 2>/dev/null; kill -CONT $emulator' EXIT
"$here/tapin.sh" 'Shared spaces'
for _ in $(seq 40); do
  seen=$(./u ls 2>/dev/null)
  grep -q "couldn" <<<"$seen" && { echo "FAIL: the spaces couldn't be read"; exit 1; }
  grep -q "Invitation from" <<<"$seen" && { echo "pass: the list is there"; exit 0; }
  sleep 1
done
echo "FAIL: no list after 40 seconds"; exit 1
