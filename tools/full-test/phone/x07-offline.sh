#!/bin/bash
# X-07, the phone's half: run it before scenarios/x07-offline.js, with the vault open. It edits "Offline" without a network and then gives it back.
cd "${SIM:-$HOME/.cache/klavidor-sim}"; adb="$HOME/Android/Sdk/platform-tools/adb -s emulator-5556"
$adb shell sh /data/local/tmp/net-off.sh; echo "no network; now start x07-offline.js"; sleep "${1:-20}"
./u to 'Offline' -- tap 'Offline' -- sleep 1.5 -- tap 'Edit' -- sleep 1.5 -- fill 'Username' 'from-phone' -- hide -- tap 'Save' -- sleep 2
$adb shell sh /data/local/tmp/net-on.sh; echo "back at $(date -u +%T)"
