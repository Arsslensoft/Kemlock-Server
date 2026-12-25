#!/bin/bash
# tapin.sh "<text>": scrolls until the row that holds the text is clear of the bars at the top and the bottom, then taps its middle.
cd "${SIM:-$HOME/.cache/klavidor-sim}"; adb="$HOME/Android/Sdk/platform-tools/adb -s emulator-5556"
for _ in $(seq 14); do
  row=$(./u ls | grep -F -- "$1" | head -1)
  if [ -n "$row" ]; then
    read -r left top right bottom < <(sed -E 's/^[A-Za-z]+ \[([0-9]+), ([0-9]+), ([0-9]+), ([0-9]+)\].*/\1 \2 \3 \4/' <<<"$row"); middle=$(((top + bottom) / 2))
    if [ $middle -gt 350 ] && [ $middle -lt 1950 ]; then $adb shell input tap $(((left + right) / 2)) $middle; exit 0; fi
    if [ $middle -ge 1950 ]; then $adb shell input swipe 540 1500 540 900 300; else $adb shell input swipe 540 900 540 1500 300; fi
  else
    $adb shell input swipe 540 1700 540 700 300
  fi
  sleep 0.8
done
echo "not found: $1"; exit 1
