#!/bin/bash
# P-05, P-07: push turned off and on, and the push app removed. The server must forget the endpoint. Settings > Sync has to be open.
cd "${SIM:-$HOME/.cache/klavidor-sim}"; adb="$HOME/Android/Sdk/platform-tools/adb -s emulator-5556"; row='Wake this phone for changes and approvals'
count() { sqlite3 -readonly srv/data-a/db.sqlite3 'select count(*) from push_tokens'; }
want() { [ "$(count)" = "$2" ] && echo "ok   $1" || { echo "FAIL $1: $(count) endpoints, not $2"; exit 1; }; }
on=$(count); [ "$on" -ge 1 ] && echo 'ok   push is on' || { echo 'FAIL push is off'; exit 1; }; off=$((on - 1)); # other vaults on the phone may have their own
 ./u tap "$row" -- sleep 4 >/dev/null; want 'P-05 turned off' $off; ./u tap "$row" -- sleep 5 >/dev/null; want 'P-05 turned on again' $on
$adb uninstall io.heckel.ntfy >/dev/null; $adb shell am force-stop com.arsslensoft.klavidor; $adb shell am start -n com.arsslensoft.klavidor/.MainActivity >/dev/null; sleep 5
./u fill 'Master password' "${VAULT_PASSWORD:-Kai-local-Pass-7731}" -- hide -- tap 'Unlock' -- sleep 9 >/dev/null; want 'P-07 the push app is gone' $off
./u tap 'Settings' -- sleep 2 -- to 'Sync | ' -- tap 'Sync | ' -- sleep 3 -- l | grep -q 'No UnifiedPush app is installed' && echo 'ok   P-07 the app says so' || { echo 'FAIL P-07 the app does not say so'; exit 1; }
