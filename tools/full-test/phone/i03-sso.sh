#!/bin/bash
# I-03 on the phone: run scenarios/i03-sso-phone-1.js first and give this the name it prints (p26). The phone's open vault must not sync yet.
# It signs in through the provider in the phone's browser, asks the web page for an approval, and types the groups of the fingerprint it is
# asked for. SERVER is the server's address, WEB runs a scenario script given on stdin (default ./w).
# Chrome has to open pages at once and take the test certificate, which it does not read from the system:
#   adb shell "echo 'chrome --disable-fre --no-first-run --ignore-certificate-errors' > /data/local/tmp/chrome-command-line; am set-debug-app --persistent com.android.chrome"
who=${1:?the name of the person at the provider}; here=$(cd "$(dirname "$0")" && pwd); cd "${SIM:-$HOME/.cache/klavidor-sim}"
server=${SERVER:-https://localhost:9443}; adb="$HOME/Android/Sdk/platform-tools/adb -s emulator-5556"
wait_for() { for _ in $(seq "$2"); do ./u ls 2>/dev/null | grep -q -- "$1" && return 0; sleep 1; done; echo "FAIL: no \"$1\" after $2 seconds"; ./u ls | head -20; exit 1; }
tap_row() { local l; l=$(./u ls | grep -- "$1" | head -1); [ -n "$l" ] || { echo "FAIL: no \"$1\""; exit 1; }; read -r a b c d < <(sed -E 's/^[A-Za-z]+ \[([0-9]+), ([0-9]+), ([0-9]+), ([0-9]+)\].*/\1 \2 \3 \4/' <<<"$l"); $adb shell input tap $(((a + c) / 2)) $(((b + d) / 2)); }
if ! ./u ls | grep -q 'How do you want to sign in'; then
  ./u ls | grep -q 'Server address' || { ./u btn Settings >/dev/null; for _ in 1 2 3 4; do $adb shell input swipe 540 700 540 2000 200; done; "$here/tapin.sh" 'Sync | Through'; sleep 2; tap_row 'RadioButt.*Klavidor Server'; sleep 1; }
  ./u fill 'Server address' "$server" -- fill Email someone@example.co -- hide >/dev/null; ./u btn Continue >/dev/null
fi
wait_for 'How do you want to sign in' 20; tap_row 'Button.*Continue with'
wait_for "Continue as $who\$" 30; tap_row "Continue as $who\$"
wait_for 'Open your account' 30; echo "pass: back from the provider"
./u btn 'Ask my other devices' >/dev/null; wait_for 'same five words' 15
phrase=$(./u ls | sed -nE 's/.*The same five words show there: ([a-z -]+).*/\1/p' | head -1)
groups=$( (echo "globalThis.PHRASE = '$phrase';"; cat "$here/../scenarios/i03-sso-phone-2.js") | ${WEB:-./w} | tee /dev/stderr | sed -nE 's/.*groups ([0-9 ]+).*/\1/p' | head -1)
read -ra group <<<"$groups"; [ ${#group[@]} -eq 12 ] || { echo "FAIL: no groups from the web page"; exit 1; }
wait_for 'Compare the fingerprint' 20
for n in $(./u ls | sed -nE 's/^EditText.*~Group ([0-9]+)$/\1/p'); do ./u fill "Group $n" "${group[$((n - 1))]}" -- hide >/dev/null; done
./u btn Continue >/dev/null
for _ in $(seq 40); do seen=$(./u ls 2>/dev/null); grep -q "aren.t the groups" <<<"$seen" && { echo "FAIL: the groups were refused"; exit 1; }; grep -q 'signed in as\|Last synced\|already holds\|Vault |' <<<"$seen" && { echo "pass: the account is open"; exit 0; }; sleep 1; done
echo "FAIL: not signed in"; ./u ls | head -20; exit 1
