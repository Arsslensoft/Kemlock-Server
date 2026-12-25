#!/bin/bash
# X-12, X-13 and X-14, the phone's half: run it after the script that ends the phone's session. The phone has to say that sync has stopped
# while its vault stays open, and to sync again after a new sign-in. ACCOUNT_PASSWORD is the account's test password, VAULT_PASSWORD the
# vault's. With SSO=1 it goes to the provider instead and leaves its page open, for phone/i03-sso.sh.
here=$(cd "$(dirname "$0")" && pwd); cd "${SIM:-$HOME/.cache/klavidor-sim}"
wait_for() { for _ in $(seq "$2"); do ./u ls 2>/dev/null | grep -q -- "$1" && return 0; sleep 1; done; echo "FAIL: no \"$1\" after $2 seconds"; ./u ls | head -20; exit 1; }
press() { ./u btn "$1" | grep -q '^!!' && { echo "FAIL: no button \"$1\""; exit 1; }; return 0; }
"$here/open.sh"; ./u btn Close >/dev/null 2>&1; ./u btn Vault >/dev/null 2>&1
wait_for 'Sync has stopped' 15; echo "pass: it says that sync has stopped, and the vault is open"
press 'See why'; wait_for 'ended this device' 10; press 'Sign in again'; wait_for 'Server address' 10; press Continue; wait_for 'How do you want to sign in' 20
if [ -n "$SSO" ]; then press 'Continue with'; exit 0; fi
./u fill 'Master password' "${ACCOUNT_PASSWORD:?the password of the test account}" -- hide >/dev/null; press 'Sign in'
from=$(date +%s); wait_for 'Last synced' 40
for _ in $(seq 60); do ./u ls 2>/dev/null | grep -q 'Syncing\|How do you want' || { echo "pass: signed in again and synced after $(($(date +%s) - from)) seconds"; ./u btn Close >/dev/null; exit 0; }; sleep 1; done
echo "FAIL: still syncing after a minute"; exit 1
