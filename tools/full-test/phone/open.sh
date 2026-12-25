#!/bin/bash
# Brings the app to the front on the emulator, and opens the vault when it is locked. VAULT_PASSWORD is that vault's test password.
cd "${SIM:-$HOME/.cache/klavidor-sim}"; adb="$HOME/Android/Sdk/platform-tools/adb -s emulator-5556"
$adb shell am start -n com.arsslensoft.klavidor/.MainActivity >/dev/null 2>&1; sleep 1.5
if ./u ls | grep -q "Vault locked"; then ./u fill 'Master password' "${VAULT_PASSWORD:?the password of the test vault}" -- btn Unlock >/dev/null; sleep 9; fi
