#!/bin/bash
# X-08: how many requests one unlock of the phone makes, with nothing else on the server. The limit is 240 a minute for each device.
cd ~/.cache/klavidor-sim; adb=~/Android/Sdk/platform-tools/adb
$adb -s emulator-5556 shell am force-stop com.arsslensoft.klavidor; sleep 62; n0=$(wc -l < srv/access-9443.log)
$adb -s emulator-5556 shell am start -n com.arsslensoft.klavidor/.MainActivity >/dev/null; sleep 6
./u fill 'Master password' '${VAULT_PASSWORD:-Kai-local-Pass-7731}' -- hide -- tap 'Unlock' >/dev/null; sleep ${1:-40}
tail -n +$((n0+1)) srv/access-9443.log > tmp/phone-unlock.log; echo "requests: $(wc -l < tmp/phone-unlock.log)  refused: $(grep -c 'Z 429' tmp/phone-unlock.log)"
sed -E 's/since=[^ &]*/since=C/; s/[0-9a-f]{8}-[0-9a-f-]{27}/ID/g; s/from=[0-9]+/from=N/' tmp/phone-unlock.log | awk '{print $2,$3,$4}' | sort | uniq -c | sort -rn | head -14
