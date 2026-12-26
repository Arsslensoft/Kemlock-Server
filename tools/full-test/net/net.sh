#!/bin/bash
# The test network; ends with this script. $1 = keep keeps the data.
W=$HOME/.cache/klavidor-sim; cd $W/srv; [ "$1" = keep ] || rm -rf data-a data-b mail.log access-*.log; mkdir -m 700 -p data-a data-b
trap 'kill $(jobs -p) 2>/dev/null; docker rm -f klavidor-ntfy klavidor-mail >/dev/null 2>&1' EXIT
node smtp.js > smtp.log 2>&1 & ISSUER=https://localhost:18443 node idp.js > idp.log 2>&1 & node proxy.js 18443 18080 > proxy-i.log 2>&1 &
node proxy.js 9443 19443 > proxy-a.log 2>&1 & node proxy.js 9444 19444 > proxy-b.log 2>&1 &
docker run --rm --name klavidor-ntfy -p 127.0.0.1:18090:80 -e NTFY_BASE_URL=https://10.0.0.158:8443 -e NTFY_BEHIND_PROXY=true -e NTFY_VISITOR_SUBSCRIPTION_LIMIT=200 binwiederhier/ntfy serve > ntfy.log 2>&1 &
node proxy.js 8443 18090 10.0.0.158 > proxy-n.log 2>&1 &
docker run --rm --name klavidor-mail -p 127.0.0.1:3143:3143 -p 127.0.0.1:3025:3025 -e GREENMAIL_OPTS='-Dgreenmail.setup.test.all -Dgreenmail.hostname=0.0.0.0 -Dgreenmail.auth.disabled -Dgreenmail.verbose' greenmail/standalone:2.1.7 > greenmail.log 2>&1 &
common="KEMLOCK_IP_HEADER=x-forwarded-for KEMLOCK_TRUSTED_PROXIES=127.0.0.1 KEMLOCK_ADDRESS=127.0.0.1 KEMLOCK_RATE_SIGN_IN_PER_MINUTE=100 KEMLOCK_RATE_SECOND_STEP_CHALLENGES=30 KEMLOCK_RATE_REGISTER_PER_HOUR=50 KEMLOCK_UNIFIEDPUSH_ALLOW_PRIVATE=true KEMLOCK_BROWSER_EXTENSION_IDS=eieocdgmhbhleacehkcaabheebbppfke,nneomjbinpcemfdjdgoaekdpekbcoomj NO_COLOR=1 SSL_CERT_FILE=$W/srv/ca-all.pem KEMLOCK_LOG_LEVEL=info"
env $common KEMLOCK_DOMAIN=https://localhost:9443 KEMLOCK_OPERATOR_NAME="Server A" KEMLOCK_DATA_FOLDER=$W/srv/data-a KEMLOCK_PORT=19443 KEMLOCK_SMTP_HOST=127.0.0.1 KEMLOCK_SMTP_PORT=2525 KEMLOCK_SMTP_SECURITY=off KEMLOCK_SMTP_FROM=klavidor@example.co $W/server.sh > server-a.log 2>&1 &
env $common KEMLOCK_DOMAIN=https://localhost:9444 KEMLOCK_OPERATOR_NAME="Server B" KEMLOCK_DATA_FOLDER=$W/srv/data-b KEMLOCK_PORT=19444 $W/server.sh > server-b.log 2>&1 &
wait
