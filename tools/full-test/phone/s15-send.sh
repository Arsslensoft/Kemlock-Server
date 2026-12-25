#!/bin/bash
# S-15 on the phone: a text Send with a password and one open. A wrong password costs no open, the right one shows the text, and then the link is used up. The Sends page has to be open.
cd "${SIM:-$HOME/.cache/klavidor-sim}"; name="Phone $RANDOM"; say() { ./u l | grep -q "$2" && echo "ok   $1" || { echo "FAIL $1"; ./u l | cut -c1-600; exit 1; }; }
open() { ./u tap 'Open a Send' -- sleep 1.2 -- fill 'Send link' "$link" -- hide -- btn 'Open' -- sleep 2.5 >/dev/null; }
./u tap 'New Send' -- sleep 2 -- fill 'Name' "$name" -- hide -- fill 'Text to send' 'Boathouse code 5519' -- hide -- to 'Limit the number of opens' -- tap 'Limit the number of opens' -- sleep 1 -- fill 'Password' 'oar-lock-7' -- hide -- tap 'Make the link' -- sleep 3 >/dev/null
link=$(./u l | grep -oE 'https://[^ ]+/#/send/[A-Za-z0-9_/-]+' | head -1); [ -n "$link" ] || { echo 'FAIL no link'; exit 1; }; ./u tap 'Done' -- sleep 2 >/dev/null
open; say 'it asks for the password' 'This Send has a password'; ./u fill 'Password' 'wrong-one' -- hide -- btn 'Open' -- sleep 2.5 >/dev/null; say 'a wrong one is refused' 'Wrong password'
./u fill 'Password' 'oar-lock-7' -- hide -- btn 'Open' -- sleep 2.5 >/dev/null; say 'the right one opens it' 'Boathouse code 5519'; ./u tap 'Close' -- sleep 1.5 >/dev/null
open; say 'the second open is refused' 'available. It may have expired'; ./u tap 'Close' -- sleep 1 >/dev/null
