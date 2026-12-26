# On the phone, as root: every request to the test servers fails at once, as without a network. `adb push` it, then `adb shell sh`.
for t in iptables ip6tables; do for p in 9443 9444; do $t -I OUTPUT -p tcp --dport $p -j REJECT --reject-with tcp-reset; done; done
