# Takes back net-off.sh.
for t in iptables ip6tables; do for p in 9443 9444; do $t -D OUTPUT -p tcp --dport $p -j REJECT --reject-with tcp-reset; done; done
