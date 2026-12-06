# shellcheck shell=bash
# CIS Ubuntu 24.04 v2.0.0 - Section 3: Network

# ---------------------------------------------------------- 3.1 network devices
_ipv6_status() {
	if ipv6_enabled; then echo "IPv6 is enabled - confirm it is required, otherwise disable it (ipv6.disable=1)"; else echo "IPv6 is disabled"; fi
}
control 3.1.1 review "Identify whether IPv6 is required by site policy." _ipv6_status

_wireless_drivers() {
	local d
	for d in "$ROOT"/sys/class/net/*/; do
		[[ -d $d/wireless || -L $d/phy80211 ]] || continue
		basename "$(readlink -f "$d/device/driver/module")"
	done | sort -u
}
audit_wireless() {
	local m cfg
	cfg=$(cache modprobe_cfg _kmod_cfg)
	while read -r m; do
		[[ -z $m ]] && continue
		grep -Eq "^install $m (/usr)?/bin/(false|true)" <<<"$cfg" || bad "wireless driver $m is loadable"
	done < <(_wireless_drivers)
	verdict
}
fix_wireless() {
	local m
	while read -r m; do
		[[ -n $m ]] && fix_kmod "$m"
	done < <(_wireless_drivers)
}
control -d 3.1.2 wireless
control 3.1.3 svc_not_in_use bluez bluetooth.service

# ------------------------------------------------------- 3.2 network modules
control 3.2.1 kmod atm net
control 3.2.2 kmod can net
control 3.2.3 kmod dccp net
control 3.2.4 kmod rds net
control 3.2.5 kmod sctp net
control 3.2.6 kmod tipc net

# -------------------------------------------------- 3.3 network kernel params
#           id         key                                          accept  set
while read -r _id _key _re _want; do
	[[ -z $_id || $_id == \#* ]] && continue
	control "$_id" sysctl "$_key" "$_re" "$_want"
done <<'EOF'
3.3.1.1  net.ipv4.ip_forward                           0  0
3.3.1.2  net.ipv4.conf.all.forwarding                  0  0
3.3.1.3  net.ipv4.conf.default.forwarding              0  0
3.3.1.4  net.ipv4.conf.all.send_redirects              0  0
3.3.1.5  net.ipv4.conf.default.send_redirects          0  0
3.3.1.6  net.ipv4.icmp_ignore_bogus_error_responses    1  1
3.3.1.7  net.ipv4.icmp_echo_ignore_broadcasts          1  1
3.3.1.8  net.ipv4.conf.all.accept_redirects            0  0
3.3.1.9  net.ipv4.conf.default.accept_redirects        0  0
3.3.1.10 net.ipv4.conf.all.secure_redirects            0  0
3.3.1.11 net.ipv4.conf.default.secure_redirects        0  0
3.3.1.12 net.ipv4.conf.all.rp_filter                   1  1
3.3.1.13 net.ipv4.conf.default.rp_filter               1  1
3.3.1.14 net.ipv4.conf.all.accept_source_route         0  0
3.3.1.15 net.ipv4.conf.default.accept_source_route     0  0
3.3.1.16 net.ipv4.conf.all.log_martians                1  1
3.3.1.17 net.ipv4.conf.default.log_martians            1  1
3.3.1.18 net.ipv4.tcp_syncookies                       1  1
3.3.2.1  net.ipv6.conf.all.forwarding                  0  0
3.3.2.2  net.ipv6.conf.default.forwarding              0  0
3.3.2.3  net.ipv6.conf.all.accept_redirects            0  0
3.3.2.4  net.ipv6.conf.default.accept_redirects        0  0
3.3.2.5  net.ipv6.conf.all.accept_source_route         0  0
3.3.2.6  net.ipv6.conf.default.accept_source_route     0  0
3.3.2.7  net.ipv6.conf.all.accept_ra                   0  0
3.3.2.8  net.ipv6.conf.default.accept_ra               0  0
EOF
unset _id _key _re _want
