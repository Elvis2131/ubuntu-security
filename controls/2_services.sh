# shellcheck shell=bash
# CIS Ubuntu 24.04 v2.0.0 - Section 2: Services

# ------------------------------------------------------- 2.1 server services
#                        id      packages                         units
while read -r _id _pkgs _units; do
	[[ -z $_id || $_id == \#* ]] && continue
	control "$_id" svc_not_in_use "${_pkgs//,/ }" "${_units//,/ }"
done <<'EOF'
2.1.1  autofs                         autofs.service
2.1.3  avahi-daemon                   avahi-daemon.socket,avahi-daemon.service
2.1.5  isc-dhcp-server,kea            isc-dhcp-server.service,isc-dhcp-server6.service,kea-dhcp4-server.service,kea-dhcp6-server.service,kea-dhcp-ddns-server.service
2.1.6  apache2,nginx                  apache2.socket,apache2.service,nginx.service
2.1.7  bind9                          named.service
2.1.8  vsftpd                         vsftpd.service
2.1.9  dnsmasq                        dnsmasq.service
2.1.10 slapd                          slapd.service
2.1.11 dovecot-imapd,dovecot-pop3d    dovecot.socket,dovecot.service
2.1.12 nfs-kernel-server              nfs-server.service
2.1.13 ypserv                         ypserv.service
2.1.14 cups                           cups.socket,cups.service
2.1.15 rpcbind                        rpcbind.socket,rpcbind.service
2.1.16 rsync                          rsync.service
2.1.17 samba                          smbd.service
2.1.18 snmpd                          snmpd.service
2.1.19 telnetd,telnetd-ssl            inetutils-inetd.service
2.1.20 tftpd-hpa                      tftpd-hpa.service
2.1.21 squid                          squid.service
2.1.22 xinetd                         xinetd.service
EOF
unset _id _pkgs _units

_mta_public_listeners() {
	ss -plntuH 2>/dev/null | awk '{print $5}' | grep -E ':(25|465|587)$' | grep -Ev '^(127\.0\.0\.1|\[?::1\]?):'
}
audit_mta_local() {
	local l
	l=$(_mta_public_listeners)
	[[ -z $l ]] || bad "MTA listening on non-loopback address(es): $(paste -sd' ' <<<"$l")"
	verdict
}
fix_mta_local() {
	if [[ -f $ROOT/etc/postfix/main.cf ]]; then
		set_kv "$ROOT/etc/postfix/main.cf" inet_interfaces loopback-only " = "
		xrun systemctl restart postfix
		return 0
	fi
	say "non-postfix MTA: restrict it to loopback manually"
	return $R_REVIEW
}
control 2.1.2 mta_local
control 2.1.4 review "Review listening services and remove any not required (ss -plntu):" ss -plntuH
control 2.1.23 pkg_absent xserver-common

# ------------------------------------------------------- 2.2 client services
control 2.2.1 pkg_absent nis
control 2.2.2 pkg_absent rsh-client
control 2.2.3 pkg_absent talk
control 2.2.4 pkg_absent telnet inetutils-telnet
control 2.2.5 pkg_absent ldap-utils
control 2.2.6 pkg_absent ftp tnftp

# ------------------------------------------------------ 2.3 time synchronisation
# CIS_TIMESYNC selects the daemon in use (timesyncd | chrony); the controls for
# the other daemon are not applicable.
audit_timesync_single() {
	local n=0
	unit_enabled systemd-timesyncd.service || unit_active systemd-timesyncd.service && n=$((n + 1))
	unit_enabled chrony.service || unit_active chrony.service && n=$((n + 1))
	((n == 1)) || bad "$n time synchronisation daemons are in use (expected exactly 1)"
	verdict
}
fix_timesync_single() {
	if [[ $CIS_TIMESYNC == chrony ]]; then
		pkg_installed chrony || xrun env DEBIAN_FRONTEND=noninteractive apt-get install -y chrony || return 1
		unit_exists systemd-timesyncd.service && { xrun systemctl stop systemd-timesyncd.service; xrun systemctl mask systemd-timesyncd.service; }
		xrun systemctl unmask chrony.service
		xrun systemctl --now enable chrony.service
	else
		unit_exists chrony.service && { xrun systemctl stop chrony.service; xrun systemctl mask chrony.service; }
		pkg_installed systemd-timesyncd || xrun env DEBIAN_FRONTEND=noninteractive apt-get install -y systemd-timesyncd || return 1
		xrun systemctl unmask systemd-timesyncd.service
		xrun systemctl --now enable systemd-timesyncd.service
	fi
	action_log "time daemon switched to $CIS_TIMESYNC"
}
control 2.3.1.1 timesync_single

_when_timesync() { [[ $CIS_TIMESYNC == "$1" ]]; }

audit_timesyncd_servers() {
	_when_timesync timesyncd || return $R_NA
	local ntp fb
	ntp=$(systemd_conf_value timesyncd.conf Time NTP)
	fb=$(systemd_conf_value timesyncd.conf Time FallbackNTP)
	[[ -n ${ntp%%$'\t'*} || -n ${fb%%$'\t'*} ]] || bad "neither NTP nor FallbackNTP is set for systemd-timesyncd"
	verdict
}
fix_timesyncd_servers() {
	local f=$ROOT/etc/systemd/timesyncd.conf.d/60-cis-hardening.conf
	ini_set "$f" Time NTP "$CIS_NTP_SERVERS"
	ini_set "$f" Time FallbackNTP "$CIS_NTP_FALLBACK"
	defer hook_restart_timesyncd
}
control 2.3.2.1 timesyncd_servers

audit_timesync_unit() { # daemon unit
	_when_timesync "$1" || return $R_NA
	audit_svc_enabled_active "$2"
}
fix_timesync_unit() { fix_svc_enabled_active "$2"; }
control 2.3.2.2 timesync_unit timesyncd systemd-timesyncd.service

_chrony_conf_files() { _expand /etc/chrony/chrony.conf '/etc/chrony/conf.d/*.conf' '/etc/chrony/sources.d/*.sources'; }
audit_chrony_conf() {
	_when_timesync chrony || return $R_NA
	local -a f
	mapfile -t f < <(_chrony_conf_files)
	grep -Ehsq '^[[:space:]]*(server|pool|sourcedir)[[:space:]]+[^#[:space:]]+' "${f[@]}" || bad "no server/pool configured for chrony"
	verdict
}
fix_chrony_conf() {
	local s
	for s in $CIS_NTP_SERVERS; do echo "pool $s iburst maxsources 4"; done | write_file "$ROOT/etc/chrony/sources.d/60-cis.sources" 0644
	xrun systemctl reload-or-restart chrony.service
}
control 2.3.3.1 chrony_conf

audit_chrony_user() {
	_when_timesync chrony || return $R_NA
	local u
	u=$(ps -eo user:20,comm | awk '$2=="chronyd" && $1!="_chrony"{print $1}')
	[[ -z $u ]] || bad "chronyd runs as $u"
	verdict
}
fix_chrony_user() {
	set_kv "$ROOT/etc/chrony/chrony.conf" user _chrony " "
	xrun systemctl restart chrony.service
}
control 2.3.3.2 chrony_user
control 2.3.3.3 timesync_unit chrony chrony.service

# -------------------------------------------------------------- 2.4 schedulers
control 2.4.1.1 svc_enabled_active cron.service cron
control 2.4.1.2 perm /etc/crontab 0600 root root
control 2.4.1.3 perm /etc/cron.hourly 0700 root root
control 2.4.1.4 perm /etc/cron.daily 0700 root root
control 2.4.1.5 perm /etc/cron.weekly 0700 root root
control 2.4.1.6 perm /etc/cron.monthly 0700 root root
control 2.4.1.7 perm /etc/cron.yearly 0700 root root
control 2.4.1.8 perm /etc/cron.d 0700 root root

# allow_deny PKG ALLOW DENY GROUP_ERE : allow file must exist (0640, root),
# deny file may exist with the same restrictions.
audit_allow_deny() {
	local pkg=$1 allow=$ROOT$2 deny=$ROOT$3 grp=$4
	pkg_installed "$pkg" || {
		say "$pkg not installed"
		return $R_NA
	}
	[[ -f $allow ]] || bad "$2 does not exist"
	perm_check 0640 root "$grp" "$allow" "$deny"
	verdict
}
fix_allow_deny() {
	local allow=$ROOT$2 deny=$ROOT$3 grp=$4
	[[ -f $allow ]] || : | write_file "$allow" 0640
	perm_fix 0640 root "$grp" "$allow" "$deny"
}
control 2.4.1.9 allow_deny cron /etc/cron.allow /etc/cron.deny 'root|crontab'
control 2.4.2.1 allow_deny at /etc/at.allow /etc/at.deny 'root|daemon'
