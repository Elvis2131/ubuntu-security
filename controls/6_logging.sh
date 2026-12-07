# shellcheck shell=bash
# CIS Ubuntu 24.04 v2.0.0 - Section 6: Logging and Auditing

# ==================================================== 6.1.1 journald
control 6.1.1.1.1 svc_enabled_active systemd-journald.service
control 6.1.1.1.2 svc_not_in_use systemd-journal-remote "systemd-journal-remote.socket systemd-journal-remote.service"

# Logger choice (CIS: use rsyslog OR journald as the system logger).
audit_journald_fwd() {
	[[ $CIS_LOGGER == rsyslog ]] || return $R_NA
	audit_systemd_conf journald.conf Journal ForwardToSyslog eq:yes
}
fix_journald_fwd() { fix_systemd_conf journald.conf Journal ForwardToSyslog eq:yes yes; }
control 6.1.1.1.3 journald_fwd

_tmpfiles_journal() { cat "$ROOT/etc/tmpfiles.d/systemd.conf" 2>/dev/null || cat "$ROOT/usr/lib/tmpfiles.d/systemd.conf" 2>/dev/null | grep -E 'journal' | head -20; }
control 6.1.1.1.4 review "Confirm journal file permissions (tmpfiles.d/systemd.conf) are 0640 or stricter per site policy:" _tmpfiles_journal
_journald_rotation() { local k; for k in SystemMaxUse SystemKeepFree RuntimeMaxUse RuntimeKeepFree MaxFileSec; do echo "$k=$(systemd_conf_value journald.conf Journal $k | cut -f1)"; done; }
control 6.1.1.1.5 review "Confirm journald rotation settings follow site policy:" _journald_rotation
control 6.1.1.1.6 systemd_conf journald.conf Journal Storage eq:persistent persistent
control 6.1.1.1.7 systemd_conf journald.conf Journal Compress eq:yes yes

# ==================================================== 6.1.2 rsyslog
# All rsyslog controls apply only when rsyslog is the chosen logger.
audit_if_rsyslog() { # impl args...
	[[ $CIS_LOGGER == rsyslog ]] || return $R_NA
	local impl=$1
	shift
	"audit_$impl" "$@"
}
fix_if_rsyslog() {
	local impl=$1
	shift
	"fix_$impl" "$@"
}

control 6.1.2.1 if_rsyslog pkg_installed rsyslog
control 6.1.2.2 if_rsyslog svc_enabled_active rsyslog.service

_rsyslog_files() { _expand /etc/rsyslog.conf '/etc/rsyslog.d/*.conf'; }
audit_rsyslog_mode() {
	local -a f
	mapfile -t f < <(_rsyslog_files)
	local m
	m=$(grep -Ehs '^[[:space:]]*\$FileCreateMode[[:space:]]+' "${f[@]}" | awk '{print $2}' | tail -1)
	[[ -n $m ]] && ! ((8#$m & 8#0137)) || bad "\$FileCreateMode is '${m:-unset}' (0640 or stricter required)"
	verdict
}
fix_rsyslog_mode() {
	printf '%s\n' '# Managed by cis-harden (CIS 6.1.2.3)' "\$FileCreateMode $CIS_RSYSLOG_FILE_MODE" |
		write_file "$ROOT/etc/rsyslog.d/99-cis-filecreatemode.conf" 0644
	defer hook_restart_rsyslog
}
hook_restart_rsyslog() { systemctl restart rsyslog; }
control 6.1.2.3 if_rsyslog rsyslog_mode
control 6.1.2.4 review "Review /etc/rsyslog.conf and /etc/rsyslog.d/*.conf logging rules against site policy." _rsyslog_files
_rsyslog_remote() {
	local -a f
	mapfile -t f < <(_rsyslog_files)
	grep -Ehs '(@@?[^[:space:]]+|action\(.*type="omfwd")' "${f[@]}" || echo "no remote log target configured"
}
control 6.1.2.5 review "Confirm logs are forwarded to a central log host (CIS_RSYSLOG_REMOTE):" _rsyslog_remote

audit_rsyslog_no_receive() {
	local -a f
	mapfile -t f < <(_rsyslog_files)
	grep -Ehsi '^[[:space:]]*(module\(load="?imtcp"?\)|input\(type="?imtcp"?|\$ModLoad[[:space:]]+imtcp|\$InputTCPServerRun)' "${f[@]}" >/dev/null &&
		bad "rsyslog accepts remote logs over TCP"
	verdict
}
fix_rsyslog_no_receive() {
	local f
	for f in $(_rsyslog_files); do
		grep -Eqi '^[[:space:]]*(module\(load="?imtcp"?\)|input\(type="?imtcp"?|\$ModLoad[[:space:]]+imtcp|\$InputTCPServerRun)' "$f" || continue
		sed -E 's/^([[:space:]]*(module\(load="?imtcp"?\)|input\(type="?imtcp"?|\$ModLoad[[:space:]]+imtcp|\$InputTCPServerRun).*)$/# \1  # disabled by cis-harden/I' "$f" | write_file "$f" 0644
	done
	defer hook_restart_rsyslog
}
control 6.1.2.6 if_rsyslog rsyslog_no_receive
control 6.1.2.7 review "Review /etc/logrotate.conf and /etc/logrotate.d/* against site retention policy." ls "$ROOT/etc/logrotate.d"
control 6.1.2.8 if_rsyslog pkg_installed rsyslog-gnutls

audit_rsyslog_gtls() {
	local -a f
	mapfile -t f < <(_rsyslog_files)
	grep -Ehsq '(@@?[^[:space:]]+|type="omfwd")' "${f[@]}" || {
		say "no remote forwarding configured"
		return $R_NA
	}
	grep -Ehsq 'StreamDriver="gtls"|\$DefaultNetstreamDriver[[:space:]]+gtls' "${f[@]}" || bad "rsyslog forwarding does not use gtls"
	verdict
}
fix_rsyslog_gtls() {
	say "configure StreamDriver=\"gtls\" with site CA/certificates on the forwarding action"
	return $R_REVIEW
}
control 6.1.2.9 if_rsyslog rsyslog_gtls
control 6.1.2.10 review "Confirm rsyslog CA certificates (DefaultNetstreamDriverCAFile) follow site PKI policy." _rsyslog_remote

# ==================================================== 6.1.3 log file access
# Per-file policy from the benchmark: "pattern max owner_ere group_ere"
_logfile_policy() {
	case ${1##*/} in
	lastlog | lastlog.* | wtmp | wtmp.* | wtmp-* | btmp | btmp.* | btmp-* | README) echo "0664 root (utmp|root)" ;;
	cloud-init.log* | localmessages* | waagent.log*) echo "0644 (root|syslog) (root|adm)" ;;
	secure | secure.* | secure-* | auth.log | syslog | messages) echo "0640 (root|syslog) (root|adm)" ;;
	SSSD | sssd) echo "0660 (root|SSSD) (root|SSSD)" ;;
	gdm | gdm3) echo "0660 root (root|gdm|gdm3)" ;;
	*.journal | *.journal~) echo "0640 root (root|systemd-journal)" ;;
	*) echo "0640 (root|syslog) (root|adm)" ;;
	esac
}
_logfiles() { find "$ROOT/var/log" -type f 2>/dev/null; }
audit_logfiles() {
	local f max own grp
	while read -r f; do
		read -r max own grp < <(_logfile_policy "$f")
		perm_check "$max" "${own//[()]/}" "${grp//[()]/}" "$f"
	done < <(_logfiles)
	verdict
}
fix_logfiles() {
	local f max own grp
	while read -r f; do
		read -r max own grp < <(_logfile_policy "$f")
		perm_fix "$max" "${own//[()]/}" "${grp//[()]/}" "$f"
	done < <(_logfiles)
}
control 6.1.3.1 logfiles

# ==================================================== 6.2.1 auditd service
control 6.2.1.1 pkg_installed auditd audispd-plugins
control 6.2.1.2 svc_enabled_active auditd.service
control 6.2.1.3 grub_param 'audit=1' audit=1
control 6.2.1.4 grub_param 'audit_backlog_limit=(819[2-9]|8[2-9][0-9]{2}|9[0-9]{3}|[1-9][0-9]{4,})' "audit_backlog_limit=$CIS_AUDIT_BACKLOG_LIMIT"

# ==================================================== 6.2.2 data retention
_AUDITD_CONF=/etc/audit/auditd.conf
audit_auditd_conf() { audit_conf_kv "$_AUDITD_CONF" " = " "$@"; }
fix_auditd_conf() {
	fix_conf_kv "$_AUDITD_CONF" " = " "$@"
	defer hook_reload_auditd
}
hook_reload_auditd() { pkill -HUP -x auditd; }
control 6.2.2.1 auditd_conf max_log_file 're:[0-9]+' "$CIS_AUDIT_MAX_LOG_FILE"
control 6.2.2.2 auditd_conf max_log_file_action eq:keep_logs keep_logs
control -d 6.2.2.3 auditd_conf disk_full_action 're:halt|single' "$CIS_AUDIT_DISK_FULL_ACTION" disk_error_action 're:syslog|single|halt' "$CIS_AUDIT_DISK_ERROR_ACTION"
control 6.2.2.4 auditd_conf space_left_action 're:email|exec|single|halt' "$CIS_AUDIT_SPACE_LEFT_ACTION" admin_space_left_action 're:single|halt' "$CIS_AUDIT_ADMIN_SPACE_LEFT_ACTION"

# ==================================================== 6.2.3 audit rules
# Rules verbatim from the benchmark remediation (${UID_MIN} from login.defs).
_A='-a always,exit -F arch'
control 6.2.3.1 audit_rules scope "-w /etc/sudoers -p wa -k scope" "-w /etc/sudoers.d -p wa -k scope"
control 6.2.3.2 audit_rules user_emulation \
	"$_A=b64 -C euid!=uid -F auid!=unset -S execve -k user_emulation" \
	"$_A=b32 -C euid!=uid -F auid!=unset -S execve -k user_emulation"
control 6.2.3.3 audit_rules sudo_log_file "-w $CIS_SUDO_LOGFILE -p wa -k sudo_log_file"
control 6.2.3.4 audit_rules time_change \
	"$_A=b64 -S adjtimex,settimeofday -k time-change" "$_A=b32 -S adjtimex,settimeofday -k time-change" \
	"$_A=b64 -S clock_settime -F a0=0x0 -k time-change" "$_A=b32 -S clock_settime -F a0=0x0 -k time-change" \
	"-w /etc/localtime -p wa -k time-change"
control 6.2.3.5 audit_rules system_locale_hostname \
	"$_A=b64 -S sethostname,setdomainname -k system-locale" "$_A=b32 -S sethostname,setdomainname -k system-locale"
control 6.2.3.6 audit_rules system_locale_issue "-w /etc/issue -p wa -k system-locale" "-w /etc/issue.net -p wa -k system-locale"
control 6.2.3.7 audit_rules system_locale_hosts "-w /etc/hosts -p wa -k system-locale" "-w /etc/hostname -p wa -k system-locale"
control 6.2.3.8 audit_rules system_locale_network "-w /etc/networks -p wa -k system-locale" "-w /etc/network -p wa -k system-locale"
control 6.2.3.9 audit_rules system_locale_netplan "-w /etc/netplan -p wa -k system-locale"

# 6.2.3.10 - privileged commands are discovered at run time (SUID/SGID scan).
# Re-uses the single cached filesystem walk shared with 7.1.11-7.1.13 (see
# _fs_walk) and keeps only binaries on mounts where SUID/exec is effective.
_privileged_files() {
	{
		findmnt -n -l -k -it "$CIS_FS_SCAN_EXCLUDE" -o TARGET,OPTIONS 2>/dev/null |
			awk '{ print "M", ($2 ~ /(^|,)(noexec|nosuid)(,|$)/ ? 0 : 1), $1 }'
		_fs_scan suid | _unroot | sed 's/^/F /'
	} | awk '
		$1 == "M" { ok[$3] = $2; next }
		{ f = substr($0, 3); m = f
		  while (!(m in ok)) { if (m == "/" || m == "") { m = "/"; break }; sub(/\/[^\/]*$/, "", m); if (m == "") m = "/" }
		  if (ok[m]) print f }' | sort -u
}
_privileged_rules() {
	local f u
	u=$(uid_min)
	cache privileged _privileged_files | while read -r f; do
		echo "-a always,exit -F path=$f -F perm=x -F auid>=$u -F auid!=unset -k privileged"
	done
}
audit_privileged() {
	_fs_ready || return 2
	local -a rules
	mapfile -t rules < <(_privileged_rules)
	((${#rules[@]})) || return $R_PASS
	audit_audit_rules privileged "${rules[@]}"
}
fix_privileged() {
	_fs_ready || return 2
	local -a rules
	mapfile -t rules < <(_privileged_rules)
	fix_audit_rules privileged "${rules[@]}"
}
control -t 1800 6.2.3.10 privileged

control 6.2.3.11 audit_rules identity_group "-w /etc/group -p wa -k identity"
control 6.2.3.12 audit_rules identity_passwd "-w /etc/passwd -p wa -k identity"
control 6.2.3.13 audit_rules identity_shadow "-w /etc/gshadow -p wa -k identity" "-w /etc/shadow -p wa -k identity"
control 6.2.3.14 audit_rules identity_opasswd "-w /etc/security/opasswd -p wa -k identity"
control 6.2.3.15 audit_rules identity_nsswitch "-w /etc/nsswitch.conf -p wa -k identity"
control 6.2.3.16 audit_rules identity_pam "-w /etc/pam.conf -p wa -k identity" "-w /etc/pam.d -p wa -k identity"
_ACC='-S creat,open,openat,truncate,ftruncate'
_U='-F auid>=${UID_MIN} -F auid!=unset' # expanded by audit_rules_expand
control 6.2.3.17 audit_rules access \
	"$_A=b64 $_ACC -F exit=-EACCES $_U -k access" "$_A=b64 $_ACC -F exit=-EPERM $_U -k access" \
	"$_A=b32 $_ACC -F exit=-EACCES $_U -k access" "$_A=b32 $_ACC -F exit=-EPERM $_U -k access"
_XATTR='-S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr'
control 6.2.3.18 audit_rules perm_mod \
	"$_A=b64 -S chmod,fchmod,fchmodat $_U -F key=perm_mod" "$_A=b64 -S chown,fchown,lchown,fchownat $_U -F key=perm_mod" \
	"$_A=b32 -S chmod,fchmod,fchmodat $_U -F key=perm_mod" "$_A=b32 -S lchown,fchown,chown,fchownat $_U -F key=perm_mod" \
	"$_A=b64 $_XATTR $_U -F key=perm_mod" "$_A=b32 $_XATTR $_U -F key=perm_mod"
control 6.2.3.19 audit_rules mounts "$_A=b32 -S mount $_U -k mounts" "$_A=b64 -S mount $_U -k mounts"
control 6.2.3.20 audit_rules session "-w /var/run/utmp -p wa -k session" "-w /var/log/wtmp -p wa -k session" "-w /var/log/btmp -p wa -k session"
control 6.2.3.21 audit_rules logins "-w /var/log/lastlog -p wa -k logins" "-w /var/run/faillock -p wa -k logins"
control 6.2.3.22 audit_rules delete \
	"$_A=b64 -S rename,unlink,unlinkat,renameat,renameat2 $_U -F key=delete" \
	"$_A=b32 -S rename,unlink,unlinkat,renameat,renameat2 $_U -F key=delete"
control 6.2.3.23 audit_rules mac_policy "-w /etc/apparmor/ -p wa -k MAC-policy" "-w /etc/apparmor.d/ -p wa -k MAC-policy"
control 6.2.3.24 audit_rules chcon "-a always,exit -F path=/usr/bin/chcon -F perm=x $_U -k perm_chng"
control 6.2.3.25 audit_rules setfacl "-a always,exit -F path=/usr/bin/setfacl -F perm=x $_U -k perm_chng"
control 6.2.3.26 audit_rules chacl "-a always,exit -F path=/usr/bin/chacl -F perm=x $_U -k perm_chng"
control 6.2.3.27 audit_rules usermod "-a always,exit -F path=/usr/sbin/usermod -F perm=x $_U -k usermod"
_KMOD='-S init_module,finit_module,delete_module,create_module,query_module'
control 6.2.3.28 audit_rules kernel_modules \
	"$_A=b64 $_KMOD -F auid!=unset -k kernel_modules" "$_A=b32 $_KMOD -F auid!=unset -k kernel_modules" \
	"-a always,exit -F path=/usr/bin/kmod -F perm=x $_U -k kernel_modules"
unset _A _ACC _U _XATTR _KMOD

# 6.2.3.29 - immutable rules: '-e 2' must be the last line of the last file.
audit_audit_immutable() {
	local last
	last=$(cat "$ROOT$AUDIT_RULES_DIR"/*.rules 2>/dev/null | grep -Ev '^[[:space:]]*(#|$)' | tail -1)
	[[ $(tr -s ' ' <<<"$last") == "-e 2" ]] || bad "audit configuration is not immutable (last rule is '${last:-none}')"
	verdict
}
fix_audit_immutable() {
	printf '%s\n' '## Managed by cis-harden (CIS 6.2.3.29) - must load last' '-e 2' | write_file "$ROOT$AUDIT_RULES_DIR/99-finalize.rules" 0640
	defer hook_augenrules
	say "rule changes now require a reboot to load"
}
control -d 6.2.3.29 audit_immutable
_augenrules_check() { augenrules --check 2>&1; }
control 6.2.3.30 review "Verify running audit rules match disk (augenrules --check):" _augenrules_check

# ==================================================== 6.2.4 auditd file access
_audit_log_dir() {
	local f
	f=$(kv_get "$ROOT$_AUDITD_CONF" log_file) || f=/var/log/audit/audit.log
	dirname "$f"
}
_audit_log_group() {
	local g
	g=$(kv_get "$ROOT$_AUDITD_CONF" log_group) || g=root
	echo "$g"
}
audit_auditlog() { # mode|owner|group
	[[ -f $ROOT$_AUDITD_CONF ]] || {
		bad "auditd is not configured"
		verdict
		return
	}
	local d
	d=$ROOT$(_audit_log_dir)
	[[ -d $d ]] || {
		bad "audit log directory $d missing"
		verdict
		return
	}
	case $1 in
	dirmode) perm_check 0750 - - "$d" ;;
	mode) perm_check 0640 - - "$d"/* ;;
	owner) perm_check 0777 root - "$d"/* ;;
	group) perm_check 0777 - "root|adm|$(_audit_log_group)" "$d"/* ;;
	esac
	verdict
}
fix_auditlog() {
	local d
	d=$ROOT$(_audit_log_dir)
	case $1 in
	dirmode) perm_fix 0750 - - "$d" ;;
	mode) perm_fix 0640 - - "$d"/* ;;
	owner) perm_fix 0777 root - "$d"/* ;;
	group)
		perm_fix 0777 - root "$d"/*
		set_kv "$ROOT$_AUDITD_CONF" log_group root " = "
		defer hook_reload_auditd
		;;
	esac
}
control 6.2.4.1 auditlog dirmode
control 6.2.4.2 auditlog mode
control 6.2.4.3 auditlog owner
control 6.2.4.4 auditlog group
_AUDIT_CONF_GLOBS='/etc/audit/*.conf /etc/audit/*.rules /etc/audit/rules.d/*.rules /etc/audit/plugins.d/*.conf'
control 6.2.4.5 perm "$_AUDIT_CONF_GLOBS" 0640 - -
control 6.2.4.6 perm "$_AUDIT_CONF_GLOBS" 0777 root -
control 6.2.4.7 perm "$_AUDIT_CONF_GLOBS" 0777 - root
_AUDIT_TOOLS='/sbin/auditctl /sbin/aureport /sbin/ausearch /sbin/autrace /sbin/auditd /sbin/augenrules'
control 6.2.4.8 perm "$_AUDIT_TOOLS" 0755 - -
control 6.2.4.9 perm "$_AUDIT_TOOLS" 0777 root -
control 6.2.4.10 perm "$_AUDIT_TOOLS" 0777 - root

# ==================================================== 6.3 integrity (AIDE)
audit_aide_installed() { audit_pkg_installed aide aide-common; }
fix_aide_installed() {
	fix_pkg_installed aide aide-common || return 1
	if [[ ! -f $ROOT/var/lib/aide/aide.db ]]; then
		xrun aideinit -y -f || return 1
	fi
}
control -t 3600 6.3.1 aide_installed
control 6.3.2 svc_enabled_active dailyaidecheck.timer

_AIDE_TOOL_ATTRS='p+i+n+u+g+s+b+acl+xattrs+sha512'
audit_aide_audit_tools() {
	pkg_installed aide || {
		bad "aide not installed"
		verdict
		return
	}
	local t conf
	conf=$(cat "$ROOT/etc/aide/aide.conf" "$ROOT"/etc/aide/aide.conf.d/* 2>/dev/null)
	for t in auditctl auditd ausearch aureport autrace augenrules; do
		local line
		line=$(grep -E "^[[:space:]]*/(usr/)?sbin/${t}[[:space:]]" <<<"$conf" | tail -1)
		[[ -n $line ]] || {
			bad "AIDE does not monitor $t"
			continue
		}
		local a
		for a in p i n u g s b acl xattrs sha512; do
			[[ "+${line##*[[:space:]]}+" == *"+$a+"* ]] || bad "AIDE rule for $t lacks '$a'"
		done
	done
	verdict
}
fix_aide_audit_tools() {
	local t
	{
		echo "# Managed by cis-harden (CIS 6.3.3): protect audit tools"
		for t in auditctl auditd ausearch aureport autrace augenrules; do echo "/usr/sbin/$t $_AIDE_TOOL_ATTRS"; done
	} | write_file "$ROOT/etc/aide/aide.conf.d/99_cis_audit_tools" 0644
}
control 6.3.3 aide_audit_tools
