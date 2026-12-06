# shellcheck shell=bash
# CIS Ubuntu 24.04 v2.0.0 - Section 5: Access Control

# ====================================================== 5.1 SSH server
control 5.1.1 perm '/etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf' 0600 root root
control 5.1.2 perm '/etc/ssh/ssh_host_*_key' 0600 root root
control 5.1.3 perm '/etc/ssh/ssh_host_*_key.pub' 0644 root root

# Lockout guard: access lists are only written when the site defined them.
audit_sshd_access() {
	sshd_present || return $R_NA
	local k any=0
	for k in allowusers allowgroups denyusers denygroups; do
		[[ -n $(sshd_T_get $k) ]] && any=1
	done
	((any)) || bad "none of AllowUsers/AllowGroups/DenyUsers/DenyGroups is configured"
	verdict
}
fix_sshd_access() {
	if [[ -z ${CIS_SSH_ALLOW_GROUPS:-}${CIS_SSH_ALLOW_USERS:-} ]]; then
		say "set CIS_SSH_ALLOW_GROUPS or CIS_SSH_ALLOW_USERS (refusing to guess - would lock users out)"
		return $R_REVIEW
	fi
	[[ -n ${CIS_SSH_ALLOW_GROUPS:-} ]] && _sshd_set AllowGroups "$CIS_SSH_ALLOW_GROUPS"
	[[ -n ${CIS_SSH_ALLOW_USERS:-} ]] && _sshd_set AllowUsers "$CIS_SSH_ALLOW_USERS"
	_sshd_validate
}
control 5.1.4 sshd_access
control 5.1.5 sshd_opt Banner 're:/\S+' /etc/issue.net
control 5.1.6 sshd_algos Ciphers "$CIS_SSH_WEAK_CIPHERS"
control 5.1.7 sshd_opt ClientAliveInterval ge:1 "$CIS_SSH_CLIENT_ALIVE_INTERVAL" ClientAliveCountMax ge:1 "$CIS_SSH_CLIENT_ALIVE_COUNT_MAX"
control 5.1.8 sshd_opt DisableForwarding eq:yes yes
control 5.1.9 sshd_opt GSSAPIAuthentication eq:no no
control 5.1.10 sshd_opt HostbasedAuthentication eq:no no
control 5.1.11 sshd_opt IgnoreRhosts eq:yes yes
control 5.1.12 sshd_algos KexAlgorithms "$CIS_SSH_WEAK_KEX"
control 5.1.13 sshd_opt LoginGraceTime range:1:60 60
control 5.1.14 sshd_opt LogLevel 're:VERBOSE|INFO' VERBOSE
control 5.1.15 sshd_algos MACs "$CIS_SSH_WEAK_MACS"
control 5.1.16 sshd_opt MaxAuthTries range:1:4 4
control 5.1.17 sshd_opt MaxStartups startups:10:30:60 10:30:60
control 5.1.18 sshd_opt MaxSessions range:1:10 10
control 5.1.19 sshd_opt PermitEmptyPasswords eq:no no
control 5.1.20 sshd_opt PermitRootLogin eq:no no
control 5.1.21 sshd_opt PermitUserEnvironment eq:no no
control 5.1.22 sshd_opt UsePAM eq:yes yes

_sshd_version() { sshd -V 2>&1 | grep -Poi 'openssh_\K\d+\.\d+' | head -1; }
audit_sshd_pq_kex() {
	sshd_present || return $R_NA
	local kex v
	kex=",$(sshd_T_get kexalgorithms),"
	[[ $kex == *",sntrup761x25519-sha512"* ]] || bad "sntrup761x25519-sha512 post-quantum KEX not enabled"
	v=$(_sshd_version)
	if [[ -n $v ]] && awk -v v="$v" 'BEGIN{exit !(v+0 >= 9.9)}'; then
		[[ $kex == *",mlkem768x25519-sha256,"* ]] || bad "mlkem768x25519-sha256 post-quantum KEX not enabled (OpenSSH $v)"
	fi
	verdict
}
# Restoring the default list minus weak algorithms re-enables the PQ KEX.
fix_sshd_pq_kex() { fix_sshd_algos KexAlgorithms "$CIS_SSH_WEAK_KEX"; }
control 5.1.23 sshd_pq_kex

audit_sshd_listen() {
	sshd_present || return $R_NA
	local l
	l=$(sshd_T_get listenaddress)
	[[ -n $l && ! $l =~ ^(0\.0\.0\.0|\[::\]|::)(:[0-9]+)?$ ]] || bad "sshd listens on all interfaces ($(sshd_T_get listenaddress | paste -sd' '))"
	verdict
}
fix_sshd_listen() {
	[[ -n ${CIS_SSH_LISTEN_ADDRESS:-} ]] || {
		say "set CIS_SSH_LISTEN_ADDRESS to the management interface address"
		return $R_REVIEW
	}
	_sshd_set ListenAddress "$CIS_SSH_LISTEN_ADDRESS"
	_sshd_validate
}
control -d 5.1.24 sshd_listen

# ============================================== 5.2 privilege escalation
control 5.2.1 pkg_installed 'sudo|sudo-ldap'
control 5.2.2 sudo_default 'use_pty\b' 'Defaults use_pty' use_pty
control 5.2.3 sudo_default 'logfile[[:space:]]*=' "Defaults logfile=\"$CIS_SUDO_LOGFILE\""

# sudo_tag TAG : no sudoers rule may carry TAG (NOPASSWD, !authenticate)
audit_sudo_tag() {
	pkg_installed 'sudo|sudo-ldap' || return $R_NA
	local hits
	hits=$(_sudoers_files | xargs -r grep -EHn "^[^#].*$1" 2>/dev/null)
	[[ -z $hits ]] || bad "sudoers entries with $1: $(_unroot <<<"$hits" | head -5 | paste -sd';')"
	verdict
}
fix_sudo_tag() {
	local f
	while read -r f; do
		grep -Eq "^[^#].*$1" "$f" && { sudoers_edit "$f" "s/^([^#].*$1.*)$/# \1  # disabled by cis-harden/" || return 1; }
	done < <(_sudoers_files)
	return 0
}
control -d 5.2.4 sudo_tag NOPASSWD # cloud images grant NOPASSWD to the default user
control 5.2.5 sudo_tag '!authenticate'

audit_sudo_timeout() {
	pkg_installed 'sudo|sudo-ldap' || return $R_NA
	local v
	v=$(_sudoers_files | xargs -r grep -ohP 'timestamp_timeout=\K-?[0-9]+' 2>/dev/null)
	if [[ -z $v ]]; then
		v=$(sudo -V 2>/dev/null | awk -F': ' '/Authentication timestamp timeout/{print int($2)}')
	fi
	local x
	for x in ${v:-15}; do
		((x >= 0 && x <= 15)) || bad "sudo timestamp_timeout is $x (must be 0..15 minutes)"
	done
	verdict
}
fix_sudo_timeout() {
	local f
	while read -r f; do
		[[ $f == "$ROOT$SUDO_DROPIN" ]] && continue
		grep -q 'timestamp_timeout=' "$f" && { sudoers_edit "$f" 's/,?[[:space:]]*timestamp_timeout=-?[0-9]+//' || return 1; }
	done < <(_sudoers_files)
	sudoers_dropin_add "Defaults timestamp_timeout=$CIS_SUDO_TIMEOUT"
}
control 5.2.6 sudo_timeout

_su_wheel_group() { grep -Po '^\h*auth\h+(required|requisite)\h+pam_wheel\.so\h+.*\buse_uid\b.*' "$ROOT/etc/pam.d/su" 2>/dev/null | grep -Po '\bgroup=\K\S+' | head -1; }
audit_su_restricted() {
	local g members
	g=$(_su_wheel_group)
	if [[ -z $g ]]; then
		bad "/etc/pam.d/su lacks 'auth required pam_wheel.so use_uid group=<group>'"
	else
		members=$(awk -F: -v g="$g" '$1==g{print $4}' "$ROOT/etc/group")
		[[ -z $members ]] || bad "su group $g has members: $members"
	fi
	verdict
}
fix_su_restricted() {
	local g=$CIS_SU_GROUP f=$ROOT/etc/pam.d/su
	grep -q "^$g:" "$ROOT/etc/group" || run_mod "/etc/group /etc/gshadow" groupadd "$g" || return 1
	[[ -n $(_su_wheel_group) ]] && return 0
	awk -v L="auth       required   pam_wheel.so use_uid group=$g" '
		!done && /^[[:space:]]*#[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_wheel\.so/ { print; print L; done=1; next }
		!done && /^@include[[:space:]]+common-auth/ { print L; done=1 }
		{ print }
		END { if (!done) print L }' "$f" | write_file "$f" 0644
}
control 5.2.7 su_restricted

# ======================================================= 5.3 PAM
_apt_upgradable() { apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | awk '/^Inst /{print $2}'; }
audit_pkg_latest() {
	pkg_installed "$1" || bad "$1 is not installed"
	cache apt_upgradable _apt_upgradable | grep -qxF "$1" && bad "$1 has a pending upgrade"
	verdict
}
fix_pkg_latest() { xrun env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$1"; }
control 5.3.1.1 pkg_latest libpam-runtime
control 5.3.1.2 pkg_latest libpam-modules
control 5.3.1.3 pkg_latest libpam-pwquality
control 5.3.1.4 pkg_latest cracklib-runtime

control 5.3.2.1 pam_profile pam_unix unix
control 5.3.2.2 pam_profile pam_faillock faillock,faillock_notify
control 5.3.2.3 pam_profile pam_pwquality pwquality
control 5.3.2.4 pam_profile pam_pwhistory pwhistory

_FAILLOCK=(pam_faillock common-auth /etc/security/faillock.conf "")
control 5.3.3.1.1 pam_opt "${_FAILLOCK[@]}" deny "range:1:$CIS_FAILLOCK_DENY" "$CIS_FAILLOCK_DENY"
control 5.3.3.1.2 pam_opt "${_FAILLOCK[@]}" unlock_time 're:0|9[0-9]{2}|[1-9][0-9]{3,}' "$CIS_FAILLOCK_UNLOCK_TIME"
control 5.3.3.1.3 conf_kv /etc/security/faillock.conf " = " even_deny_root flag @flag root_unlock_time '?ge:60' 60

_PWQ=(pam_pwquality common-password /etc/security/pwquality.conf.d/50-cis-hardening.conf "/etc/security/pwquality.conf.d/*.conf /etc/security/pwquality.conf")
control 5.3.3.2.1 pam_opt "${_PWQ[@]}" difok ge:2 "$CIS_PWQ_DIFOK"
control 5.3.3.2.2 pam_opt "${_PWQ[@]}" minlen ge:14 "$CIS_PWQ_MINLEN"

_pwq_complexity() {
	local k v
	for k in minclass dcredit ucredit lcredit ocredit; do
		v=$(cat "$ROOT"/etc/security/pwquality.conf.d/*.conf "$ROOT/etc/security/pwquality.conf" 2>/dev/null | awk -v K="$k" '$0 !~ /^#/ && $1==K {sub(/.*=[ \t]*/,""); v=$0} END{print v}')
		echo "$k=${v:-unset}"
	done
}
control 5.3.3.2.3 review "Verify password complexity (minclass / *credit) matches site policy:" _pwq_complexity
control 5.3.3.2.4 pam_opt "${_PWQ[@]}" maxrepeat range:1:3 "$CIS_PWQ_MAXREPEAT"
control 5.3.3.2.5 pam_opt "${_PWQ[@]}" maxsequence range:1:3 "$CIS_PWQ_MAXSEQUENCE"
control 5.3.3.2.6 pam_opt "${_PWQ[@]}" dictcheck '?ne:0' -
control 5.3.3.2.7 pam_opt "${_PWQ[@]}" enforcing '?ne:0' -
control 5.3.3.2.8 pam_opt "${_PWQ[@]}" enforce_for_root flag @flag

control 5.3.3.3.1 pam_args pam_pwhistory common-password Password "remember=ge:24=$CIS_PWHISTORY_REMEMBER"
control 5.3.3.3.2 pam_args pam_pwhistory common-password Password enforce_for_root
control 5.3.3.3.3 pam_args pam_pwhistory common-password Password use_authtok

_PAM_ALL="common-auth common-account common-password common-session common-session-noninteractive"
control 5.3.3.4.1 pam_args pam_unix "$_PAM_ALL" '*' '!nullok'
control 5.3.3.4.2 pam_args pam_unix "$_PAM_ALL" '*' '!remember'
control 5.3.3.4.3 pam_args pam_unix common-password 'Password Password-Initial' 'yescrypt|sha512'
control 5.3.3.4.4 pam_args pam_unix common-password Password use_authtok
unset _PAM_ALL

# ============================================== 5.4 user accounts & env
# shadow_age KEY CHECK VALUE SHADOW_FIELD CHAGE_FLAG
#   login.defs default + every user that has a password hash.
_shadow_offenders() { # field check
	local u v
	while IFS=: read -r u v; do
		vcheck "$v" "$2" || echo "$u:$v"
	done < <(awk -F: -v f="$1" '$2 ~ /^\$.+\$/ {print $1 ":" $f}' "$ROOT/etc/shadow" 2>/dev/null)
}
audit_shadow_age() {
	local k=$1 c=$2 field=$4 o
	audit_conf_kv /etc/login.defs " " "$k" "$c" "$3" || true
	while read -r o; do
		[[ -n $o ]] && bad "user ${o%%:*} has $k ${o#*:} (expected $(vdesc "$c"))"
	done < <(_shadow_offenders "$field" "$c")
	verdict
}
fix_shadow_age() {
	local k=$1 c=$2 v=$3 field=$4 flag=$5 o
	fix_conf_kv /etc/login.defs " " "$k" "$c" "$v"
	while read -r o; do
		[[ -n $o ]] && { run_mod /etc/shadow chage "$flag" "$v" "${o%%:*}" || return 1; }
	done < <(_shadow_offenders "$field" "$c")
	return 0
}
control 5.4.1.1 shadow_age PASS_MAX_DAYS "range:1:$CIS_PASS_MAX_DAYS" "$CIS_PASS_MAX_DAYS" 5 --maxdays
control 5.4.1.2 shadow_age PASS_MIN_DAYS ge:1 "$CIS_PASS_MIN_DAYS" 4 --mindays
control 5.4.1.3 shadow_age PASS_WARN_AGE ge:7 "$CIS_PASS_WARN_AGE" 6 --warndays
control 5.4.1.4 conf_kv /etc/login.defs " " ENCRYPT_METHOD 're:SHA512|YESCRYPT' YESCRYPT

audit_inactive() {
	local d
	d=$(kv_get "$ROOT/etc/default/useradd" INACTIVE) || d=""
	vcheck "$d" "range:0:$CIS_PASS_INACTIVE" || bad "useradd default INACTIVE is '${d:-unset}' (expected 0..$CIS_PASS_INACTIVE)"
	while read -r o; do
		[[ -n $o ]] && bad "user ${o%%:*} has INACTIVE ${o#*:}"
	done < <(_shadow_offenders 7 "?range:0:$CIS_PASS_INACTIVE")
	verdict
}
fix_inactive() {
	set_kv "$ROOT/etc/default/useradd" INACTIVE "$CIS_PASS_INACTIVE" "="
	while read -r o; do
		[[ -n $o ]] && { run_mod /etc/shadow chage --inactive "$CIS_PASS_INACTIVE" "${o%%:*}" || return 1; }
	done < <(_shadow_offenders 7 "?range:0:$CIS_PASS_INACTIVE")
	return 0
}
control 5.4.1.5 inactive

audit_pw_change_past() {
	local u
	u=$(awk -F: -v t="$(($(date +%s) / 86400))" '$3 ~ /^[0-9]+$/ && $3 > t {print $1}' "$ROOT/etc/shadow")
	[[ -z $u ]] || bad "last password change is in the future for: $(paste -sd' ' <<<"$u") - investigate"
	verdict
}
control 5.4.1.6 pw_change_past

# awk_none FILE AWK_PROGRAM MESSAGE : PASS when the program prints nothing
audit_awk_none() {
	local out
	out=$(awk -F: "$2" "$ROOT$1")
	[[ -z $out ]] || bad "$3: $(paste -sd' ' <<<"$out")"
	verdict
}
control 5.4.2.1 awk_none /etc/passwd '$3==0 && $1!="root"{print $1}' "accounts other than root with UID 0"
control 5.4.2.2 awk_none /etc/passwd '$4=="0" && $1 !~ /^(root|sync|shutdown|halt|operator)$/{print $1}' "accounts other than root with GID 0"
control 5.4.2.3 awk_none /etc/group '$3=="0" && $1!="root"{print $1}' "groups other than root with GID 0"

audit_root_access() {
	local st
	st=$(awk -F: '$1=="root"{ if ($2 ~ /^[!*]/) print "L"; else if ($2=="") print "NP"; else print "P" }' "$ROOT/etc/shadow")
	[[ $st == P || $st == L ]] || bad "root account has no password and is not locked ($st)"
	verdict
}
fix_root_access() { run_mod /etc/shadow usermod -L root; }
control 5.4.2.4 root_access

audit_root_path() {
	local p d
	p=$(sudo -Hiu root env 2>/dev/null | awk -F= '$1=="PATH"{print $2}')
	p=${p:-$PATH}
	[[ $p == *::* ]] && bad "root PATH contains an empty directory (::)"
	[[ $p == *: ]] && bad "root PATH has a trailing ':'"
	local -a dirs
	IFS=: read -ra dirs <<<"$p"
	for d in "${dirs[@]}"; do
		[[ $d == . ]] && bad "root PATH contains '.'"
		[[ -z $d || $d == . ]] && continue
		if [[ ! -d $ROOT$d ]]; then
			bad "root PATH entry $d is not a directory"
			continue
		fi
		perm_check 0755 root - "$ROOT$d"
	done
	verdict
}
control 5.4.2.5 root_path

_permissive_umask_re='^[[:space:]]*umask[[:space:]]+([0-7]{3,4}|u=)'
_umask_too_open() { # value -> true if less restrictive than 027
	local v=$1
	[[ $v =~ ^[0-7]+$ ]] || return 0
	(((8#$v & 8#027) != 8#027))
}
_umask_offenders() { # files...
	local f l v
	for f in "$@"; do
		[[ -f $f ]] || continue
		while read -r l; do
			v=$(awk '{print $2}' <<<"$l")
			_umask_too_open "$v" && echo "${f#"$ROOT"}: $l"
		done < <(grep -E "$_permissive_umask_re" "$f")
	done
}
_comment_umask() { # file
	local f=$1 l v out
	out=$(while IFS= read -r l; do
		if [[ $l =~ $_permissive_umask_re ]]; then
			v=$(awk '{print $2}' <<<"$l")
			_umask_too_open "$v" && {
				echo "# $l  # disabled by cis-harden"
				continue
			}
		fi
		printf '%s\n' "$l"
	done <"$f")
	printf '%s\n' "$out" | write_file "$f" "$(_mode_of "$f" 0644)"
}
audit_root_umask() {
	local o
	o=$(_umask_offenders "$ROOT/root/.profile" "$ROOT/root/.bashrc")
	[[ -z $o ]] || bad "permissive root umask: $o"
	verdict
}
fix_root_umask() {
	local f
	for f in "$ROOT/root/.profile" "$ROOT/root/.bashrc"; do [[ -f $f ]] && _comment_umask "$f"; done
	return 0
}
control 5.4.2.6 root_umask

_system_accounts_with_shell() {
	local re umin
	re=$(valid_shells_re)
	umin=$(uid_min)
	awk -F: -v re="$re" -v m="$umin" '$1 !~ /^(root|halt|sync|shutdown|nfsnobody)$/ && ($3 < m || $3 == 65534) && $7 ~ re {print $1}' "$ROOT/etc/passwd"
}
audit_sys_shell() {
	local u
	u=$(_system_accounts_with_shell)
	[[ -z $u ]] || bad "system accounts with a login shell: $(paste -sd' ' <<<"$u")"
	verdict
}
fix_sys_shell() {
	local u
	for u in $(_system_accounts_with_shell); do run_mod /etc/passwd usermod -s "$(command -v nologin || echo /usr/sbin/nologin)" "$u" || return 1; done
	return 0
}
control 5.4.2.7 sys_shell

_unlocked_nologin_accounts() {
	local re
	re=$(valid_shells_re)
	awk -F: -v re="$re" 'NR==FNR { if ($1!="root" && $7 !~ re) nologin[$1]=1; next } ($1 in nologin) && $2 !~ /^[!*]/ {print $1}' \
		"$ROOT/etc/passwd" "$ROOT/etc/shadow"
}
audit_nologin_locked() {
	local u
	u=$(_unlocked_nologin_accounts)
	[[ -z $u ]] || bad "accounts without a login shell that are not locked: $(paste -sd' ' <<<"$u")"
	verdict
}
fix_nologin_locked() {
	local u
	for u in $(_unlocked_nologin_accounts); do run_mod /etc/shadow usermod -L "$u" || return 1; done
	return 0
}
control 5.4.2.8 nologin_locked

audit_shells_nologin() {
	grep -Eq '^[[:space:]]*[^#]*/nologin\b' "$ROOT/etc/shells" && bad "/etc/shells lists nologin"
	verdict
}
fix_shells_nologin() {
	sed -E 's|^([[:space:]]*[^#]*/nologin\b.*)$|# \1|' "$ROOT/etc/shells" | write_file "$ROOT/etc/shells" 0644
}
control 5.4.3.1 shells_nologin

_shell_init_files() { _expand /etc/profile '/etc/profile.d/*.sh' /etc/bash.bashrc /etc/bashrc; }
audit_tmout() {
	local -a f
	mapfile -t f < <(_shell_init_files)
	local vals
	vals=$(grep -Ehs '^[^#]*\bTMOUT=[0-9]+' "${f[@]}" | grep -o 'TMOUT=[0-9]*' | cut -d= -f2)
	[[ -n $vals ]] || bad "TMOUT is not configured"
	local v
	for v in $vals; do ((v > 0 && v <= CIS_TMOUT)) || bad "TMOUT=$v (must be 1..$CIS_TMOUT)"; done
	grep -Ehsq '^[^#]*(\breadonly[[:space:]]+TMOUT\b|typeset[[:space:]]+-xr[[:space:]]+TMOUT=)' "${f[@]}" || bad "TMOUT is not readonly"
	grep -Ehsq '^[^#]*(\bexport\b([^#]+)?\bTMOUT\b|typeset[[:space:]]+-xr[[:space:]]+TMOUT=)' "${f[@]}" || bad "TMOUT is not exported"
	verdict
}
fix_tmout() {
	local f
	for f in $(_shell_init_files); do
		[[ $f == */60-cis-tmout.sh ]] && continue
		grep -Eq '^[^#]*\bTMOUT=' "$f" && sed -E 's/^([^#]*\bTMOUT=.*)$/# \1  # superseded by cis-harden/' "$f" | write_file "$f" "$(_mode_of "$f" 0644)"
	done
	cat <<EOF | write_file "$ROOT/etc/profile.d/60-cis-tmout.sh" 0644
# Managed by cis-harden (CIS 5.4.3.2): idle shell timeout
if ! readonly -p 2>/dev/null | grep -q ' TMOUT='; then
  TMOUT=$CIS_TMOUT
  readonly TMOUT
  export TMOUT
fi
EOF
}
control 5.4.3.2 tmout

audit_default_umask() {
	local v o
	v=$(kv_get "$ROOT/etc/login.defs" UMASK) || v=""
	[[ -n $v ]] && ! _umask_too_open "$v" || bad "login.defs UMASK is '${v:-unset}' (027 or stricter required)"
	grep -Ehs '^[[:space:]]*umask[[:space:]]+[0-7]+' "$ROOT"/etc/profile.d/*.sh | awk '{print $2}' | while read -r v; do _umask_too_open "$v" || echo ok; done | grep -q ok ||
		bad "no umask 027 (or stricter) set in /etc/profile.d/*.sh"
	local -a init
	mapfile -t init < <(_shell_init_files)
	o=$(_umask_offenders "${init[@]}")
	[[ -z $o ]] || bad "permissive umask: $(paste -sd';' <<<"$o")"
	verdict
}
fix_default_umask() {
	local f
	for f in $(_shell_init_files); do
		[[ -n $(_umask_offenders "$f") ]] && _comment_umask "$f"
	done
	printf '%s\n' '# Managed by cis-harden (CIS 5.4.3.3)' "umask $CIS_UMASK" | write_file "$ROOT/etc/profile.d/60-cis-umask.sh" 0644
	set_kv "$ROOT/etc/login.defs" UMASK "$CIS_UMASK" " "
}
control 5.4.3.3 default_umask
