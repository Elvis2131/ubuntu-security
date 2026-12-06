# shellcheck shell=bash
# -----------------------------------------------------------------------------
# primitives.sh - reusable audit_X / fix_X pairs. A control is registered as
#   control ID X ARGS...   (see controls/*.sh)
# so each check is written once and parameterised by the benchmark data.
# All paths given to primitives are host paths; $ROOT is prefixed here.
# -----------------------------------------------------------------------------

# =============================================================== packages ====
# pkg_installed_all "pkg|alt" ...
audit_pkg_installed() {
	local p
	for p in "$@"; do pkg_installed "$p" || bad "package ${p//|/ or } is not installed"; done
	verdict
}
fix_pkg_installed() {
	local p
	local -a missing=()
	for p in "$@"; do pkg_installed "$p" || missing+=("${p%%|*}"); done
	((${#missing[@]})) || return 0
	xrun env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${missing[@]}" || return 1
	action_log "packages installed: ${missing[*]} (undo: apt-get purge ${missing[*]})"
}

audit_pkg_absent() {
	local p
	for p in "$@"; do pkg_installed "$p" && bad "package $p is installed"; done
	verdict
}
fix_pkg_absent() {
	local p
	local -a rm=()
	for p in "$@"; do pkg_installed "$p" && rm+=("$p"); done
	((${#rm[@]})) || return 0
	xrun env DEBIAN_FRONTEND=noninteractive apt-get purge -y "${rm[@]}" || return 1
	action_log "packages purged: ${rm[*]} (undo: apt-get install ${rm[*]})"
}

# ======================================================== services / units ===
# svc_not_in_use "pkg1 pkg2" "unit1 unit2"
#   PASS if no package installed, or every unit is neither enabled nor active.
audit_svc_not_in_use() {
	local pkgs=$1 units=$2 p u any=0
	for p in $pkgs; do pkg_installed "$p" && any=1; done
	if ((!any)); then
		say "none of [$pkgs] installed"
		return $R_PASS
	fi
	for u in $units; do
		unit_enabled "$u" && bad "$u is enabled"
		unit_active "$u" && bad "$u is active"
	done
	verdict
}
# Default: stop + mask (reversible). CIS_PURGE_SERVICES=yes purges packages.
fix_svc_not_in_use() {
	local pkgs=$1 units=$2 p u
	if [[ ${CIS_PURGE_SERVICES:-no} == yes ]]; then
		local -a rm=()
		for p in $pkgs; do pkg_installed "$p" && rm+=("$p"); done
		((${#rm[@]})) && { xrun env DEBIAN_FRONTEND=noninteractive apt-get purge -y "${rm[@]}" || return 1; }
		action_log "packages purged: ${rm[*]} (undo: apt-get install ${rm[*]})"
		return 0
	fi
	for u in $units; do
		unit_exists "$u" || continue
		xrun systemctl stop "$u"
		xrun systemctl mask "$u" || return 1
		action_log "unit masked: $u (undo: systemctl unmask $u)"
	done
}

# svc_enabled_active UNIT [IF_PKG]   (IF_PKG not installed => not applicable)
audit_svc_enabled_active() {
	local u=$1 p=${2:-}
	if [[ -n $p ]] && ! pkg_installed "$p"; then
		say "$p not installed"
		return $R_NA
	fi
	[[ $(unit_file_state "$u") =~ ^(enabled|enabled-runtime|static|alias|indirect)$ ]] || bad "$u is not enabled ($(unit_file_state "$u"))"
	unit_active "$u" || bad "$u is not active"
	verdict
}
fix_svc_enabled_active() {
	local u=$1
	xrun systemctl unmask "$u"
	[[ $(unit_file_state "$u") == static ]] || xrun systemctl enable "$u" || return 1
	xrun systemctl start "$u" || return 1
	action_log "unit enabled/started: $u (undo: systemctl disable --now $u)"
}

# ============================================================ kernel modules ==
_kmod_list() {
	find "$ROOT/lib/modules" "$ROOT/usr/lib/modules" -name '*.ko*' 2>/dev/null |
		sed 's#.*/##; s/\.ko.*$//; s/-/_/g' | sort -u
}
_kmod_available() { cache kmods _kmod_list | grep -qxF -- "${1//-/_}"; }
_kmod_cfg() { modprobe --showconfig 2>/dev/null | grep -E '^(install|blacklist) '; }

# kmod NAME TYPE
audit_kmod() {
	local name=$1 mod=${1//-/_}
	if ! _kmod_available "$name"; then
		say "$name module is not available on this system"
		return $R_PASS
	fi
	grep -q "^$mod " "$ROOT/proc/modules" 2>/dev/null && bad "$name is loaded"
	local cfg
	cfg=$(cache modprobe_cfg _kmod_cfg)
	grep -Eq "^blacklist ($name|$mod)$" <<<"$cfg" || bad "$name is not blacklisted"
	grep -Eq "^install ($name|$mod) (/usr)?/bin/(false|true)( |$)" <<<"$cfg" || bad "$name is loadable (no 'install $name /bin/false')"
	verdict
}
fix_kmod() {
	local name=$1 mod=${1//-/_}
	printf '# Managed by cis-harden (CIS Ubuntu 24.04)\ninstall %s /bin/false\nblacklist %s\n' "$name" "$name" |
		write_file "$ROOT/etc/modprobe.d/60-cis-$name.conf" 0644
	if grep -q "^$mod " "$ROOT/proc/modules" 2>/dev/null; then
		xrun modprobe -r "$name" || say "could not unload $name (in use?) - takes effect after reboot"
	fi
}

# ===================================================================== sysctl ==
# Files consulted by systemd-sysctl, lowest priority first (later wins).
_sysctl_files() {
	local d f b
	local -A seen=()
	local -a out=()
	for d in /etc/sysctl.d /run/sysctl.d /usr/local/lib/sysctl.d /usr/lib/sysctl.d /lib/sysctl.d; do
		for f in "$ROOT$d"/*.conf; do
			[[ -e $f ]] || continue
			b=${f##*/}
			[[ -n ${seen[$b]:-} ]] && continue
			seen[$b]=1
			out+=("$b"$'\t'"$f")
		done
	done
	((${#out[@]})) && printf '%s\n' "${out[@]}" | sort -t$'\t' -k1,1 | cut -f2
	[[ -f $ROOT/etc/sysctl.conf ]] && echo "$ROOT/etc/sysctl.conf"
	# ufw re-applies its own sysctl file when enabled (IPT_SYSCTL).
	local ufw
	ufw=$(awk -F= '/^[[:space:]]*IPT_SYSCTL=/{print $2}' "$ROOT/etc/default/ufw" 2>/dev/null | tr -d '"')
	[[ -n $ufw && -f $ROOT$ufw ]] && echo "$ROOT$ufw"
	return 0
}

# Prints "value<TAB>file" of the effective persistent setting, if any.
sysctl_conf_value() {
	local key=$1 f
	while read -r f; do
		awk -v K="$key" -v F="$f" '
			/^[ \t]*[#;]/ { next }
			{ line=$0; sub(/^[ \t]*-/,"",line); split(line, kv, "="); k=kv[1]; gsub(/[ \t]/,"",k); gsub("/",".",k)
			  if (k==K) { v=substr(line, index(line,"=")+1); gsub(/^[ \t]+|[ \t]+$/,"",v); print v "\t" F } }' "$f"
	done < <(_sysctl_files) | tail -n1
}

sysctl_running() { cat "$ROOT/proc/sys/${1//.//}" 2>/dev/null; }

# sysctl KEY ACCEPT_ERE WANT
audit_sysctl() {
	local key=$1 re=$2 cur conf
	if [[ $key == net.ipv6.* ]] && ! ipv6_enabled; then
		say "IPv6 is disabled"
		return $R_PASS
	fi
	if ! cur=$(sysctl_running "$key"); then
		say "$key is not supported by the running kernel"
		return $R_NA
	fi
	cur=$(tr -s '\t ' ' ' <<<"$cur")
	[[ $cur =~ ^($re)$ ]] || bad "running value of $key is '$cur' (expected $re)"
	conf=$(sysctl_conf_value "$key")
	if [[ -z $conf ]]; then
		bad "$key is not set in any sysctl configuration file"
	elif [[ ! ${conf%%$'\t'*} =~ ^($re)$ ]]; then
		bad "$key is '${conf%%$'\t'*}' in ${conf#*$'\t'} (expected $re)"
	fi
	verdict
}
fix_sysctl() {
	local key=$1 re=$2 want=$3 f
	set_kv "$ROOT/etc/sysctl.d/60-cis-hardening.conf" "$key" "$want"
	# Neutralise conflicting later-loaded files (e.g. ufw's sysctl.conf).
	while read -r f; do
		[[ $f == "$ROOT/etc/sysctl.d/60-cis-hardening.conf" ]] && continue
		local v
		v=$(awk -v K="$key" '/^[ \t]*[#;]/{next} {split($0,kv,"="); k=kv[1]; gsub(/[ \t-]/,"",k); gsub("/",".",k); if (k==K){v=substr($0,index($0,"=")+1); gsub(/[ \t]/,"",v)}} END{print v}' "$f")
		[[ -n $v && ! $v =~ ^($re)$ ]] && set_kv "$f" "$key" "$want" "=" && say "updated conflicting $key in $f"
	done < <(_sysctl_files)
	[[ $(sysctl_running "$key") =~ ^($re)$ ]] && return 0
	xrun sysctl -q -w "$key=$want" || return 1
	case $key in
	net.ipv4.*) xrun sysctl -q -w net.ipv4.route.flush=1 ;;
	net.ipv6.*) xrun sysctl -q -w net.ipv6.route.flush=1 ;;
	esac
	return 0
}

# ============================================================== permissions ==
# Core checker shared by every file-permission control.
# perm_check MAXMODE OWNER_ERE GROUP_ERE FILE...   ('-' = don't check)
perm_check() {
	local max=$1 own=$2 grp=$3 f m u g
	shift 3
	for f in "$@"; do
		[[ -e $f ]] || continue
		read -r m u g < <(stat -Lc '%a %U %G' "$f")
		((8#$m & ~8#$max)) && bad "${f#"$ROOT"} is mode $m (max $max)"
		[[ $own != - && ! $u =~ ^($own)$ ]] && bad "${f#"$ROOT"} owner is $u (expected $own)"
		[[ $grp != - && ! $g =~ ^($grp)$ ]] && bad "${f#"$ROOT"} group is $g (expected $grp)"
	done
	return 0
}
# perm_fix MAXMODE OWNER_ERE GROUP_ERE FILE...  (first alternative is applied)
perm_fix() {
	local max=$1 own=$2 grp=$3 f u g
	shift 3
	for f in "$@"; do
		[[ -e $f ]] || continue
		read -r u g < <(stat -Lc '%U %G' "$f")
		local tu=- tg=-
		[[ $own != - && ! $u =~ ^($own)$ ]] && tu=${own%%|*}
		[[ $grp != - && ! $g =~ ^($grp)$ ]] && tg=${grp%%|*}
		set_perm "$f" "$max" "$tu" "$tg"
	done
}

_expand() { # glob patterns (host paths) -> existing ROOT-prefixed paths
	local p f
	shopt -s nullglob
	for p in "$@"; do
		for f in $ROOT$p; do [[ -e $f ]] && printf '%s\n' "$f"; done
	done
	shopt -u nullglob
}

# perm "GLOB [GLOB...]" MAXMODE OWNER_ERE GROUP_ERE    (no match => N/A)
audit_perm() {
	local -a files
	local -a globs
	read -ra globs <<<"$1"
	mapfile -t files < <(_expand "${globs[@]}")
	if ((${#files[@]} == 0)); then
		say "$1: not present"
		return $R_NA
	fi
	perm_check "$2" "$3" "$4" "${files[@]}"
	verdict
}
fix_perm() {
	local -a files globs
	read -ra globs <<<"$1"
	mapfile -t files < <(_expand "${globs[@]}")
	perm_fix "$2" "$3" "$4" "${files[@]}"
}

# ============================================================ config files ===
# conf_kv FILE SEP KEY CHECK VALUE [KEY CHECK VALUE ...]
#   VALUE '-' means "comment the key out" (for ?ne:X style checks).
audit_conf_kv() {
	local f=$ROOT$1 sep=$2 k c v cur
	shift 2
	while (($#)); do
		k=$1 c=$2
		shift 3
		if cur=$(kv_get "$f" "$k" 1); then
			[[ $c == flag || $c == \?flag ]] && cur=${cur:-present}
		else
			cur=""
		fi
		vcheck "$cur" "$c" || bad "${f#"$ROOT"}: $k is '${cur:-unset}' (expected $(vdesc "$c"))"
	done
	verdict
}
fix_conf_kv() {
	local f=$ROOT$1 sep=$2 k c v cur
	shift 2
	while (($#)); do
		k=$1 c=$2 v=$3
		shift 3
		cur=$(kv_get "$f" "$k" 1) || cur=""
		[[ $c == flag && -z $cur ]] && kv_get "$f" "$k" 1 >/dev/null && cur=present
		vcheck "$cur" "$c" && continue
		if [[ $v == - ]]; then unset_kv "$f" "$k" 1; else set_kv "$f" "$k" "$v" "$sep" 1; fi
	done
}

# systemd_conf UNIT_CONF SECTION KEY CHECK VALUE   e.g. journald.conf Journal Storage eq:persistent persistent
#   Effective value follows systemd precedence: main file, then drop-ins
#   (/usr/lib, /run, /etc .d dirs) in lexical order - last wins.
_systemd_conf_files() {
	local name=$1 d f b
	local -A seen=()
	local -a drops=()
	for d in /etc/systemd /run/systemd /usr/local/lib/systemd /usr/lib/systemd; do
		for f in "$ROOT$d/$name.d"/*.conf; do
			[[ -e $f ]] || continue
			b=${f##*/}
			[[ -n ${seen[$b]:-} ]] && continue
			seen[$b]=1
			drops+=("$b"$'\t'"$f")
		done
	done
	[[ -f $ROOT/etc/systemd/$name ]] && echo "$ROOT/etc/systemd/$name"
	((${#drops[@]})) && printf '%s\n' "${drops[@]}" | sort -t$'\t' -k1,1 | cut -f2
	return 0
}
systemd_conf_value() { # name section key -> "value<TAB>file"
	local f
	while read -r f; do
		awk -v S="$2" -v K="$3" -v F="$f" '
			/^[ \t]*\[/ { sec=$0; gsub(/[][ \t]/,"",sec); next }
			/^[ \t]*[#;]/ { next }
			sec==S { k=$0; sub(/=.*/,"",k); gsub(/[ \t]/,"",k); if (k==K) { v=substr($0,index($0,"=")+1); gsub(/^[ \t]+|[ \t]+$/,"",v); print v "\t" F } }' "$f"
	done < <(_systemd_conf_files "$1") | tail -n1
}
audit_systemd_conf() {
	local name=$1 sec=$2 k=$3 c=$4 cur
	cur=$(systemd_conf_value "$name" "$sec" "$k")
	vcheck "${cur%%$'\t'*}" "$c" || bad "$name [$sec] $k is '${cur%%$'\t'*}' (expected $(vdesc "$c"))${cur:+ in ${cur#*$'\t'}}"
	verdict
}
fix_systemd_conf() {
	local name=$1 sec=$2 k=$3 c=$4 v=$5 f
	ini_set "$ROOT/etc/systemd/$name.d/60-cis-hardening.conf" "$sec" "$k" "$v"
	# Later drop-ins would override ours: neutralise their value.
	while read -r f; do
		[[ $f == *"/60-cis-hardening.conf" ]] && continue
		local cur
		cur=$(awk -v S="$sec" -v K="$k" '/^[ \t]*\[/{s=$0; gsub(/[][ \t]/,"",s); next} /^[ \t]*[#;]/{next} s==S{x=$0; sub(/=.*/,"",x); gsub(/[ \t]/,"",x); if(x==K){v=substr($0,index($0,"=")+1)}} END{print v}' "$f")
		[[ -n $cur && $f > $ROOT/etc/systemd/$name.d/60-cis-hardening.conf ]] && ! vcheck "$cur" "$c" && unset_kv "$f" "$k"
	done < <(_systemd_conf_files "$name")
	case $name in
	journald.conf) defer hook_restart_journald ;;
	coredump.conf) : ;;
	timesyncd.conf) defer hook_restart_timesyncd ;;
	esac
}
hook_restart_journald() { systemctl restart systemd-journald; }
hook_restart_timesyncd() { systemctl reload-or-restart systemd-timesyncd; }

# ===================================================================== sshd ==
SSHD_DROPIN=/etc/ssh/sshd_config.d/00-cis-hardening.conf

_sshd_T() {
	[[ -d $ROOT/run/sshd ]] || mkdir -p "$ROOT/run/sshd" 2>/dev/null
	sshd -T 2>/dev/null
}
sshd_T_get() { cache sshd_T _sshd_T | awk -v k="${1,,}" '$1==k{ $1=""; sub(/^ /,""); print }'; }
sshd_present() { pkg_installed openssh-server; }

# Comment out KEY in sshd config files other than ours, outside Match blocks
# (first value wins in sshd, so stale values elsewhere would be confusing).
_sshd_neutralise() {
	local k=$1 f
	for f in "$ROOT/etc/ssh/sshd_config" "$ROOT"/etc/ssh/sshd_config.d/*.conf; do
		[[ -f $f && $f != "$ROOT$SSHD_DROPIN" ]] || continue
		grep -Eiq "^[[:space:]]*${k}[[:space:]]" "$f" || continue
		awk -v K="${k,,}" '
			/^[ \t]*[Mm]atch[ \t]/ { inmatch=1 }
			!inmatch { t=$0; sub(/^[ \t]+/,"",t); split(t,a,/[ \t]+/); if (tolower(a[1])==K) { print "# " $0 "  # superseded by cis-harden"; next } }
			{ print }' "$f" | write_file "$f" "$(_mode_of "$f" 0600)"
	done
}

# Validate the full sshd config; restore our drop-in if it is broken.
_sshd_validate() {
	dry && return 0
	if ! sshd -t 2>"$CIS_RUN_DIR/sshd-t.err"; then
		say "sshd -t rejected configuration: $(head -3 "$CIS_RUN_DIR/sshd-t.err")"
		return 1
	fi
	defer hook_reload_sshd
}
hook_reload_sshd() { systemctl reload-or-restart ssh.service 2>/dev/null || systemctl reload-or-restart sshd.service; }

_sshd_set() { # key value
	set_kv "$ROOT$SSHD_DROPIN" "$1" "$2" " " 1
	_sshd_neutralise "$1"
}

# sshd_opt KEY CHECK VALUE [KEY CHECK VALUE ...]
audit_sshd_opt() {
	sshd_present || {
		say "openssh-server not installed"
		return $R_NA
	}
	local k c cur
	while (($#)); do
		k=$1 c=$2
		shift 3
		cur=$(sshd_T_get "$k")
		vcheck "$cur" "$c" || bad "sshd $k is '${cur:-unset}' (expected $(vdesc "$c"))"
	done
	verdict
}
fix_sshd_opt() {
	local k c v
	while (($#)); do
		k=$1 c=$2 v=$3
		shift 3
		vcheck "$(sshd_T_get "$k")" "$c" || _sshd_set "$k" "$v"
	done
	_sshd_validate
}

# sshd_algos KEY "weak1,weak2,..."   (KEY: Ciphers | MACs | KexAlgorithms)
audit_sshd_algos() {
	sshd_present || {
		say "openssh-server not installed"
		return $R_NA
	}
	local k=$1 a cur
	local -a weak
	IFS=, read -ra weak <<<"$2"
	cur=",$(sshd_T_get "$k"),"
	for a in "${weak[@]}"; do
		[[ ${cur,,} == *",${a,,},"* ]] && bad "weak $k algorithm enabled: $a"
	done
	verdict
}
fix_sshd_algos() {
	_sshd_set "$1" "-$2"
	_sshd_validate
}

# ================================================================== sudoers ==
SUDO_DROPIN=/etc/sudoers.d/00-cis-hardening

_sudoers_files() { _expand /etc/sudoers '/etc/sudoers.d/*' | grep -Ev '(~|\.[^/]*)$'; }

# sudo_default REGEX LINE   e.g. 'use_pty' 'Defaults use_pty'
audit_sudo_default() {
	local re=$1 neg=${3:-}
	pkg_installed 'sudo|sudo-ldap' || {
		say "sudo not installed"
		return $R_NA
	}
	local -a files
	mapfile -t files < <(_sudoers_files)
	grep -Ehsi "^[[:space:]]*Defaults[[:space:]]+([^#]+,[[:space:]]*)?$re" "${files[@]}" >/dev/null ||
		bad "no 'Defaults $re' in sudoers"
	if [[ -n $neg ]]; then
		grep -Ehsi "^[[:space:]]*Defaults[[:space:]]+([^#]+,[[:space:]]*)?!$neg\b" "${files[@]}" && bad "'!$neg' is set"
	fi
	verdict
}
fix_sudo_default() {
	local line=$2 neg=${3:-} f
	sudoers_dropin_add "$line" || return 1
	if [[ -n $neg ]]; then
		while read -r f; do
			grep -Eqi "^[[:space:]]*Defaults.*!$neg\b" "$f" || continue
			sudoers_edit "$f" "s/^([[:space:]]*Defaults.*!$neg\b.*)$/# \1  # disabled by cis-harden/I" || return 1
		done < <(_sudoers_files)
	fi
}

# Add a line to our sudoers drop-in, validated with visudo before install.
sudoers_dropin_add() {
	local line=$1 f=$ROOT$SUDO_DROPIN tmp
	tmp=$(mktemp "$CIS_RUN_DIR/sudo.XXXXXX")
	{
		[[ -f $f ]] && grep -vxF -- "$line" "$f"
		[[ -f $f ]] || echo "# Managed by cis-harden (CIS Ubuntu 24.04)"
		echo "$line"
	} >"$tmp"
	if ! visudo -cqf "$tmp" >/dev/null 2>&1; then
		say "visudo rejected: $line"
		return 1
	fi
	write_file "$f" 0440 <"$tmp"
	rm -f "$tmp"
}
# Apply a sed expression to a sudoers file, validated with visudo first.
sudoers_edit() { # file sed-expr
	local f=$1 tmp
	tmp=$(mktemp "$CIS_RUN_DIR/sudo.XXXXXX")
	sed -E "$2" "$f" >"$tmp"
	visudo -cqf "$tmp" >/dev/null 2>&1 || {
		say "visudo rejected edit of $f"
		return 1
	}
	write_file "$f" "$(_mode_of "$f" 0440)" <"$tmp"
	rm -f "$tmp"
}

# ====================================================================== PAM ==
PAM_CONFIGS=/usr/share/pam-configs

# Templates for the pam-auth-update profiles the benchmark asks for (5.3.2.x).
_pam_profile_template() {
	case $1 in
	faillock) printf '%s\n' 'Name: Enable pam_faillock to deny access' 'Default: yes' 'Priority: 0' \
		'Auth-Type: Primary' 'Auth:' '	[default=die]	pam_faillock.so authfail' ;;
	faillock_notify) printf '%s\n' 'Name: Notify of failed login attempts and reset count upon success' \
		'Default: yes' 'Priority: 1024' 'Auth-Type: Primary' 'Auth:' '	requisite	pam_faillock.so preauth' \
		'Account-Type: Primary' 'Account:' '	required	pam_faillock.so' ;;
	pwhistory) printf '%s\n' 'Name: pwhistory password history checking' 'Default: yes' 'Priority: 1024' \
		'Password-Type: Primary' 'Password:' \
		"	requisite	pam_pwhistory.so remember=${CIS_PWHISTORY_REMEMBER:-24} enforce_for_root use_authtok" ;;
	*) return 1 ;;
	esac
}

# Run pam-auth-update with a safety net: if the resulting stack lost pam_unix
# the previous common-* files are restored and the fix fails.
pam_update() { # profile...
	local f
	dry && {
		changed "would run: pam-auth-update --enable $*"
		return 0
	}
	for f in "$ROOT"/etc/pam.d/common-{auth,account,password,session,session-noninteractive}; do
		[[ -e $f ]] && backup "$f"
	done
	xrun env DEBIAN_FRONTEND=noninteractive pam-auth-update --enable "$@" || return 1
	if ! grep -q pam_unix.so "$ROOT/etc/pam.d/common-auth" || ! grep -q pam_unix.so "$ROOT/etc/pam.d/common-password"; then
		say "PAM sanity check failed after pam-auth-update; restoring previous stack"
		for f in "$ROOT"/etc/pam.d/common-*; do
			[[ -f $CIS_BACKUP_DIR/files$f ]] && cp -a "$CIS_BACKUP_DIR/files$f" "$f"
		done
		return 1
	fi
}

pam_module_enabled() { grep -Pq "^\h*[^#\n\r]+\h+$1\.so\b" "$ROOT"/etc/pam.d/common-* 2>/dev/null; }

# pam_profile MODULE PROFILE[,PROFILE]
audit_pam_profile() {
	pam_module_enabled "$1" || bad "$1 is not enabled in /etc/pam.d/common-*"
	verdict
}
fix_pam_profile() {
	local p
	local -a profiles
	IFS=, read -ra profiles <<<"$2"
	for p in "${profiles[@]}"; do
		if [[ ! -f $ROOT$PAM_CONFIGS/$p ]]; then
			_pam_profile_template "$p" | write_file "$ROOT$PAM_CONFIGS/$p" 0644 ||
				{
					say "no profile $p and no template"
					return 1
				}
		fi
	done
	pam_update "${profiles[@]}"
}

# Arguments on the module line(s) in an /etc/pam.d file.
_pam_line_args() { # pamfile module -> one line of args per matching line
	grep -Ph "^\h*[a-z]+\h+(\[[^]]*\]|\S+)\h+$2\.so\b" "$ROOT/etc/pam.d/$1" 2>/dev/null |
		sed -E "s/.*$2\.so//"
}

# pam_args MODULE "PAMFILE..." SECTIONS SPEC...
#   SPEC:  word         arg must be present
#          !word        arg must be absent (also as word=...)
#          a|b          one of the args must be present (first is added)
#          key=CHECK=V  key=value arg must satisfy vcheck CHECK (V added)
#   SECTIONS: pam-auth-update profile sections edited by the fix, e.g. "Password"
audit_pam_args() {
	local mod=$1 pamfiles=$2 spec pf line
	shift 3
	for pf in $pamfiles; do
		[[ -f $ROOT/etc/pam.d/$pf ]] || continue
		while IFS= read -r line; do
			local -a a
			read -ra a <<<"$line"
			for spec in "$@"; do
				_pam_spec_ok "$spec" "${a[@]}" || bad "$pf: $mod.so line '${line# }' does not satisfy '$spec'"
			done
		done < <(_pam_line_args "$pf" "$mod")
	done
	[[ -n $(for pf in $pamfiles; do _pam_line_args "$pf" "$mod"; done) ]] || bad "$mod.so not present in $pamfiles"
	verdict
}
_pam_spec_ok() { # spec args...
	local spec=$1 x
	shift
	case $spec in
	!*)
		for x in "$@"; do [[ $x == "${spec#!}" || $x == "${spec#!}="* ]] && return 1; done
		return 0
		;;
	*=*=*)
		local k=${spec%%=*} rest=${spec#*=}
		local chk=${rest%=*}
		for x in "$@"; do [[ $x == "$k="* ]] && vcheck "${x#*=}" "$chk" && return 0; done
		return 1
		;;
	*)
		local -a alts
		IFS='|' read -ra alts <<<"$spec"
		for x in "$@"; do
			local al
			for al in "${alts[@]}"; do [[ $x == "$al" ]] && return 0; done
		done
		return 1
		;;
	esac
}
fix_pam_args() {
	local mod=$1 sections=$3 f
	shift 3
	local -a profiles=()
	for f in "$ROOT$PAM_CONFIGS"/*; do
		[[ -f $f ]] && grep -q "$mod\.so" "$f" || continue
		awk -v M="$mod.so" -v SECS="$sections" -v SPECS="$(printf '%s\n' "$@")" '
			BEGIN { n=split(SPECS, sp, "\n"); split(SECS, ss, " "); for (i in ss) okSec[ss[i] ":"]=1 }
			/^[A-Za-z-]+:/ { sec=$1 }
			index($0, M) && (SECS=="*" || okSec[sec]) {
				pre=substr($0, 1, index($0, M)+length(M)-1); rest=substr($0, index($0, M)+length(M))
				m=split(rest, a, /[ \t]+/); out=""
				for (i=1;i<=m;i++) if (a[i]!="") args[++c]=a[i]
				for (s=1;s<=n;s++) { spec=sp[s]; if (spec=="") continue
					if (substr(spec,1,1)=="!") { w=substr(spec,2); for (i=1;i<=c;i++) if (args[i]==w || index(args[i], w "=")==1) args[i]="" }
					else if (spec ~ /=.*=/) { k=substr(spec,1,index(spec,"=")-1); v=spec; sub(/.*=/,"",v); for (i=1;i<=c;i++) if (index(args[i], k "=")==1) args[i]=""; args[++c]=k "=" v }
					else { split(spec, al, "|"); f=0; for (i=1;i<=c;i++) for (j in al) if (args[i]==al[j]) f=1; if (!f) args[++c]=al[1] }
				}
				for (i=1;i<=c;i++) if (args[i]!="") out=out " " args[i]
				print pre out; delete args; c=0; next }
			{ print }' "$f" | write_file "$f" 0644
		profiles+=("${f##*/}")
	done
	((${#profiles[@]})) || {
		say "no pam-auth-update profile contains $mod.so"
		return 1
	}
	pam_update "${profiles[@]}"
}

# pam_opt MODULE PAMFILE TARGET_CONF "OTHER_CONF_GLOBS" KEY CHECK VALUE
#   Effective value = module argument if present, else the last value in the
#   config files (OTHER globs, low -> high precedence). Fix writes TARGET and
#   neutralises the key everywhere else (other conf files + module args).
audit_pam_opt() {
	local mod=$1 pf=$2 target=$3 others=$4 k=$5 c=$6 f cur="" found=0 x
	local -a globs files
	read -ra globs <<<"$others $target"
	mapfile -t files < <(_expand "${globs[@]}" | awk '!s[$0]++')
	for f in "${files[@]}"; do
		if x=$(kv_get "$f" "$k"); then
			cur=${x:-present}
			found=1
		fi
	done
	((found)) || cur=""
	vcheck "$cur" "$c" || bad "$k is '${cur:-unset}' in ${target} (expected $(vdesc "$c"))"
	local line
	while read -r line; do
		local -a a
		read -ra a <<<"$line"
		for x in "${a[@]}"; do
			if [[ $x == "$k="* ]] && ! vcheck "${x#*=}" "$c"; then bad "$pf: $mod.so argument $x violates ${c#\?}"; fi
		done
	done < <(_pam_line_args "$pf" "$mod")
	verdict
}
fix_pam_opt() {
	local mod=$1 pf=$2 target=$3 others=$4 k=$5 c=$6 v=$7 f
	local -a globs
	read -ra globs <<<"$others"
	while read -r f; do
		[[ $f == "$ROOT$target" ]] || unset_kv "$f" "$k"
	done < <(_expand "${globs[@]}")
	if [[ $v == - ]]; then unset_kv "$ROOT$target" "$k"; else set_kv "$ROOT$target" "$k" "$v"; fi
	if _pam_line_args "$pf" "$mod" | grep -Eq "(^|[[:space:]])$k(=|[[:space:]]|$)"; then
		fix_pam_args "$mod" "$pf" "*" "!$k"
	fi
}

# ================================================================== auditd ===
AUDIT_RULES_DIR=/etc/audit/rules.d

_audit_norm() { # normalise rule text for comparison
	sed -E 's/[[:space:]]+/ /g; s/^ //; s/ $//; s/-F key=/-k /; s/auid!=(-1|4294967295)/auid!=unset/g' |
		grep -E '^-[aweD]'
}
audit_rules_expand() { local u; u=$(uid_min); printf '%s\n' "$@" | sed "s/\${UID_MIN}/$u/g"; }

# audit_rules NAME RULE...    (on-disk rules in /etc/audit/rules.d)
audit_audit_rules() {
	local name=$1 r have
	shift
	have=$(cat "$ROOT$AUDIT_RULES_DIR"/*.rules 2>/dev/null | _audit_norm)
	while read -r r; do
		grep -qxF -- "$r" <<<"$have" || bad "missing audit rule: $r"
	done < <(audit_rules_expand "$@" | _audit_norm)
	verdict
}
fix_audit_rules() {
	local name=$1
	shift
	{
		echo "## Managed by cis-harden (CIS Ubuntu 24.04) - $name"
		audit_rules_expand "$@"
	} | write_file "$ROOT$AUDIT_RULES_DIR/50-cis-$name.rules" 0640
	defer hook_augenrules
}
# augenrules regenerates audit.rules (keeping audit.rules.prev): back both up.
hook_augenrules() { run_mod "/etc/audit/audit.rules /etc/audit/audit.rules.prev" augenrules --load; }

# ==================================================================== grub ===
GRUB_CFG=/boot/grub/grub.cfg
GRUB_DROPIN=/etc/default/grub.d/99-cis-hardening.cfg

# grub_param ERE VALUE   every kernel line in grub.cfg must match ERE
audit_grub_param() {
	local re=$1
	[[ -f $ROOT$GRUB_CFG ]] || {
		say "$GRUB_CFG not present (no GRUB on this system)"
		return $R_NA
	}
	local n
	n=$(grep -P '^\h*linux\h' "$ROOT$GRUB_CFG" | grep -Pvc -- "(^|\h)$re(\h|$)")
	((n == 0)) || bad "$n kernel line(s) in $GRUB_CFG lack '$2'"
	verdict
}
fix_grub_param() {
	local re=$1 v=$2 f=$ROOT$GRUB_DROPIN cur=""
	[[ -f $f ]] && cur=$(sed -n 's/^GRUB_CMDLINE_LINUX="\$GRUB_CMDLINE_LINUX \(.*\)"$/\1/p' "$f")
	local key=${v%%=*} word new=""
	for word in $cur; do [[ ${word%%=*} == "$key" ]] || new+="$word "; done
	new+=$v
	printf '# Managed by cis-harden (CIS Ubuntu 24.04)\nGRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX %s"\n' "$new" | write_file "$f" 0644
	run_mod "$GRUB_CFG" update-grub || return 1
	say "kernel parameter $v takes effect after reboot"
}

# ==================================================================== dconf ==
# dconf_setting DB FILE "path:key:value" [...]   (GDM controls; N/A without gdm3)
gdm_present() { pkg_installed gdm3; }

audit_dconf() {
	gdm_present || {
		say "gdm3 not installed"
		return $R_NA
	}
	local db=$1 spec path key val dir
	shift 2
	dir=$ROOT/etc/dconf/db/$db.d
	for spec in "$@"; do
		IFS=: read -r path key val <<<"$spec"
		local cur
		cur=$(cat "$dir"/* 2>/dev/null | awk -v S="[$path]" -v K="$key" '/^\[/{ins=($0==S); next} ins{k=$0; sub(/=.*/,"",k); gsub(/ /,"",k); if(k==K){v=substr($0,index($0,"=")+1)}} END{print v}')
		[[ $cur == "$val" ]] || bad "dconf $db /$path/$key is '${cur:-unset}' (expected $val)"
		grep -qxsF "/$path/$key" "$dir"/locks/* || bad "dconf $db /$path/$key is not locked"
	done
	[[ -f $ROOT/etc/dconf/profile/$db ]] || [[ $db == local && -f $ROOT/etc/dconf/profile/user ]] || bad "dconf profile for $db missing"
	verdict
}
fix_dconf() {
	local db=$1 name=$2 spec path key val dir
	shift 2
	dir=$ROOT/etc/dconf/db/$db.d
	for spec in "$@"; do
		IFS=: read -r path key val <<<"$spec"
		ini_set "$dir/00-cis-$name" "$path" "$key" "$val"
		local lf=$dir/locks/00-cis-$name
		grep -qxsF "/$path/$key" "$lf" || { {
			[[ -f $lf ]] && cat "$lf"
			echo "/$path/$key"
		} | write_file "$lf" 0644; }
	done
	if [[ $db == gdm ]]; then
		[[ -f $ROOT/etc/dconf/profile/gdm ]] || printf '%s\n' 'user-db:user' 'system-db:gdm' 'file-db:/usr/share/gdm/greeter-dconf-defaults' | write_file "$ROOT/etc/dconf/profile/gdm"
	else
		[[ -f $ROOT/etc/dconf/profile/user ]] || printf '%s\n' 'user-db:user' "system-db:$db" | write_file "$ROOT/etc/dconf/profile/user"
	fi
	defer hook_dconf_update
}
hook_dconf_update() { dconf update; }

# ============================================================ manual review ==
# review "message" [command...]  - manual recommendation: print guidance and
# the output of an optional read-only probe, always MANUAL.
audit_review() {
	say "$1"
	shift
	(($#)) && "$@" 2>&1 | head -n 40
	return $R_REVIEW
}
