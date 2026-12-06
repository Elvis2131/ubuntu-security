# shellcheck shell=bash
# CIS Ubuntu 24.04 v2.0.0 - Section 1: Initial Setup

# --------------------------------------------- 1.1.1 filesystem kernel modules
control 1.1.1.1 kmod cramfs fs
control 1.1.1.2 kmod freevxfs fs
control 1.1.1.3 kmod hfs fs
control 1.1.1.4 kmod hfsplus fs
control 1.1.1.5 kmod jffs2 fs
control -d 1.1.1.6 kmod overlay fs   # breaks container runtimes (docker, podman)
control -d 1.1.1.7 kmod squashfs fs  # breaks snap packages
control 1.1.1.8 kmod udf fs
control 1.1.1.9 kmod firewire-core drivers
control -d 1.1.1.10 kmod usb-storage drivers

_loaded_fs_modules() {
	local m
	while read -r m _; do
		[[ " ${CIS_APPROVED_FS_MODULES} " == *" $m "* ]] && continue
		cache kmods _kmod_list | grep -qxF "$m" && find "$ROOT"/lib/modules/*/kernel/fs -name "$m.ko*" 2>/dev/null | grep -q . && echo "loaded filesystem module not in approved list: $m"
	done <"$ROOT/proc/modules"
}
audit_fs_modules_review() {
	local out
	out=$(_loaded_fs_modules)
	[[ -z $out ]] && return $R_PASS
	say "$out"
	return $R_REVIEW
}
control 1.1.1.11 fs_modules_review

# --------------------------------------------------- 1.1.2 partitions/mounts
_mnt() { findmnt -kn -o "${2:-OPTIONS}" --target "$1" 2>/dev/null | head -1; }
_is_mount() { [[ -n $(findmnt -kn "$1" 2>/dev/null) ]]; }

# mount_separate PATH : PATH must be its own mount (tmpfs allowed for /tmp,/dev/shm)
audit_mount_separate() {
	_is_mount "$1" || bad "$1 is not a separate partition/mount"
	verdict
}
# /tmp can be made tmpfs safely via systemd's tmp.mount.
fix_mount_separate() {
	if [[ $1 == /tmp ]]; then
		xrun systemctl unmask tmp.mount && xrun systemctl enable tmp.mount || return 1
		action_log "tmp.mount enabled (undo: systemctl disable tmp.mount); active after reboot"
		say "/tmp becomes tmpfs after reboot"
		return 0
	fi
	say "creating a separate partition for $1 requires storage changes; plan it at provisioning time"
	return $R_REVIEW
}

# mount_opt PATH OPTION : only applies when PATH is a separate mount
audit_mount_opt() {
	local p=$1 o=$2
	_is_mount "$p" || {
		say "$p is not a separate mount"
		return $R_NA
	}
	[[ ,$(_mnt "$p"), == *",$o,"* ]] || bad "$p is mounted without $o"
	verdict
}
fix_mount_opt() {
	local p=$1 o=$2 f=$ROOT/etc/fstab
	if awk -v P="$p" '$1 !~ /^#/ && $2==P {found=1} END{exit !found}' "$f" 2>/dev/null; then
		awk -v P="$p" -v O="$o" 'BEGIN{OFS="\t"} $1 !~ /^#/ && $2==P { if ((","$4",") !~ (","O",")) $4=$4","O } {print}' "$f" | write_file "$f" 0644
	elif [[ $p == /dev/shm ]]; then
		{
			cat "$f" 2>/dev/null
			printf 'tmpfs\t/dev/shm\ttmpfs\tdefaults,rw,nosuid,nodev,noexec,relatime\t0\t0\n'
		} | write_file "$f" 0644
	elif [[ $p == /tmp ]] && unit_exists tmp.mount; then
		ini_set "$ROOT/etc/systemd/system/tmp.mount.d/60-cis-hardening.conf" Mount Options "mode=1777,strictatime,nosuid,nodev,noexec"
	else
		say "$p has no fstab entry to update"
		return $R_REVIEW
	fi
	xrun mount -o "remount,$o" "$p" || say "remount failed; option applies after reboot"
}

for _p in /tmp:1.1.2.1 /dev/shm:1.1.2.2 /home:1.1.2.3 /var:1.1.2.4 /var/tmp:1.1.2.5 /var/log:1.1.2.6 /var/log/audit:1.1.2.7; do
	_path=${_p%%:*} _sec=${_p#*:}
	if [[ $_path == /tmp ]]; then control -d "$_sec.1" mount_separate "$_path"; else control "$_sec.1" mount_separate "$_path"; fi
done
control -d 1.1.2.1.2 mount_opt /tmp nodev
control -d 1.1.2.1.3 mount_opt /tmp nosuid
control -d 1.1.2.1.4 mount_opt /tmp noexec
control -d 1.1.2.2.2 mount_opt /dev/shm nodev
control -d 1.1.2.2.3 mount_opt /dev/shm nosuid
control -d 1.1.2.2.4 mount_opt /dev/shm noexec
control -d 1.1.2.3.2 mount_opt /home nodev
control -d 1.1.2.3.3 mount_opt /home nosuid
control -d 1.1.2.4.2 mount_opt /var nodev
control -d 1.1.2.4.3 mount_opt /var nosuid
control -d 1.1.2.5.2 mount_opt /var/tmp nodev
control -d 1.1.2.5.3 mount_opt /var/tmp nosuid
control -d 1.1.2.5.4 mount_opt /var/tmp noexec
control -d 1.1.2.6.2 mount_opt /var/log nodev
control -d 1.1.2.6.3 mount_opt /var/log nosuid
control -d 1.1.2.6.4 mount_opt /var/log noexec
control -d 1.1.2.7.2 mount_opt /var/log/audit nodev
control -d 1.1.2.7.3 mount_opt /var/log/audit nosuid
control -d 1.1.2.7.4 mount_opt /var/log/audit noexec
unset _p _path _sec

# ---------------------------------------------------------- 1.2 package mgmt
_apt_unsigned_sources() {
	local f
	for f in $(_expand /etc/apt/sources.list '/etc/apt/sources.list.d/*.list'); do
		grep -Eh '^[[:space:]]*deb(-src)?[[:space:]]' "$f" | grep -v 'signed-by=' | sed "s#^#${f#"$ROOT"}: #"
	done
	for f in $(_expand '/etc/apt/sources.list.d/*.sources'); do
		grep -qi '^Signed-By:' "$f" || echo "${f#"$ROOT"}: no Signed-By"
	done
}
audit_apt_signed_by() {
	local out
	out=$(_apt_unsigned_sources)
	[[ -z $out ]] && return $R_PASS
	say "repositories without Signed-By:"
	say "$out"
	return $R_REVIEW
}
control 1.2.1.1 apt_signed_by

audit_apt_weak_deps() {
	local cfg
	cfg=$(apt-config dump 2>/dev/null)
	grep -qx 'APT::Install-Recommends "0";' <<<"$cfg" || bad "APT::Install-Recommends is not \"0\""
	grep -qx 'APT::Install-Suggests "0";' <<<"$cfg" || bad "APT::Install-Suggests is not \"0\""
	verdict
}
fix_apt_weak_deps() {
	printf '%s\n' 'APT::Install-Recommends "0";' 'APT::Install-Suggests "0";' |
		write_file "$ROOT/etc/apt/apt.conf.d/60-cis-no-weak-deps" 0644
}
control 1.2.1.2 apt_weak_deps

_gpg_keys() { find -L "$ROOT/usr/share/keyrings" "$ROOT/etc/apt/trusted.gpg.d" "$ROOT/etc/apt/keyrings" -type f \( -name '*.gpg' -o -name '*.asc' \) 2>/dev/null; }
audit_apt_keys() {
	local -a f
	mapfile -t f < <(_gpg_keys)
	perm_check 0644 root root "${f[@]}"
	verdict
}
fix_apt_keys() {
	local -a f
	mapfile -t f < <(_gpg_keys)
	perm_fix 0644 root root "${f[@]}"
}
control 1.2.1.3 apt_keys
control 1.2.1.4 perm /etc/apt/trusted.gpg.d 0755 root root
control 1.2.1.5 perm /etc/apt/auth.conf.d 0755 root root
control 1.2.1.6 perm '/etc/apt/auth.conf.d/*' 0640 root root
control 1.2.1.7 perm /usr/share/keyrings 0755 root root
control 1.2.1.8 perm /etc/apt/sources.list.d 0755 root root
control 1.2.1.9 perm '/etc/apt/sources.list.d/*' 0644 root root

audit_pending_updates() {
	local n
	n=$(apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep -c '^Inst ')
	if ((n > 0)); then
		say "$n package upgrade(s) pending - review and apply per patch policy (apt upgrade)"
		return $R_REVIEW
	fi
	return $R_PASS
}
control 1.2.2.1 pending_updates

# ------------------------------------------------------------------ 1.3 AppArmor
control 1.3.1.1 pkg_installed apparmor apparmor-utils

audit_apparmor_enabled() {
	if [[ -f $ROOT$GRUB_CFG ]] && grep -P '^\h*linux\h' "$ROOT$GRUB_CFG" | grep -Pq '\bapparmor=0\b'; then
		bad "apparmor=0 present on a kernel command line"
	fi
	[[ $(cat "$ROOT/sys/module/apparmor/parameters/enabled" 2>/dev/null) == Y ]] || bad "AppArmor is not enabled in the running kernel"
	verdict
}
fix_apparmor_enabled() {
	local f
	for f in $(_expand /etc/default/grub '/etc/default/grub.d/*.cfg'); do
		grep -q 'apparmor=0' "$f" && sed 's/[[:space:]]*apparmor=0//g' "$f" | write_file "$f" 0644
	done
	run_mod "$GRUB_CFG" update-grub || return 1
	say "reboot required to enable AppArmor"
}
control 1.3.1.2 apparmor_enabled

audit_apparmor_enforce() {
	local s
	command -v apparmor_status >/dev/null || {
		bad "apparmor_status not available"
		verdict
		return
	}
	s=$(apparmor_status 2>/dev/null)
	local complain unconfined
	complain=$(awk '/profiles are in complain mode/{print $1}' <<<"$s")
	unconfined=$(awk '/processes are unconfined but have a profile defined/{print $1}' <<<"$s")
	((${complain:-0} == 0)) || bad "$complain profile(s) in complain mode"
	((${unconfined:-0} == 0)) || bad "$unconfined process(es) unconfined but have a profile"
	verdict
}
fix_apparmor_enforce() { xrun aa-enforce "$ROOT"/etc/apparmor.d/*; }
control -d 1.3.1.3 apparmor_enforce
control 1.3.1.4 sysctl kernel.apparmor_restrict_unprivileged_unconfined 1 1

# ---------------------------------------------------------------- 1.4 bootloader
audit_grub_password() {
	[[ -f $ROOT$GRUB_CFG ]] || {
		say "no $GRUB_CFG"
		return $R_NA
	}
	grep -q '^set superusers=' "$ROOT$GRUB_CFG" || bad "grub superusers not set"
	grep -Eq '^[[:space:]]*password_pbkdf2[[:space:]]+[^[:space:]]+[[:space:]]+grub\.pbkdf2\.sha512' "$ROOT$GRUB_CFG" || bad "no grub password_pbkdf2"
	verdict
}
fix_grub_password() {
	if [[ -z ${CIS_GRUB_PASSWORD_HASH:-} ]]; then
		say "set CIS_GRUB_PASSWORD_HASH (grub-mkpasswd-pbkdf2 --iteration-count=600000 --salt=64) to remediate"
		return $R_REVIEW
	fi
	printf '#!/bin/sh\nexec tail -n +3 $0\nset superusers="%s"\npassword_pbkdf2 %s %s\n' \
		"$CIS_GRUB_SUPERUSER" "$CIS_GRUB_SUPERUSER" "$CIS_GRUB_PASSWORD_HASH" | write_file "$ROOT/etc/grub.d/01_cis_password" 0700
	run_mod "$GRUB_CFG" update-grub
}
control -d 1.4.1 grub_password
control 1.4.2 perm $GRUB_CFG 0600 root root

# ------------------------------------------------------ 1.5 process hardening
control 1.5.1 sysctl fs.protected_hardlinks 1 1
control 1.5.2 sysctl fs.protected_symlinks 1 1
control 1.5.3 sysctl kernel.yama.ptrace_scope '1|2|3' 1
control 1.5.4 sysctl fs.suid_dumpable 0 0
control 1.5.5 sysctl kernel.dmesg_restrict 1 1
control 1.5.6 pkg_absent prelink

audit_apport() {
	pkg_installed apport || return $R_PASS
	grep -Psiq '^\h*enabled\h*=\h*[^0]\b' "$ROOT/etc/default/apport" && bad "apport enabled in /etc/default/apport"
	unit_active apport.service && bad "apport.service is active"
	verdict
}
fix_apport() {
	set_kv "$ROOT/etc/default/apport" enabled 0 "="
	xrun systemctl stop apport.service
	xrun systemctl mask apport.service && action_log "apport.service masked (undo: systemctl unmask apport.service)"
}
control 1.5.7 apport
control 1.5.8 sysctl kernel.kptr_restrict '1|2' 2
control 1.5.9 sysctl kernel.randomize_va_space 2 2

# 1.5.10 - body missing from the v2.0.0 PDF; implemented per the CIS family
# guidance: a hard core-size limit of 0 for all users.
_core_limit() {
	cat "$ROOT/etc/security/limits.conf" "$ROOT"/etc/security/limits.d/*.conf 2>/dev/null |
		awk '$1 !~ /^#/ && $1=="*" && $2=="hard" && $3=="core" {v=$4} END{print v}'
}
audit_core_limit() {
	[[ $(_core_limit) == 0 ]] || bad "'* hard core 0' is not set in limits.conf / limits.d"
	verdict
}
fix_core_limit() { printf '%s\n' '# Managed by cis-harden' '* hard core 0' | write_file "$ROOT/etc/security/limits.d/60-cis-core.conf" 0644; }
control 1.5.10 core_limit
control 1.5.11 systemd_conf coredump.conf Coredump ProcessSizeMax eq:0 0
control 1.5.12 systemd_conf coredump.conf Coredump Storage eq:none none

# ------------------------------------------------------------------ 1.6 banners
_os_id() { awk -F= '$1=="ID"{gsub(/"/,"",$2); print $2}' "$ROOT/etc/os-release" 2>/dev/null; }
_banner_leaks() { # files... -> offending files
	local id
	id=$(_os_id)
	grep -Pils -- "(\\\\v|\\\\r|\\\\m|\\\\s|\\b${id:-ubuntu}\\b)" "$@" 2>/dev/null
}
_motd_files() { _expand /etc/motd /run/motd /usr/lib/motd '/etc/motd.d/*' '/run/motd.d/*' '/usr/lib/motd.d/*' '/etc/update-motd.d/*'; }

audit_motd() {
	local -a f
	mapfile -t f < <(_motd_files)
	local leak
	leak=$(_banner_leaks "${f[@]}")
	[[ -z $leak ]] || bad "MOTD exposes OS details in: $(_unroot <<<"$leak" | paste -sd' ')"
	verdict
}
fix_motd() {
	local f
	local -a all
	mapfile -t all < <(_motd_files)
	while read -r f; do
		[[ -n $f ]] || continue
		if [[ $f == "$ROOT/etc/motd" ]]; then
			printf '%s\n' "$CIS_BANNER_TEXT" | write_file "$f" 0644
		elif [[ $f == "$ROOT"/etc/* ]]; then
			remove_file "$f"
		else
			say "cannot change vendor/runtime file ${f#"$ROOT"} (regenerated from /etc/update-motd.d)"
		fi
	done < <(_banner_leaks "${all[@]}")
}
control 1.6.1 motd

# banner FILE
audit_banner() {
	local f=$ROOT$1
	[[ -s $f ]] || bad "$1 is missing or empty"
	[[ -z $(_banner_leaks "$f") ]] || bad "$1 exposes OS details (\\m \\r \\s \\v or OS name)"
	verdict
}
fix_banner() { printf '%s\n' "$CIS_BANNER_TEXT" | write_file "$ROOT$1" 0644; }
control 1.6.2 banner /etc/issue
control 1.6.3 banner /etc/issue.net

_pam_motd_paths() { grep -hPo '^\h*session\h+(required|optional)\h+pam_motd\.so\b.*\bmotd=\K\S+' "$ROOT"/etc/pam.d/{sshd,login,su,gdm-password} 2>/dev/null | tr -d "\"'" | sort -u; }
audit_pam_motd() {
	local p leak
	while read -r p; do
		[[ -r $ROOT$p ]] || continue
		if [[ -d $ROOT$p ]]; then leak=$(_banner_leaks "$ROOT$p"/*); else leak=$(_banner_leaks "$ROOT$p"); fi
		[[ -z $leak ]] || bad "pam_motd file $p exposes OS details"
	done < <(_pam_motd_paths)
	verdict
}
fix_pam_motd() {
	local p
	while read -r p; do
		[[ -f $ROOT$p && $p == /etc/* ]] && printf '%s\n' "$CIS_BANNER_TEXT" | write_file "$ROOT$p" 0644
		[[ $p == /run/* ]] && fix_motd
	done < <(_pam_motd_paths)
	return 0
}
control 1.6.4 pam_motd
control 1.6.5 sshd_opt Banner 're:/\S+' /etc/issue.net
# Deviation: /etc/update-motd.d/* are executable generators; holding them to
# 0644 (as the literal audit does) would silently disable them, so they are
# held to 0755 while static motd files must be 0644.
audit_motd_perm() {
	local -a f s
	mapfile -t f < <(_expand /etc/motd /run/motd /usr/lib/motd '/etc/motd.d/*' '/run/motd.d/*' '/usr/lib/motd.d/*')
	mapfile -t s < <(_expand '/etc/update-motd.d/*')
	((${#f[@]} + ${#s[@]})) || return $R_NA
	perm_check 0644 root root "${f[@]}"
	perm_check 0755 root root "${s[@]}"
	verdict
}
fix_motd_perm() {
	local -a f s
	mapfile -t f < <(_expand /etc/motd /run/motd /usr/lib/motd '/etc/motd.d/*' '/run/motd.d/*' '/usr/lib/motd.d/*')
	mapfile -t s < <(_expand '/etc/update-motd.d/*')
	perm_fix 0644 root root "${f[@]}"
	perm_fix 0755 root root "${s[@]}"
}
control 1.6.6 motd_perm
control 1.6.7 perm /etc/issue 0644 root root
control 1.6.8 perm /etc/issue.net 0644 root root

_pam_motd_existing() { # files|dirs
	local p
	_pam_motd_paths | while read -r p; do
		if [[ $1 == dirs ]]; then [[ -d $ROOT$p ]] && echo "$ROOT$p"; else [[ -f $ROOT$p ]] && echo "$ROOT$p"; fi
	done
}
audit_pam_motd_perm() {
	local -a f d
	mapfile -t f < <(_pam_motd_existing files)
	mapfile -t d < <(_pam_motd_existing dirs)
	((${#f[@]} + ${#d[@]})) || return $R_PASS
	perm_check 0644 root root "${f[@]}"
	perm_check 0755 root root "${d[@]}"
	verdict
}
fix_pam_motd_perm() {
	local -a f d
	mapfile -t f < <(_pam_motd_existing files)
	mapfile -t d < <(_pam_motd_existing dirs)
	perm_fix 0644 root root "${f[@]}"
	perm_fix 0755 root root "${d[@]}"
}
control 1.6.9 pam_motd_perm

audit_sshd_banner_perm() {
	sshd_present || return $R_NA
	local b
	b=$(sshd_T_get banner)
	[[ -z $b || $b == none ]] && return $R_NA
	perm_check 0644 root root "$ROOT$b"
	verdict
}
fix_sshd_banner_perm() { perm_fix 0644 root root "$ROOT$(sshd_T_get banner)"; }
control 1.6.10 sshd_banner_perm

# --------------------------------------------------------------------- 1.7 GDM
control 1.7.1 dconf gdm banner "org/gnome/login-screen:banner-message-enable:true" "org/gnome/login-screen:banner-message-text:'${CIS_BANNER_TEXT//:/ -}'"
control 1.7.2 dconf gdm userlist "org/gnome/login-screen:disable-user-list:true"
control 1.7.3 dconf local screenlock "org/gnome/desktop/session:idle-delay:uint32 ${CIS_GDM_IDLE_DELAY}" "org/gnome/desktop/screensaver:lock-delay:uint32 ${CIS_GDM_LOCK_DELAY}"
control 1.7.4 dconf local automount "org/gnome/desktop/media-handling:automount:false" "org/gnome/desktop/media-handling:automount-open:false"
control 1.7.5 dconf local autorun "org/gnome/desktop/media-handling:autorun-never:true"

_gdm_conf() { _expand /etc/gdm3/custom.conf /etc/gdm3/daemon.conf /etc/gdm/custom.conf /etc/gdm/daemon.conf; }
audit_xdmcp() {
	gdm_present || return $R_NA
	local f
	for f in $(_gdm_conf); do
		awk '/^\[xdmcp\]/{f=1;next} /^\[/{f=0} f && /^[ \t]*Enable[ \t]*=[ \t]*true/{x=1} END{exit !x}' "$f" && bad "XDMCP enabled in ${f#"$ROOT"}"
	done
	verdict
}
fix_xdmcp() {
	local f
	for f in $(_gdm_conf); do
		awk '/^\[xdmcp\]/{f=1;print;next} /^\[/{f=0} f && /^[ \t]*Enable[ \t]*=/{print "# " $0; next} {print}' "$f" | write_file "$f" 0644
	done
}
control 1.7.6 xdmcp

audit_wayland() {
	gdm_present || return $R_NA
	local f v=""
	for f in $(_gdm_conf); do
		v=$(awk '/^\[daemon\]/{f=1;next} /^\[/{f=0} f && /^[ \t]*WaylandEnable[ \t]*=/{sub(/.*=[ \t]*/,""); print}' "$f")
		[[ -n $v ]] && break
	done
	[[ ${v,,} == false ]] || bad "WaylandEnable is not false in gdm custom.conf"
	verdict
}
fix_wayland() { ini_set "$ROOT/etc/gdm3/custom.conf" daemon WaylandEnable false; }
control 1.7.7 wayland
