#!/usr/bin/env bats
# Reusable primitives: each audit must detect the non-compliant state, each
# fix must reach the compliant state, and a second fix must change nothing.

load ../helpers

setup() { load_cis; }

# ------------------------------------------------------------------ kmod ----
setup_kmod() {
	mkdir -p "$CIS_ROOT/lib/modules/6.8.0/kernel/fs/cramfs"
	touch "$CIS_ROOT/lib/modules/6.8.0/kernel/fs/cramfs/cramfs.ko.zst"
	: >"$CIS_ROOT/proc/modules"
}

@test "kmod: module absent from the system passes" {
	: >"$CIS_ROOT/proc/modules"
	run audit kmod cramfs fs
	assert_status "$R_PASS"
}

@test "kmod: available but loadable fails; fix writes install+blacklist" {
	setup_kmod
	run audit kmod cramfs fs
	assert_status "$R_FAIL"
	assert_contains "$output" "not blacklisted"
	fix kmod cramfs fs
	grep -qx 'install cramfs /bin/false' "$CIS_ROOT/etc/modprobe.d/60-cis-cramfs.conf"
	grep -qx 'blacklist cramfs' "$CIS_ROOT/etc/modprobe.d/60-cis-cramfs.conf"
	printf 'install cramfs /bin/false\nblacklist cramfs\n' | stub modprobe --showconfig
	cache_clear
	run audit kmod cramfs fs
	assert_status "$R_PASS"
}

@test "kmod: a loaded module fails and fix unloads it; names with dashes match underscores" {
	mkdir -p "$CIS_ROOT/lib/modules/6.8.0/kernel/drivers/usb/storage"
	touch "$CIS_ROOT/lib/modules/6.8.0/kernel/drivers/usb/storage/usb-storage.ko"
	echo 'usb_storage 1 0 - Live 0x0' >"$CIS_ROOT/proc/modules"
	printf 'install usb_storage /bin/false\nblacklist usb_storage\n' | stub modprobe --showconfig
	run audit kmod usb-storage drivers
	assert_status "$R_FAIL"
	assert_contains "$output" "is loaded"
	fix kmod usb-storage drivers >/dev/null
	stub_called_with "modprobe -r usb-storage"
}

# ---------------------------------------------------------------- sysctl ----
set_proc() { mkdir -p "$CIS_ROOT/proc/sys/$(dirname "${1//.//}")" && echo "$2" >"$CIS_ROOT/proc/sys/${1//.//}"; }

@test "sysctl: requires both running value and persistent configuration" {
	set_proc net.ipv4.ip_forward 1
	run audit sysctl net.ipv4.ip_forward 0 0
	assert_status "$R_FAIL"
	assert_contains "$output" "running value"
	assert_contains "$output" "not set in any sysctl configuration file"
	set_proc net.ipv4.ip_forward 0
	echo 'net.ipv4.ip_forward = 0' >"$CIS_ROOT/etc/sysctl.d/90-x.conf"
	run audit sysctl net.ipv4.ip_forward 0 0
	assert_status "$R_PASS"
}

@test "sysctl: the lexically last file wins, /etc overrides /usr/lib with same name" {
	set_proc kernel.randomize_va_space 2
	mkdir -p "$CIS_ROOT/usr/lib/sysctl.d"
	echo 'kernel.randomize_va_space = 2' >"$CIS_ROOT/etc/sysctl.d/10-a.conf"
	echo 'kernel.randomize_va_space = 0' >"$CIS_ROOT/etc/sysctl.d/99-z.conf"
	run audit sysctl kernel.randomize_va_space 2 2
	assert_status "$R_FAIL"
	assert_contains "$output" "99-z.conf"
	echo 'kernel.randomize_va_space = 0' >"$CIS_ROOT/usr/lib/sysctl.d/50-v.conf"
	echo 'kernel.randomize_va_space = 2' >"$CIS_ROOT/etc/sysctl.d/50-v.conf"
	rm "$CIS_ROOT/etc/sysctl.d/99-z.conf"
	run audit sysctl kernel.randomize_va_space 2 2
	assert_status "$R_PASS"
}

@test "sysctl: ufw's IPT_SYSCTL file overrides and is neutralised by the fix" {
	set_proc net.ipv4.conf.all.log_martians 1
	echo 'IPT_SYSCTL=/etc/ufw/sysctl.conf' >"$CIS_ROOT/etc/default/ufw"
	mkdir -p "$CIS_ROOT/etc/ufw"
	echo 'net/ipv4/conf/all/log_martians=0' >"$CIS_ROOT/etc/ufw/sysctl.conf"
	echo 'net.ipv4.conf.all.log_martians = 1' >"$CIS_ROOT/etc/sysctl.d/60-cis-hardening.conf"
	run audit sysctl net.ipv4.conf.all.log_martians 1 1
	assert_status "$R_FAIL"
	fix sysctl net.ipv4.conf.all.log_martians 1 1 >/dev/null
	run audit sysctl net.ipv4.conf.all.log_martians 1 1
	assert_status "$R_PASS"
}

@test "sysctl: accepts any value in the allowed set and writes the preferred one" {
	set_proc kernel.yama.ptrace_scope 0
	fix sysctl kernel.yama.ptrace_scope '1|2|3' 1 >/dev/null
	grep -qx 'kernel.yama.ptrace_scope = 1' "$CIS_ROOT/etc/sysctl.d/60-cis-hardening.conf"
	stub_called_with "sysctl -q -w kernel.yama.ptrace_scope=1"
	set_proc kernel.yama.ptrace_scope 3
	run audit sysctl kernel.yama.ptrace_scope '1|2|3' 1
	assert_status "$R_PASS"
}

@test "sysctl: IPv6 controls pass when IPv6 is disabled; unknown keys are N/A" {
	set_proc net.ipv6.conf.all.disable_ipv6 1
	run audit sysctl net.ipv6.conf.all.accept_ra 0 0
	assert_status "$R_PASS"
	run audit sysctl kernel.does_not_exist 1 1
	assert_status "$R_NA"
}

# ----------------------------------------------------------------- perms ----
@test "perm: detects excess mode, wrong owner/group; fix removes bits only" {
	echo x >"$CIS_ROOT/etc/crontab"
	chmod 0644 "$CIS_ROOT/etc/crontab"
	run audit perm /etc/crontab 0600 root root
	assert_status "$R_FAIL"
	assert_contains "$output" "mode 644 (max 0600)"
	fix perm /etc/crontab 0600 root root >/dev/null
	[[ $(file_mode "$CIS_ROOT/etc/crontab") == 600 ]]
	run audit perm /etc/crontab 0600 root root
	assert_status "$R_PASS"
}

@test "perm: group alternatives and globs; missing path is N/A" {
	echo s >"$CIS_ROOT/etc/shadow"
	chmod 0640 "$CIS_ROOT/etc/shadow"
	chgrp shadow "$CIS_ROOT/etc/shadow" 2>/dev/null || true
	run audit perm /etc/shadow 0640 root 'root|shadow'
	assert_status "$R_PASS"
	run audit perm '/etc/nothing/*' 0640 root root
	assert_status "$R_NA"
	touch "$CIS_ROOT/etc/ssh/ssh_host_a_key" "$CIS_ROOT/etc/ssh/ssh_host_b_key"
	chmod 0600 "$CIS_ROOT/etc/ssh/ssh_host_a_key"
	chmod 0644 "$CIS_ROOT/etc/ssh/ssh_host_b_key"
	run audit perm '/etc/ssh/ssh_host_*_key' 0600 root root
	assert_status "$R_FAIL"
	assert_contains "$output" "ssh_host_b_key"
	refute_contains "$output" "ssh_host_a_key"
}

# -------------------------------------------------------------- conf_kv -----
@test "conf_kv: multiple keys, flags, optional checks; fix is idempotent" {
	printf 'max_log_file_action = ROTATE\n' >"$CIS_ROOT/etc/audit/auditd.conf"
	local args=(/etc/audit/auditd.conf " = " max_log_file_action eq:keep_logs keep_logs disk_full_action 're:halt|single' single)
	run audit conf_kv "${args[@]}"
	assert_status "$R_FAIL"
	fix conf_kv "${args[@]}" >/dev/null
	run audit conf_kv "${args[@]}"
	assert_status "$R_PASS"
	local m
	m=$(md5sum <"$CIS_ROOT/etc/audit/auditd.conf")
	run fix conf_kv "${args[@]}"
	[[ -z $output && $(md5sum <"$CIS_ROOT/etc/audit/auditd.conf") == "$m" ]]
}

@test "conf_kv: bare flag + optional key (faillock root)" {
	: >"$CIS_ROOT/etc/security/faillock.conf"
	local args=(/etc/security/faillock.conf " = " even_deny_root flag @flag root_unlock_time '?ge:60' 60)
	run audit conf_kv "${args[@]}"
	assert_status "$R_FAIL"
	fix conf_kv "${args[@]}" >/dev/null
	grep -qx even_deny_root "$CIS_ROOT/etc/security/faillock.conf"
	! grep -q root_unlock_time "$CIS_ROOT/etc/security/faillock.conf" # optional, untouched
	echo 'root_unlock_time = 10' >>"$CIS_ROOT/etc/security/faillock.conf"
	run audit conf_kv "${args[@]}"
	assert_status "$R_FAIL"
}

# ------------------------------------------------------------ systemd conf --
@test "systemd_conf: drop-ins override the main file in lexical order" {
	mkdir -p "$CIS_ROOT/etc/systemd/journald.conf.d"
	printf '[Journal]\nStorage=persistent\n' >"$CIS_ROOT/etc/systemd/journald.conf"
	printf '[Journal]\nStorage=volatile\n' >"$CIS_ROOT/etc/systemd/journald.conf.d/90-x.conf"
	run audit systemd_conf journald.conf Journal Storage eq:persistent
	assert_status "$R_FAIL"
	fix systemd_conf journald.conf Journal Storage eq:persistent persistent >/dev/null
	run audit systemd_conf journald.conf Journal Storage eq:persistent
	assert_status "$R_PASS" # later conflicting drop-in neutralised
}

# ------------------------------------------------------------------ sshd ----
sshd_installed() { installed_pkgs openssh-server; }

@test "sshd_opt: evaluates effective config from sshd -T" {
	sshd_installed
	printf 'permitrootlogin yes\nmaxauthtries 6\nloglevel INFO\n' | stub sshd -T
	run audit sshd_opt PermitRootLogin eq:no no MaxAuthTries range:1:4 4 LogLevel 're:VERBOSE|INFO' VERBOSE
	assert_status "$R_FAIL"
	assert_contains "$output" "PermitRootLogin is 'yes' (expected no)"
	assert_contains "$output" "MaxAuthTries is '6' (expected 1..4)"
	refute_contains "$output" "LogLevel"
}

@test "sshd_opt: fix writes our drop-in, supersedes other files, validates with sshd -t" {
	sshd_installed
	echo 'permitrootlogin yes' | stub sshd -T
	printf 'Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\nMatch User bob\n  PermitRootLogin yes\n' >"$CIS_ROOT/etc/ssh/sshd_config"
	fix sshd_opt PermitRootLogin eq:no no >/dev/null
	grep -qx 'PermitRootLogin no' "$CIS_ROOT/etc/ssh/sshd_config.d/00-cis-hardening.conf"
	grep -q '^# PermitRootLogin yes  # superseded' "$CIS_ROOT/etc/ssh/sshd_config"
	grep -q '^  PermitRootLogin yes' "$CIS_ROOT/etc/ssh/sshd_config" # Match block untouched
	stub_called_with "sshd -t"
	grep -qx hook_reload_sshd "$CIS_RUN_DIR/deferred"
}

@test "sshd_opt: an invalid resulting config fails the fix (no reload scheduled)" {
	sshd_installed
	echo 'maxauthtries 6' | stub sshd -T
	stub_rc 255 sshd -t
	run fix sshd_opt MaxAuthTries range:1:4 4
	[[ $status -ne 0 ]]
	assert_contains "$output" "sshd -t rejected"
	[[ ! -f $CIS_RUN_DIR/deferred ]]
}

@test "sshd_algos: weak algorithms detected; fix removes them with '-' syntax" {
	sshd_installed
	echo 'macs umac-64@openssh.com,hmac-sha2-256' | stub sshd -T
	run audit sshd_algos MACs "$CIS_SSH_WEAK_MACS"
	assert_status "$R_FAIL"
	assert_contains "$output" "umac-64@openssh.com"
	fix sshd_algos MACs "hmac-md5,umac-64@openssh.com" >/dev/null
	grep -qx 'MACs -hmac-md5,umac-64@openssh.com' "$CIS_ROOT/etc/ssh/sshd_config.d/00-cis-hardening.conf"
}

@test "sshd controls are N/A without openssh-server" {
	installed_pkgs bash
	run audit sshd_opt PermitRootLogin eq:no no
	assert_status "$R_NA"
}

# ----------------------------------------------------------------- PAM ------
unix_profile() {
	cat >"$CIS_ROOT/usr/share/pam-configs/unix" <<'EOF'
Name: Unix authentication
Default: yes
Priority: 256
Auth-Type: Primary
Auth:
	[success=end default=ignore]	pam_unix.so nullok try_first_pass
Password-Type: Primary
Password:
	[success=end default=ignore]	pam_unix.so obscure use_authtok try_first_pass sha512
Password-Initial:
	[success=end default=ignore]	pam_unix.so obscure sha512
EOF
	printf 'auth\t[success=1 default=ignore]\tpam_unix.so nullok\n' >"$CIS_ROOT/etc/pam.d/common-auth"
	printf 'password\t[success=1 default=ignore]\tpam_unix.so obscure sha512\n' >"$CIS_ROOT/etc/pam.d/common-password"
}

@test "pam_args: detects forbidden and missing arguments" {
	unix_profile
	run audit pam_args pam_unix "common-auth common-password" '*' '!nullok'
	assert_status "$R_FAIL"
	assert_contains "$output" "common-auth"
	run audit pam_args pam_unix common-password Password use_authtok
	assert_status "$R_FAIL"
	run audit pam_args pam_unix common-password Password 'yescrypt|sha512'
	assert_status "$R_PASS"
}

@test "pam_args: fix edits only the named profile sections, then runs pam-auth-update" {
	unix_profile
	fix pam_args pam_unix "common-auth common-password" '*' '!nullok' >/dev/null
	! grep -q nullok "$CIS_ROOT/usr/share/pam-configs/unix"
	fix pam_args pam_unix common-password Password 'remember=ge:24=24' >/dev/null
	grep -q 'pam_unix.so obscure use_authtok try_first_pass sha512 remember=24' "$CIS_ROOT/usr/share/pam-configs/unix"
	grep -q 'pam_unix.so obscure sha512$' "$CIS_ROOT/usr/share/pam-configs/unix" # Password-Initial untouched
	stub_called_with "pam-auth-update --enable unix"
}

@test "pam_update restores the previous stack if pam_unix disappears" {
	unix_profile
	cp "$CIS_ROOT/etc/pam.d/common-auth" "$BATS_TEST_TMPDIR/orig"
	printf 'echo broken > "%s"\n' "$CIS_ROOT/etc/pam.d/common-auth" >"$STUB_DIR/pam-auth-update.sh"
	run pam_update unix
	[[ $status -ne 0 ]]
	assert_contains "$output" "PAM sanity check failed"
	cmp "$CIS_ROOT/etc/pam.d/common-auth" "$BATS_TEST_TMPDIR/orig"
}

@test "pam_profile: creates missing pam-auth-update profiles from templates" {
	unix_profile
	run audit pam_profile pam_faillock faillock,faillock_notify
	assert_status "$R_FAIL"
	fix pam_profile pam_faillock faillock,faillock_notify >/dev/null
	grep -q 'pam_faillock.so authfail' "$CIS_ROOT/usr/share/pam-configs/faillock"
	grep -q 'pam_faillock.so preauth' "$CIS_ROOT/usr/share/pam-configs/faillock_notify"
	stub_called_with "pam-auth-update --enable faillock faillock_notify"
}

@test "pam_opt: conf precedence (pwquality.conf over conf.d) and module arguments" {
	unix_profile
	mkdir -p "$CIS_ROOT/etc/security/pwquality.conf.d"
	local pwq=(pam_pwquality common-password /etc/security/pwquality.conf.d/50-cis-hardening.conf "/etc/security/pwquality.conf.d/*.conf /etc/security/pwquality.conf")
	echo 'minlen = 14' >"$CIS_ROOT/etc/security/pwquality.conf.d/10-site.conf"
	echo 'minlen = 8' >"$CIS_ROOT/etc/security/pwquality.conf"
	run audit pam_opt "${pwq[@]}" minlen ge:14 14
	assert_status "$R_FAIL"
	fix pam_opt "${pwq[@]}" minlen ge:14 14 >/dev/null
	run audit pam_opt "${pwq[@]}" minlen ge:14 14
	assert_status "$R_PASS"
	printf 'password\trequisite\tpam_pwquality.so retry=3 minlen=8\n' >>"$CIS_ROOT/etc/pam.d/common-password"
	run audit pam_opt "${pwq[@]}" minlen ge:14 14
	assert_status "$R_FAIL"
	assert_contains "$output" "argument minlen=8"
}

@test "pam_opt: '?ne:0' passes when unset and fails when disabled" {
	local pwq=(pam_pwquality common-password /etc/security/pwquality.conf.d/50-cis-hardening.conf "/etc/security/pwquality.conf")
	: >"$CIS_ROOT/etc/pam.d/common-password"
	run audit pam_opt "${pwq[@]}" dictcheck '?ne:0' -
	assert_status "$R_PASS"
	echo 'dictcheck = 0' >"$CIS_ROOT/etc/security/pwquality.conf"
	run audit pam_opt "${pwq[@]}" dictcheck '?ne:0' -
	assert_status "$R_FAIL"
	fix pam_opt "${pwq[@]}" dictcheck '?ne:0' - >/dev/null
	run audit pam_opt "${pwq[@]}" dictcheck '?ne:0' -
	assert_status "$R_PASS"
}

# --------------------------------------------------------------- sudoers ----
@test "sudo_default: validated drop-in, negations neutralised" {
	installed_pkgs sudo
	printf 'Defaults env_reset\nDefaults !use_pty\n' >"$CIS_ROOT/etc/sudoers"
	run audit sudo_default 'use_pty\b' 'Defaults use_pty' use_pty
	assert_status "$R_FAIL"
	fix sudo_default 'use_pty\b' 'Defaults use_pty' use_pty >/dev/null
	grep -qx 'Defaults use_pty' "$CIS_ROOT/etc/sudoers.d/00-cis-hardening"
	[[ $(file_mode "$CIS_ROOT/etc/sudoers.d/00-cis-hardening") == 440 ]]
	grep -q '^# Defaults !use_pty' "$CIS_ROOT/etc/sudoers"
	stub_called_with "visudo -cqf"
	run audit sudo_default 'use_pty\b' 'Defaults use_pty' use_pty
	assert_status "$R_PASS"
}

@test "sudoers changes rejected by visudo are never installed" {
	installed_pkgs sudo
	stub_rc 1 visudo
	run fix sudo_default 'use_pty\b' 'Defaults use_pty' use_pty
	[[ $status -ne 0 ]]
	[[ ! -e $CIS_ROOT/etc/sudoers.d/00-cis-hardening ]]
}

# ----------------------------------------------------------- audit rules ----
@test "audit_rules: normalised comparison (-k vs -F key=, UID_MIN expansion)" {
	local r='-a always,exit -F arch=b64 -S mount -F auid>=${UID_MIN} -F auid!=unset -k mounts'
	run audit audit_rules mounts "$r"
	assert_status "$R_FAIL"
	echo '-a  always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=-1 -F key=mounts' >"$CIS_ROOT/etc/audit/rules.d/site.rules"
	run audit audit_rules mounts "$r"
	assert_status "$R_PASS"
}

@test "audit_rules: fix writes one managed rules file and schedules augenrules" {
	fix audit_rules scope "-w /etc/sudoers -p wa -k scope" >/dev/null
	grep -qx -- '-w /etc/sudoers -p wa -k scope' "$CIS_ROOT/etc/audit/rules.d/50-cis-scope.rules"
	grep -qx hook_augenrules "$CIS_RUN_DIR/deferred"
}

# --------------------------------------------------------------- services ---
@test "svc_not_in_use: pass when not installed; fail when enabled; fix masks (reversible)" {
	installed_pkgs bash
	run audit svc_not_in_use "avahi-daemon" "avahi-daemon.service"
	assert_status "$R_PASS"
	cache_clear
	installed_pkgs avahi-daemon
	echo 'avahi-daemon.service enabled enabled' | stub systemctl list-unit-files
	run audit svc_not_in_use "avahi-daemon" "avahi-daemon.service"
	assert_status "$R_FAIL"
	fix svc_not_in_use "avahi-daemon" "avahi-daemon.service" >/dev/null
	stub_called_with "systemctl mask avahi-daemon.service"
	! stub_called_with "apt-get purge"
	grep -q 'unmask avahi-daemon.service' "$CIS_BACKUP_DIR/manifest"
}

@test "svc_not_in_use: CIS_PURGE_SERVICES=yes purges instead of masking" {
	installed_pkgs avahi-daemon
	CIS_PURGE_SERVICES=yes fix svc_not_in_use "avahi-daemon" "avahi-daemon.service" >/dev/null
	stub_called_with "apt-get purge -y avahi-daemon"
}

# ------------------------------------------------------------------ grub ----
@test "grub_param: N/A without grub; every kernel line must carry the parameter" {
	run audit grub_param 'audit=1' audit=1
	assert_status "$R_NA"
	mkdir -p "$CIS_ROOT/boot/grub"
	printf '\tlinux /vmlinuz root=/dev/sda1 audit=1\n\tlinux /vmlinuz.old root=/dev/sda1\n' >"$CIS_ROOT/boot/grub/grub.cfg"
	run audit grub_param 'audit=1' audit=1
	assert_status "$R_FAIL"
	assert_contains "$output" "1 kernel line"
	fix grub_param 'audit=1' audit=1 >/dev/null
	fix grub_param 'audit_backlog_limit=[0-9]+' audit_backlog_limit=8192 >/dev/null
	grep -qx 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX audit=1 audit_backlog_limit=8192"' "$CIS_ROOT/etc/default/grub.d/99-cis-hardening.cfg"
	stub_called_with "update-grub"
}
