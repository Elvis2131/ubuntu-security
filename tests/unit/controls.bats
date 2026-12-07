#!/usr/bin/env bats
# Control-specific logic that is not a plain primitive call. Each test runs
# the registered control through the real runner (audit -> fix -> re-audit).

load ../helpers

setup() {
	load_cis
	CIS_LEVEL=2 CIS_PROFILE=server CIS_COLOR=never
}

# remediate ID... ; status_of ID
remediate() {
	CIS_MODE=remediate CIS_ONLY=$(
		IFS=,
		echo "$*"
	) run_selected >/dev/null
}
audit_ids() { CIS_MODE=audit CIS_ONLY=$(
	IFS=,
	echo "$*"
) run_selected >/dev/null; }
status_of() {
	local i
	for i in "${!RES_ID[@]}"; do [[ ${RES_ID[i]} == "$1" ]] && echo "${RES_STATUS[i]}"; done
	return 0
}
detail_of() {
	local i
	for i in "${!RES_ID[@]}"; do [[ ${RES_ID[i]} == "$1" ]] && echo "${RES_DETAIL[i]}"; done
	return 0
}

@test "1.6.2: banner leaking OS details is replaced with the site banner" {
	printf 'Ubuntu 24.04 LTS \\n \\l\n' >"$CIS_ROOT/etc/issue"
	remediate 1.6.2
	[[ $(status_of 1.6.2) == FIXED ]]
	[[ $(cat "$CIS_ROOT/etc/issue") == "$CIS_BANNER_TEXT" ]]
}

@test "1.6.1: update-motd scripts mentioning the OS are removed (and restorable)" {
	mkdir -p "$CIS_ROOT/etc/update-motd.d"
	printf '#!/bin/sh\necho "Welcome to Ubuntu"\n' >"$CIS_ROOT/etc/update-motd.d/10-help-text"
	printf '#!/bin/sh\necho hi\n' >"$CIS_ROOT/etc/update-motd.d/90-site"
	remediate 1.6.1
	[[ $(status_of 1.6.1) == FIXED ]]
	[[ ! -e $CIS_ROOT/etc/update-motd.d/10-help-text && -e $CIS_ROOT/etc/update-motd.d/90-site ]]
	rollback_run "$CIS_RUN_ID" >/dev/null
	[[ -e $CIS_ROOT/etc/update-motd.d/10-help-text ]]
}

@test "1.6.6: motd generator scripts keep their exec bit (0755) while files go to 0644" {
	mkdir -p "$CIS_ROOT/etc/update-motd.d"
	printf 'x\n' >"$CIS_ROOT/etc/motd"
	chmod 0664 "$CIS_ROOT/etc/motd"
	printf '#!/bin/sh\n' >"$CIS_ROOT/etc/update-motd.d/50-x"
	chmod 0775 "$CIS_ROOT/etc/update-motd.d/50-x"
	remediate 1.6.6
	[[ $(file_mode "$CIS_ROOT/etc/motd") == 644 && $(file_mode "$CIS_ROOT/etc/update-motd.d/50-x") == 755 ]]
}

@test "2.4.1.9: cron.allow is created 0640 when cron is installed; N/A otherwise" {
	installed_pkgs bash
	audit_ids 2.4.1.9
	[[ $(status_of 2.4.1.9) == NA ]]
	cache_clear
	RES_ID=() RES_STATUS=() RES_DETAIL=() RES_MS=()
	installed_pkgs cron
	remediate 2.4.1.9
	[[ $(status_of 2.4.1.9) == FIXED && $(file_mode "$CIS_ROOT/etc/cron.allow") == 640 ]]
}

@test "5.1.4: SSH access lists are never guessed (lockout guard)" {
	installed_pkgs openssh-server
	echo 'permitrootlogin no' | stub sshd -T
	remediate 5.1.4
	[[ $(status_of 5.1.4) == MANUAL ]]
	assert_contains "$(detail_of 5.1.4)" "refusing to guess"
	[[ ! -e $CIS_ROOT/etc/ssh/sshd_config.d/00-cis-hardening.conf ]]
}

@test "5.1.4: configured allow groups are written and validated" {
	installed_pkgs openssh-server
	echo 'permitrootlogin no' | stub sshd -T
	CIS_SSH_ALLOW_GROUPS="sshusers" fix sshd_access >/dev/null
	grep -qx 'AllowGroups sshusers' "$CIS_ROOT/etc/ssh/sshd_config.d/00-cis-hardening.conf"
	stub_called_with "sshd -t"
}

@test "5.2.7: su restricted to an empty group" {
	printf '#%%PAM-1.0\nauth       sufficient pam_rootok.so\n# auth       required   pam_wheel.so\n@include common-auth\n' >"$CIS_ROOT/etc/pam.d/su"
	run audit su_restricted
	assert_status "$R_FAIL"
	fix su_restricted >/dev/null
	stub_called_with "groupadd sugroup"
	grep -q '^auth       required   pam_wheel.so use_uid group=sugroup' "$CIS_ROOT/etc/pam.d/su"
	echo 'sugroup:x:1001:' >>"$CIS_ROOT/etc/group"
	run audit su_restricted
	assert_status "$R_PASS"
	sed -i 's/^sugroup:x:1001:$/sugroup:x:1001:alice/' "$CIS_ROOT/etc/group"
	run audit su_restricted
	assert_status "$R_FAIL"
	assert_contains "$output" "has members: alice"
}

@test "5.2.6: sudo timeout above 15 fails; default (15) passes" {
	installed_pkgs sudo
	echo '    Authentication timestamp timeout: 15.0 minutes' | stub sudo -V
	run audit sudo_timeout
	assert_status "$R_PASS"
	echo 'Defaults env_reset, timestamp_timeout=60' >"$CIS_ROOT/etc/sudoers"
	run audit sudo_timeout
	assert_status "$R_FAIL"
	fix sudo_timeout >/dev/null
	grep -qx 'Defaults env_reset' "$CIS_ROOT/etc/sudoers"
	grep -qx 'Defaults timestamp_timeout=15' "$CIS_ROOT/etc/sudoers.d/00-cis-hardening"
}

@test "5.4.1.1: login.defs and existing users are both brought into policy" {
	remediate 5.4.1.1
	[[ $(status_of 5.4.1.1) == FAIL ]] # chage is stubbed, so shadow is unchanged
	grep -qx 'PASS_MAX_DAYS 365' "$CIS_ROOT/etc/login.defs"
	stub_called_with "chage --maxdays 365 alice"
	! stub_called_with "chage --maxdays 365 daemon" # no password hash -> untouched
}

@test "5.4.2.x: account checks (uid 0, gid 0, system shells, unlocked nologin accounts)" {
	echo 'toor:x:0:0::/root:/bin/bash' >>"$CIS_ROOT/etc/passwd"
	echo 'svc:x:999:999::/:/bin/bash' >>"$CIS_ROOT/etc/passwd"
	echo 'svc:$6$x$y:19000:0:99999:7:::' >>"$CIS_ROOT/etc/shadow"
	echo 'toor:!:19000::::::' >>"$CIS_ROOT/etc/shadow"
	echo 'svc:x:999:' >>"$CIS_ROOT/etc/group"
	run audit awk_none /etc/passwd '$3==0 && $1!="root"{print $1}' "uid0"
	assert_contains "$output" toor
	run audit sys_shell
	assert_status "$R_FAIL"
	assert_contains "$output" svc
	refute_contains "$output" alice
	fix sys_shell >/dev/null
	stub_called_with "usermod -s"
	sed -i 's#^daemon:\*:#daemon:hash:#' "$CIS_ROOT/etc/shadow"
	run audit nologin_locked
	assert_status "$R_FAIL"
	assert_contains "$output" daemon
}

@test "5.4.3.2: TMOUT drop-in is readonly, exported and idempotent" {
	echo 'TMOUT=3600' >"$CIS_ROOT/etc/profile.d/old.sh"
	run audit tmout
	assert_status "$R_FAIL"
	fix tmout >/dev/null
	run audit tmout
	assert_status "$R_PASS"
	bash -c "source '$CIS_ROOT/etc/profile.d/60-cis-tmout.sh'; source '$CIS_ROOT/etc/profile.d/60-cis-tmout.sh'; [[ \$TMOUT == 900 ]]; ! (TMOUT=5) 2>/dev/null"
	run fix tmout
	[[ -z $output ]]
}

@test "5.4.3.3: permissive umasks are disabled and 027 is enforced" {
	printf 'umask 022\n' >"$CIS_ROOT/etc/profile"
	echo 'UMASK 022' >>"$CIS_ROOT/etc/login.defs"
	run audit default_umask
	assert_status "$R_FAIL"
	fix default_umask >/dev/null
	run audit default_umask
	assert_status "$R_PASS"
	grep -q '^# umask 022' "$CIS_ROOT/etc/profile"
}

@test "6.1.3.1: log files follow the per-file policy" {
	echo x >"$CIS_ROOT/var/log/syslog"
	chmod 0666 "$CIS_ROOT/var/log/syslog"
	echo x >"$CIS_ROOT/var/log/wtmp"
	chmod 0664 "$CIS_ROOT/var/log/wtmp"
	run audit logfiles
	assert_status "$R_FAIL"
	assert_contains "$output" "/var/log/syslog is mode 666"
	refute_contains "$output" "wtmp" # 0664 is allowed for wtmp
	fix logfiles >/dev/null
	[[ $(file_mode "$CIS_ROOT/var/log/syslog") == 640 && $(file_mode "$CIS_ROOT/var/log/wtmp") == 664 ]]
}

@test "6.2.3.29: immutable rules must be the last rule" {
	printf -- '-e 2\n' >"$CIS_ROOT/etc/audit/rules.d/10-early.rules"
	printf -- '-w /etc/passwd -p wa -k identity\n' >"$CIS_ROOT/etc/audit/rules.d/50-x.rules"
	run audit audit_immutable
	assert_status "$R_FAIL"
	fix audit_immutable >/dev/null
	run audit audit_immutable
	assert_status "$R_PASS"
}

@test "7.2.x: duplicate ids and missing primary groups are reported" {
	echo 'bob:x:1000:4242::/home/bob:/bin/bash' >>"$CIS_ROOT/etc/passwd"
	run audit dupes /etc/passwd 3 UIDs
	assert_status "$R_FAIL"
	assert_contains "$output" 1000
	run audit group_exists
	assert_status "$R_FAIL"
	assert_contains "$output" "bob(gid 4242)"
}

@test "7.2.9: home directories are tightened to 0750 and owned by the user" {
	mkdir -p "$CIS_ROOT/home/alice"
	chmod 0755 "$CIS_ROOT/home/alice"
	chown 1000:1000 "$CIS_ROOT/home/alice" 2>/dev/null || skip "needs root"
	id alice >/dev/null 2>&1 || skip "user alice not present in test image"
	run audit home_dirs
	assert_status "$R_FAIL"
	fix home_dirs >/dev/null
	[[ $(file_mode "$CIS_ROOT/home/alice") == 750 ]]
}

@test "7.2.10: .rhosts/.forward are removed only with --allow-disruptive" {
	id alice >/dev/null 2>&1 || skip "user alice not present in test image"
	mkdir -p "$CIS_ROOT/home/alice"
	echo x >"$CIS_ROOT/home/alice/.rhosts"
	chown -R alice:alice "$CIS_ROOT/home/alice"
	remediate 7.2.10
	[[ $(status_of 7.2.10) == SKIPPED && -e $CIS_ROOT/home/alice/.rhosts ]]
	RES_ID=() RES_STATUS=() RES_DETAIL=() RES_MS=()
	CIS_ALLOW_DISRUPTIVE=yes remediate 7.2.10
	[[ $(status_of 7.2.10) == FIXED && ! -e $CIS_ROOT/home/alice/.rhosts ]]
}

@test "7.1.x/6.2.3.10: a filesystem scan that timed out is reported, not repeated" {
	echo 'partial' >"$CIS_CACHE_DIR/fs_walk.12345" # left behind by a killed walk
	local c
	for c in world_writable unowned privileged; do
		run audit "$c"
		assert_status 2
		assert_contains "$output" "did not finish within the time limit"
	done
	[[ $(stub_calls findmnt) -eq 0 ]] # no second walk was started
}

@test "6.2.3.10: privileged binaries come from the shared walk, skipping nosuid/noexec mounts" {
	printf '%s\n' "/ rw,relatime" "/tmp rw,nosuid,nodev" "/opt/app rw,noexec" | stub findmnt
	printf '%s\n' "suid $CIS_ROOT/usr/bin/sudo" "suid $CIS_ROOT/tmp/evil" "suid $CIS_ROOT/opt/app/bin/x" "ww-file $CIS_ROOT/x" >"$CIS_CACHE_DIR/fs_walk"
	run _privileged_files
	[[ $output == /usr/bin/sudo ]]
}
