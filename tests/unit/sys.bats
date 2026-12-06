#!/usr/bin/env bats
# System layer: config editing, idempotency, dry-run, backup and rollback.

load ../helpers

setup() { load_cis; F=$CIS_ROOT/etc/test.conf; }

@test "set_kv replaces an active value in place" {
	printf '# header\ndeny = 3\nother = 1\n' >"$F"
	set_kv "$F" deny 5
	[[ $(cat "$F") == $'# header\ndeny = 5\nother = 1' ]]
}

@test "set_kv uncomments the documented default when no active value exists" {
	printf '# deny = 3\nother = 1\n' >"$F"
	set_kv "$F" deny 5
	[[ $(cat "$F") == $'deny = 5\nother = 1' ]]
}

@test "set_kv keeps comments and drops duplicate active values" {
	printf '# deny = 3\ndeny = 1\ndeny = 9\n' >"$F"
	set_kv "$F" deny 5
	[[ $(cat "$F") == $'# deny = 3\ndeny = 5' ]]
}

@test "set_kv appends to a missing file and supports bare flags and separators" {
	set_kv "$F" even_deny_root @flag
	set_kv "$F" PASS_MAX_DAYS 365 " "
	[[ $(cat "$F") == $'even_deny_root\nPASS_MAX_DAYS 365' ]]
}

@test "set_kv matches keys exactly (no prefix collisions)" {
	printf 'maxrepeat = 0\nmaxrepeat_extra = 1\n' >"$F"
	set_kv "$F" maxrepeat 3
	grep -qx 'maxrepeat = 3' "$F"
	grep -qx 'maxrepeat_extra = 1' "$F"
}

@test "set_kv is case-insensitive when asked (sshd keywords)" {
	printf 'permitrootlogin yes\n' >"$F"
	set_kv "$F" PermitRootLogin no " " 1
	[[ $(cat "$F") == 'PermitRootLogin no' ]]
}

@test "kv_get returns the last active value and fails when absent" {
	printf 'a = 1\n# a = 7\na = 2 # trailing comment\n' >"$F"
	[[ $(kv_get "$F" a) == 2 ]]
	! kv_get "$F" b
}

@test "unset_kv comments out active keys only" {
	printf 'dictcheck = 0\n# dictcheck = 1\n' >"$F"
	unset_kv "$F" dictcheck
	! kv_get "$F" dictcheck
	grep -q '^# dictcheck = 0' "$F"
}

@test "ini_set edits the right section and creates missing ones" {
	printf '[Journal]\nStorage=auto\n[Other]\nStorage=keep\n' >"$F"
	ini_set "$F" Journal Storage persistent
	ini_set "$F" Journal Compress yes
	ini_set "$F" New Key val
	[[ $(cat "$F") == $'[Journal]\nStorage=persistent\nCompress=yes\n[Other]\nStorage=keep\n[New]\nKey=val' ]]
}

@test "write_file is atomic, sets mode and is a no-op when content is unchanged" {
	echo hello | write_file "$F" 0600
	[[ $(file_mode "$F") == 600 ]]
	local before
	before=$(stat -c %Y-%i "$F")
	echo hello | write_file "$F" 0600 >/dev/null
	[[ $(stat -c %Y-%i "$F") == "$before" ]]
	[[ $(grep -c "$F" "$CIS_BACKUP_DIR/manifest") -eq 1 ]] # backed up once only
}

@test "dry-run: mutations report intent and change nothing" {
	echo old >"$F"
	chmod 0644 "$F"
	CIS_DRY_RUN=yes
	out=$(echo new | write_file "$F"; set_perm "$F" 0600 - -; xrun touch "$CIS_ROOT/x"; remove_file "$F")
	assert_contains "$out" "would write"
	assert_contains "$out" "would set"
	assert_contains "$out" "would run: touch"
	assert_contains "$out" "would remove"
	[[ $(cat "$F") == old && $(file_mode "$F") == 644 && ! -e $CIS_ROOT/x ]]
	[[ ! -s $CIS_BACKUP_DIR/manifest ]]
}

@test "set_perm only removes bits and records metadata for rollback" {
	echo x >"$F"
	chmod 0755 "$F"
	set_perm "$F" 0640 - -
	[[ $(file_mode "$F") == 640 ]]
	grep -q "^meta	$F	755:" "$CIS_BACKUP_DIR/manifest"
	chmod 0600 "$F"
	set_perm "$F" 0640 - - # never adds bits
	[[ $(file_mode "$F") == 600 ]]
}

@test "rollback restores modified, removed and permission-changed files and deletes created ones" {
	echo original >"$F"
	chmod 0644 "$F"
	echo keep >"$CIS_ROOT/etc/removed.conf"
	echo m >"$CIS_ROOT/etc/meta.conf"
	chmod 0666 "$CIS_ROOT/etc/meta.conf"
	set_kv "$F" new 1
	echo created | write_file "$CIS_ROOT/etc/created.conf"
	remove_file "$CIS_ROOT/etc/removed.conf"
	set_perm "$CIS_ROOT/etc/meta.conf" 0600 - -
	action_log "packages purged: telnet"
	run rollback_run "$CIS_RUN_ID"
	assert_status 0
	[[ $(cat "$F") == original && $(file_mode "$F") == 644 ]]
	[[ ! -e $CIS_ROOT/etc/created.conf ]]
	[[ $(cat "$CIS_ROOT/etc/removed.conf") == keep ]]
	[[ $(file_mode "$CIS_ROOT/etc/meta.conf") == 666 ]]
	assert_contains "$output" "MANUAL UNDO: packages purged: telnet"
}

@test "rollback restores content changed after a permission-only fix (meta then edit)" {
	printf 'PermitRootLogin yes\n' >"$F"
	chmod 0644 "$F"
	set_perm "$F" 0600 - -           # e.g. 5.1.1 tightens the sshd drop-in first
	echo '# neutralised' | write_file "$F" 0600 # then 5.1.20 rewrites it
	rollback_run "$CIS_RUN_ID" >/dev/null
	[[ $(cat "$F") == 'PermitRootLogin yes' && $(file_mode "$F") == 644 ]]
}

@test "rollback removes directories created by remediation, but only if empty" {
	echo x | write_file "$CIS_ROOT/etc/new.d/sub/60-cis.conf"
	mkdir -p "$CIS_ROOT/etc/keep.d"
	echo x | write_file "$CIS_ROOT/etc/keep.d/a/60-cis.conf"
	echo admin >"$CIS_ROOT/etc/keep.d/a/admin-added.conf"
	rollback_run "$CIS_RUN_ID" >/dev/null
	[[ ! -e $CIS_ROOT/etc/new.d ]]
	[[ -e $CIS_ROOT/etc/keep.d/a/admin-added.conf && ! -e $CIS_ROOT/etc/keep.d/a/60-cis.conf ]]
}

@test "run_mod records files a command creates so rollback removes them" {
	mkdir -p "$CIS_ROOT/etc/audit"
	printf 'echo generated >"%s"\n' "$CIS_ROOT/etc/audit/audit.rules.prev" >"$STUB_DIR/augenrules.sh"
	run_mod "/etc/audit/audit.rules.prev /etc/never-created" augenrules --load >/dev/null
	! grep -q never-created "$CIS_BACKUP_DIR/manifest" # nothing to undo for it
	rollback_run "$CIS_RUN_ID" >/dev/null
	[[ ! -e $CIS_ROOT/etc/audit/audit.rules.prev ]]
}

@test "deferred hooks are bounded by a timeout and failures are logged, not fatal" {
	hook_slow() { sleep 30; }
	hook_ok() { echo ran-ok; }
	CIS_HOOK_TIMEOUT=1
	defer hook_slow
	defer hook_ok
	local t0=$SECONDS
	run_deferred
	((SECONDS - t0 < 10))
	grep -q 'deferred hook hook_slow failed (rc=124)' "$CIS_LOG_FILE"
	grep -q 'ran-ok' "$CIS_LOG_FILE"
}

@test "rollback of an unknown run fails clearly" {
	run rollback_run nope
	assert_status 2
	assert_contains "$output" "no backup manifest"
}

@test "run_mod backs up files touched by external commands" {
	echo 'alice:x:1000:' >"$CIS_ROOT/etc/gshadow"
	run_mod "/etc/group /etc/gshadow" groupadd sugroup >/dev/null
	grep -q "^file	$CIS_ROOT/etc/group$" "$CIS_BACKUP_DIR/manifest"
	grep -q "^file	$CIS_ROOT/etc/gshadow$" "$CIS_BACKUP_DIR/manifest"
	stub_called_with "groupadd sugroup"
}

@test "xrun reports failing commands with their exit code" {
	stub_rc 3 apt-get
	run xrun apt-get purge -y telnet
	assert_status 3
	assert_contains "$output" "command failed (rc=3)"
}

@test "cache runs a probe once per run and is cleared after remediation" {
	echo 'installed openssh-server' | stub dpkg-query
	pkg_installed openssh-server
	pkg_installed openssh-server
	pkg_installed telnet || true
	[[ $(stub_calls dpkg-query) -eq 1 ]]
	cache_clear
	pkg_installed openssh-server
	[[ $(stub_calls dpkg-query) -eq 2 ]]
}

@test "pkg_installed accepts alternatives" {
	installed_pkgs sudo-ldap
	pkg_installed 'sudo|sudo-ldap'
	! pkg_installed sudo
}

@test "vcheck: comparison operators" {
	vcheck yes eq:yes && vcheck YES eq:yes
	! vcheck no eq:yes
	vcheck 4 le:4 && ! vcheck 5 le:4 && ! vcheck abc le:4
	vcheck 14 ge:14 && ! vcheck 13 ge:14
	vcheck 60 range:1:60 && ! vcheck 0 range:1:60 && ! vcheck 61 range:1:60
	vcheck VERBOSE 're:VERBOSE|INFO' && ! vcheck DEBUG 're:VERBOSE|INFO'
	vcheck "" '?ne:0' && vcheck 1 '?ne:0' && ! vcheck 0 '?ne:0'
	vcheck 10:30:60 startups:10:30:60 && vcheck 5:20:40 startups:10:30:60 && ! vcheck 10:30:100 startups:10:30:60
	vcheck present flag && ! vcheck "" flag
}

@test "vdesc renders checks for humans" {
	[[ $(vdesc range:1:5) == "1..5" && $(vdesc ge:14) == ">= 14" && $(vdesc 're:a|b') == "a or b" && $(vdesc '?ne:0') == "not 0" ]]
}

@test "_unroot is a no-op on a live host and strips the sandbox otherwise" {
	[[ $(echo "$CIS_ROOT/etc/x" | _unroot) == /etc/x ]]
	ROOT="" && [[ $(echo /etc/x | _unroot) == /etc/x ]]
}
