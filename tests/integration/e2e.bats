#!/usr/bin/env bats
# End-to-end tests on a real Ubuntu 24.04 userland (the test container),
# running as root without any sandbox or stubs. Tests run in order and share
# the system state:  baseline -> dry-run -> remediate -> idempotency ->
# functional checks -> rollback.  Container limits (no systemd as PID 1,
# read-only /proc/sys, no GRUB) are expected and asserted explicitly.

CLI=/opt/cis-harden/cis-harden
OPTS=(--level 2 --profile server --force --no-color)

setup_file() {
	export SNAP=$BATS_FILE_TMPDIR/snapshot
	export STATE=/var/lib/cis-harden
	rm -rf "$STATE" /var/log/cis-harden
}

# Content + mode + owner of everything remediation may touch.
snapshot() {
	find /etc /usr/share/pam-configs /home /root /var/log -xdev \
		\( -path /etc/systemd/system -o -path '/etc/rc?.d' -o -path /var/log/cis-harden -o -path /var/log/sudo.log -o -path /etc/ld.so.cache \) -prune -o \
		\( -type f -o -type d \) -printf '%m %u %g %p\n' 2>/dev/null | sort
	find /etc /usr/share/pam-configs /home /root -xdev \
		\( -path /etc/systemd/system -o -path '/etc/rc?.d' \) -prune -o -type f -print0 2>/dev/null | sort -z | xargs -0 sha256sum
}

json() { jq -r "$1" "$BATS_FILE_TMPDIR/$2"; }
status_in() { jq -r --arg id "$2" '.results[] | select(.id==$id) | .status' "$BATS_FILE_TMPDIR/$1"; }

@test "baseline audit completes quickly and reports every selected control" {
	snapshot >"$SNAP.before"
	local t0=$SECONDS
	run "$CLI" audit "${OPTS[@]}" --report "$BATS_FILE_TMPDIR/baseline.json" --metrics "$BATS_FILE_TMPDIR/m.prom"
	[[ $status -eq 1 ]] # an unhardened host is non-compliant
	[[ $((SECONDS - t0)) -lt 60 ]]
	local n
	n=$("$CLI" list "${OPTS[@]}" | awk '$4=="yes"' | wc -l)
	[[ $(json '.results|length' baseline.json) -eq $n ]]
	[[ $(json '.summary.ERROR' baseline.json) -eq 0 ]]
	grep -q '^cis_compliance_ratio' "$BATS_FILE_TMPDIR/m.prom"
}

@test "baseline detects the deliberately insecure settings of the image" {
	for id in 5.1.20 5.1.16 2.4.1.2 1.6.2 6.1.3.1 7.2.9; do
		[[ $(status_in baseline.json "$id") == FAIL ]] || {
			echo "$id expected FAIL, got $(status_in baseline.json "$id")"
			false
		}
	done
}

@test "audit is a pure read: nothing on the system changed" {
	snapshot >"$SNAP.after-audit"
	diff "$SNAP.before" "$SNAP.after-audit"
	[[ ! -d $STATE/runs || -z $(ls -A "$STATE/runs") ]]
}

@test "expensive probes run once per audit (caching)" {
	local log
	log=$(ls -t /var/log/cis-harden/*.log | head -1)
	[[ $(grep -c 'cache miss: sshd_T$' "$log") -eq 1 ]]
	[[ $(grep -c 'cache miss: pkgs$' "$log") -eq 1 ]]
	[[ $(grep -c 'cache miss: fs_walk$' "$log") -eq 1 ]]
}

@test "dry-run remediation lists changes but modifies nothing" {
	run "$CLI" remediate "${OPTS[@]}" --dry-run --report "$BATS_FILE_TMPDIR/dry.json"
	[[ $(json '.summary.WOULD_FIX' dry.json) -gt 50 ]]
	[[ $(json '.summary.FIXED' dry.json) -eq 0 ]]
	snapshot >"$SNAP.after-dry"
	diff "$SNAP.before" "$SNAP.after-dry"
}

@test "remediation fixes the file-based controls and verifies each by re-audit" {
	local t0=$SECONDS
	run "$CLI" remediate "${OPTS[@]}" --report "$BATS_FILE_TMPDIR/rem.json"
	[[ $((SECONDS - t0)) -lt 120 ]]
	[[ $(json '.summary.FIXED' rem.json) -gt 60 ]]
	for id in 5.1.20 5.1.16 5.1.17 2.4.1.2 1.6.2 6.1.3.1 7.2.9 5.3.2.2 5.3.3.2.2 5.4.1.1 6.2.3.18 6.2.2.2 1.1.1.1 5.2.3 5.4.3.2; do
		[[ $(status_in rem.json "$id") =~ ^(FIXED|PASS)$ ]] || {
			echo "$id: $(status_in rem.json "$id") $(jq -r --arg id "$id" '.results[]|select(.id==$id)|.detail' "$BATS_FILE_TMPDIR/rem.json")"
			false
		}
	done
}

@test "remaining failures are only container limitations (systemd / kernel / grub)" {
	local unexpected
	unexpected=$(jq -r '.results[] | select(.status=="FAIL" or .status=="ERROR") |
		select(.detail | test("not active|Read-only file system|update-grub|booted with systemd|running kernel|running value|not a separate partition|/snap/bin") | not) | .id' \
		"$BATS_FILE_TMPDIR/rem.json")
	[[ -z $unexpected ]] || {
		echo "unexpected failures: $unexpected"
		false
	}
}

@test "lockout guards held: no SSH allow-list, no firewall enabled, disruptive skipped" {
	[[ $(status_in rem.json 5.1.4) == MANUAL ]]
	! sshd -T 2>/dev/null | grep -Eq '^(allowgroups|allowusers) '
	[[ $(status_in rem.json 4.1.2) == SKIPPED ]]
	[[ $(status_in rem.json 1.1.1.6) =~ ^(SKIPPED|PASS)$ ]]
	! grep -q 'install overlay' /etc/modprobe.d/* 2>/dev/null
}

@test "hardened services still work: sshd config valid, sudoers valid" {
	mkdir -p /run/sshd
	sshd -t
	sshd -T | grep -qx 'permitrootlogin no'
	sshd -T | grep -qx 'maxauthtries 4'
	visudo -c
}

@test "PAM stack is functional and enforces password quality (even for root)" {
	grep -q pam_unix.so /etc/pam.d/common-auth
	grep -q 'pam_faillock.so preauth' /etc/pam.d/common-auth
	grep -q pam_pwhistory.so /etc/pam.d/common-password
	# Leave no trace: later tests check idempotency and an exact rollback.
	local keep=$BATS_FILE_TMPDIR/pam-keep f
	mkdir -p "$keep"
	cp -a /etc/shadow /etc/shadow- /etc/security/opasswd "$keep/"
	! echo 'alice:abc12' | chpasswd 2>/dev/null
	echo 'alice:Vq7#Lm2$Zr9!Tx4%' | chpasswd
	for f in shadow shadow-; do cp -a "$keep/$f" "/etc/$f"; done
	cp -a "$keep/opasswd" /etc/security/opasswd
	rm -f /etc/security/opasswd.old
}

@test "second remediation is idempotent: no file is touched" {
	run "$CLI" remediate "${OPTS[@]}" --report "$BATS_FILE_TMPDIR/rem2.json"
	[[ $(json '.summary.FIXED' rem2.json) -eq 0 ]] || {
		jq -r '.results[]|select(.status=="FIXED")|"\(.id) \(.detail)"' "$BATS_FILE_TMPDIR/rem2.json"
		false
	}
	local m
	m=$STATE/runs/$(json '.run_id' rem2.json)/backup/manifest
	# A run that changes nothing keeps no backup at all; at most retried
	# service starts (no systemd in the container) may be recorded.
	[[ ! -e $m ]] || ! grep -Ev '^action	unit enabled/started' "$m" | grep . || false
}

@test "post-remediation audit agrees with remediation results" {
	run "$CLI" audit "${OPTS[@]}" --report "$BATS_FILE_TMPDIR/after.json"
	local id
	for id in $(jq -r '.results[]|select(.status=="FIXED")|.id' "$BATS_FILE_TMPDIR/rem.json"); do
		[[ $(status_in after.json "$id") == PASS ]] || {
			echo "$id fixed but audits as $(status_in after.json "$id")"
			false
		}
	done
	[[ $(json '.score_pct' after.json) -gt $(json '.score_pct' baseline.json) ]]
}

@test "rollback restores the system to its pre-remediation state" {
	local id
	id=$(jq -r '.run_id' "$BATS_FILE_TMPDIR/rem.json")
	run "$CLI" rollback "$id"
	[[ $status -eq 0 ]]
	snapshot >"$SNAP.after-rollback"
	diff "$SNAP.before" "$SNAP.after-rollback"
	sshd -T | grep -qx 'permitrootlogin yes'
}
