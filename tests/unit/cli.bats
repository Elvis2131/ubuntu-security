#!/usr/bin/env bats
# CLI contract: arguments, config precedence, locking, exit codes.

load ../helpers

setup() {
	setup_sandbox
	CLI=$CIS_HOME/cis-harden
	CFG=$BATS_TEST_TMPDIR/site.conf
	echo '# site policy' >"$CFG"
}

@test "help and version" {
	run "$CLI" --help
	assert_status 0
	assert_contains "$output" "Usage: cis-harden"
	run "$CLI" version
	assert_status 0
	assert_contains "$output" "CIS Ubuntu Linux 24.04 LTS Benchmark v2.0.0"
}

@test "usage errors exit 2" {
	run "$CLI" frobnicate
	assert_status 2
	run "$CLI" audit --bogus
	assert_status 2
	run "$CLI" audit -c "$CFG" --level 3
	assert_status 2
	assert_contains "$output" "CIS_LEVEL must be 1 or 2"
	run "$CLI" audit -c /nonexistent
	assert_status 2
}

@test "unsafe site policy values are rejected before anything runs" {
	echo 'CIS_PWQ_MINLEN=8' >"$CFG"
	run "$CLI" audit -c "$CFG"
	assert_status 2
	assert_contains "$output" "CIS_PWQ_MINLEN must be >= 14"
}

@test "refuses to run on a non-Ubuntu-24.04 host unless forced" {
	printf 'ID=debian\nVERSION_ID="12"\n' >"$CIS_ROOT/etc/os-release"
	run "$CLI" audit -c "$CFG" --only 7.2.5
	assert_status 2
	assert_contains "$output" "targets Ubuntu 24.04"
	run "$CLI" audit -c "$CFG" --only 7.2.5 --force
	assert_status 0
}

@test "list shows every control with its selection state" {
	run "$CLI" list -c "$CFG" --level 1
	assert_status 0
	[[ $(grep -c '^[0-9]' <<<"$output") -eq 333 ]]
	grep -Eq '^4\.1\.4 +automated +L2S,L2W +- ' <<<"$output"
	grep -Eq '^4\.1\.3 +automated +L1S,L1W +yes +ufw_default \(d\)' <<<"$output"
}

@test "CLI flags override the config file" {
	echo 'CIS_LEVEL=2' >"$CFG"
	run "$CLI" audit -c "$CFG" --only 4.1.4 --report "$BATS_TEST_TMPDIR/r.json"
	jq -e '.level == 2 and (.results|length) == 1' "$BATS_TEST_TMPDIR/r.json"
	run "$CLI" audit -c "$CFG" --level 1 --only 4.1 --report "$BATS_TEST_TMPDIR/r.json"
	jq -e '.level == 1 and ([.results[].id] | index("4.1.4") == null)' "$BATS_TEST_TMPDIR/r.json"
}

@test "audit exit codes: 0 compliant, 1 non-compliant" {
	run "$CLI" audit -c "$CFG" --only 7.2.5,7.2.7
	assert_status 0
	echo 'dup:x:1000:1000::/home/dup:/bin/bash' >>"$CIS_ROOT/etc/passwd"
	run "$CLI" audit -c "$CFG" --only 7.2.5
	assert_status 1
}

@test "a concurrent run is refused with exit 3 (lock)" {
	mkdir -p "$CIS_STATE_DIR"
	exec 8>"$CIS_STATE_DIR/.lock"
	flock 8
	run "$CLI" audit -c "$CFG" --only 7.2.5
	assert_status 3
	assert_contains "$output" "another cis-harden run"
	exec 8>&-
}

@test "remediate -> runs -> rollback round trip through the CLI" {
	printf 'Ubuntu \\n\n' >"$CIS_ROOT/etc/issue"
	run "$CLI" remediate -c "$CFG" --only 1.6.2
	assert_status 0
	assert_contains "$output" "FIXED"
	local id
	id=$("$CLI" runs -c "$CFG" | cut -f1 | tail -1)
	[[ -n $id ]]
	run "$CLI" rollback "$id" -c "$CFG"
	assert_status 0
	[[ $(cat "$CIS_ROOT/etc/issue") == 'Ubuntu \n' ]]
}

@test "audit-only runs leave no state behind; reports and metrics are written" {
	run "$CLI" audit -c "$CFG" --only 7.2 --report "$BATS_TEST_TMPDIR/r.json" --metrics "$BATS_TEST_TMPDIR/m.prom"
	[[ -z $(ls -A "$CIS_STATE_DIR/runs" 2>/dev/null) ]]
	jq -e '.results | length > 0' "$BATS_TEST_TMPDIR/r.json"
	jq -e '.results | length > 0' "$CIS_STATE_DIR/last-report.json"
	grep -q '^cis_compliance_ratio' "$BATS_TEST_TMPDIR/m.prom"
}

@test "quiet mode prints only non-passing controls" {
	echo 'dup:x:1000:1000::/home/dup:/bin/bash' >>"$CIS_ROOT/etc/passwd"
	run "$CLI" audit -c "$CFG" --only 7.2.5,7.2.6 -q
	assert_contains "$output" "7.2.5"
	refute_contains "$output" "7.2.6 "
}

@test "an interrupted run stops its running control and releases the lock" {
	# A control that hangs, like a filesystem scan on a very large host.
	mkdir -p "$BATS_TEST_TMPDIR/app"
	cp -R "$CIS_HOME"/{cis-harden,lib,controls,data,etc} "$BATS_TEST_TMPDIR/app/"
	sed -i 's/^control 7\.2\.5 .*/audit_slow() { sleep 47.3; }\ncontrol 7.2.5 slow/' "$BATS_TEST_TMPDIR/app/controls/7_maintenance.sh"
	"$BATS_TEST_TMPDIR/app/cis-harden" audit -c "$CFG" --only 7.2.5 >/dev/null 2>&1 &
	local main=$!
	for _ in $(seq 50); do pgrep -f 'sleep 47.3' >/dev/null && break; sleep 0.1; done
	kill -TERM "$main"
	wait "$main" || true
	sleep 0.5
	! pgrep -f 'sleep 47.3' >/dev/null                    # nothing left running
	flock -n "$CIS_STATE_DIR/.lock" true                  # lock free immediately
	[[ -z $(ls -A "$CIS_STATE_DIR/runs" 2>/dev/null) ]]   # no scratch left behind
	grep -q interrupted "$CIS_LOG_DIR"/*.log
}

@test "the run lock is released as soon as a run exits (no leaked descriptors)" {
	run "$CLI" audit -c "$CFG" --only 7.2,1.5.10
	local t0=$SECONDS
	flock -n "$CIS_STATE_DIR/.lock" true
	run "$CLI" audit -c "$CFG" --only 7.2.5
	[[ $status -ne 3 && $((SECONDS - t0)) -le 5 ]]
}
