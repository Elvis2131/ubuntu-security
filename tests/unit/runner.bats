#!/usr/bin/env bats
# Runner reliability: status mapping, fault isolation, timeouts, safety gates,
# dry-run, convergence verification, reporting and exit codes.
# Uses a synthetic manifest so behaviour is tested independently of controls.

load ../helpers

setup() {
	setup_sandbox
	export CIS_MANIFEST=$BATS_TEST_TMPDIR/manifest.tsv
	printf '%s\t%s\t%s\t%s\n' \
		9.1 automated L1S,L1W "passing control" \
		9.2 automated L1S,L1W "failing control fixed by remediation" \
		9.3 automated L1S,L1W "crashing control" \
		9.4 automated L1S,L1W "hanging control" \
		9.5 automated L1S,L1W "disruptive control" \
		9.6 manual L1S,L1W "manual control" \
		9.7 automated L1S,L1W "fix does not converge" \
		9.8 automated L2S,L2W "level 2 only" \
		9.9 automated L1S,L1W "not applicable" >"$CIS_MANIFEST"
	source "$CIS_HOME/lib/load.sh"
	source "$CIS_HOME/lib/defaults.sh"
	manifest_load "$CIS_MANIFEST"
	CIS_LOG_FILE=$BATS_TEST_TMPDIR/test.log
	cis_init_run
	FLAG=$BATS_TEST_TMPDIR/flag

	audit_ok() { return $R_PASS; }
	audit_flag() { [[ -f $FLAG ]] || { bad "flag missing"; }; verdict; }
	fix_flag() { printf 'x\n' | write_file "$FLAG"; }
	audit_crash() { local -a a; echo "${a[5]:?boom}"; }   # unbound -> crash
	audit_hang() { sleep 30; }
	audit_never() { bad "still wrong"; verdict; }
	fix_never() { say "tried"; }
	audit_na() { return $R_NA; }
	control 9.1 ok
	control 9.2 flag
	control 9.3 crash
	control -t 1 9.4 hang
	control -d 9.5 flag
	control 9.6 flag
	control 9.7 never
	control 9.8 ok
	control 9.9 na
	CIS_LEVEL=1 CIS_PROFILE=server CIS_COLOR=never
}

status_of() { # id -> status from results
	local i
	for i in "${!RES_ID[@]}"; do [[ ${RES_ID[i]} == "$1" ]] && echo "${RES_STATUS[i]}"; done
}

@test "audit maps results: PASS / FAIL / ERROR(crash) / ERROR(timeout) / NA / MANUAL" {
	CIS_MODE=audit
	run_selected >/dev/null
	[[ $(status_of 9.1) == PASS ]]
	[[ $(status_of 9.2) == FAIL ]]
	[[ $(status_of 9.3) == ERROR ]]
	[[ $(status_of 9.4) == ERROR ]]
	[[ $(status_of 9.6) == MANUAL ]]
	[[ $(status_of 9.9) == NA ]]
	[[ ! -f $FLAG ]] # audit never changes anything
}

@test "a crashing control does not abort the run and is not reported as compliant" {
	CIS_MODE=audit
	run_selected >/dev/null
	[[ ${#RES_ID[@]} -eq 8 ]] # every selected control produced a result
	local i
	for i in "${!RES_ID[@]}"; do
		if [[ ${RES_ID[i]} == 9.3 ]]; then assert_contains "${RES_DETAIL[i]}" "audit error"; fi
	done
}

@test "a hanging control is killed by the watchdog within its timeout" {
	CIS_MODE=audit CIS_ONLY=9.4
	local t0=$SECONDS
	run_selected >/dev/null
	[[ $((SECONDS - t0)) -le 4 ]]
	[[ $(status_of 9.4) == ERROR ]]
	assert_contains "${RES_DETAIL[0]}" "timed out"
}

@test "the watchdog leaves no background process holding stdout" {
	CIS_MODE=audit CIS_ONLY=9.1
	# If a helper inherited stdout, this pipeline would block until it exited.
	local t0=$SECONDS
	run bash -c 'source "$CIS_HOME/lib/load.sh"; source "$CIS_HOME/lib/defaults.sh"; manifest_load "$CIS_MANIFEST";
		audit_ok() { return 0; }; control 9.1 ok; CIS_LOG_FILE=/dev/null; cis_init_run; CIS_MODE=audit CIS_ONLY=9.1 run_selected | cat'
	assert_status 0
	[[ $((SECONDS - t0)) -le 3 ]]
}

@test "a timed-out control is killed with its whole process tree (no orphaned scans)" {
	audit_hang() { bash -c 'sleep 31.7; :' & wait; }
	CIS_MODE=audit CIS_ONLY=9.4
	run_selected >/dev/null
	[[ $(status_of 9.4) == ERROR ]]
	sleep 0.5
	! pgrep -f 'sleep 31.7' >/dev/null
}

@test "if the run directory disappears the run aborts once, clearly (no cascade)" {
	audit_ok() { rm -rf "$CIS_RUN_DIR"; return $R_PASS; }
	CIS_MODE=audit CIS_ONLY=9.1,9.2
	run run_selected
	assert_status 2
	assert_contains "$output" "disappeared during the run"
	refute_contains "$output" "No such file"
}

@test "remediate fixes, re-audits and reports FIXED" {
	CIS_MODE=remediate CIS_ONLY=9.2
	run_selected >/dev/null
	[[ $(status_of 9.2) == FIXED ]]
	[[ -f $FLAG ]]
}

@test "remediation that does not converge is reported as FAIL, not FIXED" {
	CIS_MODE=remediate CIS_ONLY=9.7
	run_selected >/dev/null
	[[ $(status_of 9.7) == FAIL ]]
	assert_contains "${RES_DETAIL[0]}" "audit still fails"
}

@test "disruptive controls are skipped unless explicitly allowed" {
	CIS_MODE=remediate CIS_ONLY=9.5
	run_selected >/dev/null
	[[ $(status_of 9.5) == SKIPPED && ! -f $FLAG ]]
	RES_ID=() RES_STATUS=() RES_MS=() RES_DETAIL=()
	CIS_ALLOW_DISRUPTIVE=yes run_selected >/dev/null
	[[ $(status_of 9.5) == FIXED && -f $FLAG ]]
}

@test "manual recommendations are never remediated" {
	CIS_MODE=remediate CIS_ONLY=9.6
	run_selected >/dev/null
	[[ $(status_of 9.6) == MANUAL && ! -f $FLAG ]]
}

@test "dry-run reports WOULD_FIX and changes nothing" {
	CIS_MODE=remediate CIS_DRY_RUN=yes CIS_ONLY=9.2
	run_selected >/dev/null
	[[ $(status_of 9.2) == WOULD_FIX && ! -f $FLAG ]]
	[[ ! -s $CIS_BACKUP_DIR/manifest ]]
}

@test "level selection excludes level 2 controls at level 1" {
	CIS_MODE=audit
	run_selected >/dev/null
	[[ -z $(status_of 9.8) ]]
	RES_ID=() RES_STATUS=() RES_MS=() RES_DETAIL=()
	CIS_LEVEL=2 run_selected >/dev/null
	[[ $(status_of 9.8) == PASS ]]
}

@test "no controls selected is an error, not a silent pass" {
	CIS_MODE=audit CIS_ONLY=8.8
	run run_selected
	assert_status 2
}

@test "exit code: compliant 0, non-compliant 1" {
	CIS_MODE=audit CIS_ONLY=9.1,9.9,9.6
	run_selected >/dev/null
	exit_code
	CIS_ONLY=9.2
	run_selected >/dev/null
	! exit_code
}

@test "JSON report is valid and complete" {
	CIS_MODE=audit
	run_selected >/dev/null
	write_json_report "$BATS_TEST_TMPDIR/r.json"
	jq -e '.results | length == 8' "$BATS_TEST_TMPDIR/r.json"
	jq -e '.summary.PASS == 1 and .summary.FAIL == 3 and .summary.ERROR == 2 and .summary.NA == 1 and .summary.MANUAL == 1' "$BATS_TEST_TMPDIR/r.json"
	jq -e '.results[] | select(.id=="9.2") | .status=="FAIL" and (.detail|contains("flag missing"))' "$BATS_TEST_TMPDIR/r.json"
}

@test "JSON escaping survives quotes, backslashes, tabs and newlines" {
	local s
	s=$(json_str $'a"b\\c\td\ne')
	echo "{\"v\":$s}" | jq -e '.v == "a\"b\\c\td\ne"'
}

@test "Prometheus metrics are well-formed and written atomically" {
	CIS_MODE=audit
	run_selected >/dev/null
	write_metrics "$BATS_TEST_TMPDIR/cis.prom"
	grep -Eq '^cis_compliance_ratio\{level="1",profile="server",mode="audit"\} 0\.[0-9]{2}$' "$BATS_TEST_TMPDIR/cis.prom"
	grep -q '^cis_control_compliant{id="9.1",status="PASS"} 1$' "$BATS_TEST_TMPDIR/cis.prom"
	grep -q '^cis_controls{.*status="ERROR"} 2$' "$BATS_TEST_TMPDIR/cis.prom"
	! ls "$BATS_TEST_TMPDIR"/cis.prom.* 2>/dev/null # no temp files left behind
}

@test "compliance score ignores NA and MANUAL" {
	CIS_MODE=audit CIS_ONLY=9.1,9.2,9.6,9.9
	run_selected >/dev/null
	[[ $(compliance_pct) -eq 50 ]]
}
