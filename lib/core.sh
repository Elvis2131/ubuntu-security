# shellcheck shell=bash
# -----------------------------------------------------------------------------
# core.sh - logging, benchmark manifest, control registry, selection, runner
#           and reporting.
#
# Result contract for audit_* / fix_* functions (they always run in a subshell,
# so a crash in one control can never take down the run):
#   audit_*  : R_PASS | R_FAIL | R_NA | R_REVIEW, anything else => ERROR
#   fix_*    : 0 success | R_REVIEW (needs site input) , anything else => ERROR
# Distinct non-1 codes are used on purpose: a crashing function (unbound
# variable, syntax error, ...) exits 1/2/127 and is reported as ERROR instead of
# being mistaken for a compliance failure.
# -----------------------------------------------------------------------------

readonly R_PASS=0 R_FAIL=100 R_NA=101 R_REVIEW=102

declare -gA M_TYPE=() M_PROF=() M_TITLE=()
declare -ga M_IDS=()
declare -ga C_IDS=()
declare -gA C_IMPL=() C_ARGS=() C_FLAGS=() C_TIMEOUT=()
declare -ga RES_ID=() RES_STATUS=() RES_MS=() RES_DETAIL=()

# ------------------------------------------------------------------ logging --
_ts() { printf '%(%Y-%m-%dT%H:%M:%S%z)T' -1; }

log() { # level message...
	local lvl=$1
	shift
	[[ -n ${CIS_LOG_FILE:-} ]] && printf '%s [%s] %s\n' "$(_ts)" "$lvl" "$*" >>"$CIS_LOG_FILE"
	if [[ $lvl == ERROR || $lvl == WARN || ${CIS_VERBOSE:-0} -ge 1 ]]; then
		printf '%s: %s\n' "$lvl" "$*" >&2
	fi
	return 0
}

die() { # message [exit-code]
	log ERROR "$1"
	exit "${2:-2}"
}

# Detail lines emitted by audits/fixes. Captured by the runner per control.
say() { printf '%s\n' "$*"; }

# Per-audit verdict accumulator (each audit runs in its own subshell).
_bad=0
bad() {
	say "- $*"
	_bad=1
}
verdict() { ((_bad)) && return $R_FAIL || return $R_PASS; }

# ----------------------------------------------------------------- manifest --
manifest_load() { # tsv-file
	local id type prof title
	[[ -r $1 ]] || die "manifest not readable: $1"
	while IFS=$'\t' read -r id type prof title; do
		[[ -z $id || $id == \#* ]] && continue
		M_IDS+=("$id")
		M_TYPE[$id]=$type
		M_PROF[$id]=$prof
		M_TITLE[$id]=$title
	done <"$1"
}

# ----------------------------------------------------------------- registry --
# control [-d] [-t SECONDS] ID IMPL [ARGS...]
#   -d  disruptive: remediation only runs with --allow-disruptive
#   -t  per-control timeout override (seconds)
# The audit is audit_IMPL ARGS..., the remediation fix_IMPL ARGS... (optional).
control() {
	local flags="" timeout=""
	while [[ ${1:-} == -* ]]; do
		case $1 in
		-d) flags+=d ;;
		-t)
			timeout=$2
			shift
			;;
		*) die "control: unknown flag $1" ;;
		esac
		shift
	done
	local id=$1 impl=$2
	shift 2
	[[ -n ${M_TYPE[$id]:-} ]] || die "control $id is not in the benchmark manifest"
	[[ -z ${C_IMPL[$id]:-} ]] || die "control $id registered twice"
	declare -F "audit_$impl" >/dev/null || die "control $id: audit_$impl is not defined"
	C_IDS+=("$id")
	C_IMPL[$id]=$impl
	C_FLAGS[$id]=$flags
	C_TIMEOUT[$id]=${timeout:-${CIS_CONTROL_TIMEOUT:-300}}
	C_ARGS[$id]=$(printf '%q ' "$@")
}

# ---------------------------------------------------------------- selection --
profile_applies() { # profiles-csv  (e.g. "L1S,L2W")
	local t=${CIS_PROFILE:0:1}
	t=${t^^}
	[[ ",$1," == *",L1$t,"* ]] && return 0
	[[ ${CIS_LEVEL:-1} == 2 && ",$1," == *",L2$t,"* ]] && return 0
	return 1
}

id_matches() { # id csv-of-ids-or-prefixes
	local id=$1 pat
	local -a pats
	IFS=', ' read -ra pats <<<"$2"
	for pat in "${pats[@]}"; do
		[[ -z $pat ]] && continue
		[[ $id == "$pat" || $id == "$pat".* ]] && return 0
	done
	return 1
}

control_selected() { # id
	local id=$1
	profile_applies "${M_PROF[$id]}" || return 1
	[[ -n ${CIS_ONLY:-} ]] && ! id_matches "$id" "$CIS_ONLY" && return 1
	[[ -n ${CIS_SKIP:-} ]] && id_matches "$id" "$CIS_SKIP" && return 1
	return 0
}

# Sort control ids in benchmark order (numeric per component).
sorted_ids() { printf '%s\n' "$@" | sort -t. -k1,1n -k2,2n -k3,3n -k4,4n -k5,5n; }

# ------------------------------------------------------------------- runner --
_now_ms() { printf '%s' "$(($(date +%s%N) / 1000000))"; }

# Process-tree helpers: a control may start children of its own (find,
# apt, aideinit). Killing only the subshell would orphan them, and orphans
# keep scanning and keep holding the run lock (fd 9).
_descendants() { # pid -> every descendant pid, depth first
	local c
	for c in $(pgrep -P "$1" 2>/dev/null); do
		_descendants "$c"
		echo "$c"
	done
}
_kill_tree() { # pid
	local p=$1 all
	kill -STOP "$p" 2>/dev/null || return 0 # freeze it so it cannot fork more
	all=$(_descendants "$p")
	# shellcheck disable=SC2086
	kill -TERM "$p" $all 2>/dev/null
	# shellcheck disable=SC2086
	kill -CONT "$p" $all 2>/dev/null
	return 0
}

# Stop whatever run_isolated is currently running (EXIT/INT/TERM cleanup).
cis_kill_children() {
	[[ -n ${CIS_CUR_WD:-} ]] && _kill_tree "$CIS_CUR_WD"
	[[ -n ${CIS_CUR_PID:-} ]] && _kill_tree "$CIS_CUR_PID"
	CIS_CUR_PID='' CIS_CUR_WD=''
}

# Run "$@" in a subshell with a watchdog. Output -> $out. Returns its status,
# or 124 if it was killed for exceeding the timeout (with all its children).
# The watchdog closes every inherited descriptor (stdout pipe, bats fd 3, the
# run lock on fd 9) so it can never keep a pipe or the lock alive, and it
# kills its own sleep when cancelled so no orphan is left behind.
run_isolated() { # seconds outfile cmd...
	local secs=$1 out=$2 pid wd rc=0
	shift 2
	rm -f "$out.timeout"
	("$@") >"$out" 2>&1 </dev/null &
	pid=$!
	CIS_CUR_PID=$pid
	(
		trap 'kill $! 2>/dev/null; exit 0' TERM
		sleep "$secs" &
		wait $!
		if kill -0 "$pid" 2>/dev/null; then
			: >"$out.timeout"
			_kill_tree "$pid"
		fi
	) >/dev/null 2>&1 </dev/null 3>&- 9>&- &
	wd=$!
	CIS_CUR_WD=$wd
	wait "$pid" || rc=$?
	kill -TERM "$wd" 2>/dev/null
	wait "$wd" 2>/dev/null
	CIS_CUR_PID='' CIS_CUR_WD=''
	if [[ -f $out.timeout ]]; then
		rm -f "$out.timeout"
		printf 'timed out after %ss\n' "$secs" >>"$out"
		return 124
	fi
	return "$rc"
}

_call() { # impl-kind id   -> runs kind_impl with registered args
	local kind=$1 id=$2
	local -a args=()
	eval "args=(${C_ARGS[$id]})"
	_bad=0
	"${kind}_${C_IMPL[$id]}" "${args[@]}"
}

_status_of_audit() { # rc
	case $1 in
	"$R_PASS") echo PASS ;;
	"$R_FAIL") echo FAIL ;;
	"$R_NA") echo NA ;;
	"$R_REVIEW") echo MANUAL ;;
	*) echo ERROR ;;
	esac
}

run_control() { # id
	local id=$1 out="$CIS_RUN_DIR/out.$$" rc status detail t0
	# Fail fast instead of reporting every remaining control as ERROR.
	[[ -d $CIS_RUN_DIR ]] || die "run directory $CIS_RUN_DIR disappeared during the run (removed by another process?); aborting" 2
	t0=$(_now_ms)
	if ((${C_TIMEOUT[$id]} > ${CIS_CONTROL_TIMEOUT:-300})) && [[ -t 2 && ${CIS_QUIET:-0} -lt 1 ]]; then
		printf '... %s %s (long-running check, limit %ss)\n' "$id" "${M_TITLE[$id]}" "${C_TIMEOUT[$id]}" >&2
	fi
	rc=0
	run_isolated "${C_TIMEOUT[$id]}" "$out" _call audit "$id" || rc=$?
	status=$(_status_of_audit "$rc")
	{ detail=$(<"$out"); } 2>/dev/null
	[[ $status == ERROR ]] && detail="audit error (rc=$rc)${detail:+: $detail}"

	# Manual recommendations are never remediated automatically.
	if [[ ${M_TYPE[$id]} == manual && $status == FAIL ]]; then
		status=MANUAL
	fi

	if [[ $CIS_MODE == remediate && $status == FAIL ]]; then
		if ! declare -F "fix_${C_IMPL[$id]}" >/dev/null; then
			status=MANUAL
			detail+=$'\n'"(no automated remediation: site-specific decision required)"
		elif [[ ${C_FLAGS[$id]} == *d* && ${CIS_ALLOW_DISRUPTIVE:-no} != yes ]]; then
			status=SKIPPED
			detail+=$'\n'"(remediation is disruptive; re-run with --allow-disruptive after review)"
		else
			log INFO "$id: remediating"
			rc=0
			run_isolated "${C_TIMEOUT[$id]}" "$out" _call fix "$id" || rc=$?
			local fixout
			{ fixout=$(<"$out"); } 2>/dev/null
			cache_clear
			if [[ $rc -eq $R_REVIEW ]]; then
				status=MANUAL
				detail+=$'\n'"$fixout"
			elif [[ $rc -ne 0 ]]; then
				status=ERROR
				detail+=$'\n'"remediation failed (rc=$rc): $fixout"
			elif [[ ${CIS_DRY_RUN:-no} == yes ]]; then
				status=WOULD_FIX
				detail=$fixout
			else
				rc=0
				run_isolated "${C_TIMEOUT[$id]}" "$out" _call audit "$id" || rc=$?
				if [[ $rc -eq $R_PASS ]]; then
					status=FIXED
					detail=$fixout
				else
					status=FAIL
					detail="remediation applied but audit still fails:"$'\n'"$(<"$out")"$'\n'"$fixout"
				fi
			fi
		fi
	fi
	rm -f "$out"
	RES_ID+=("$id")
	RES_STATUS+=("$status")
	RES_MS+=("$(($(_now_ms) - t0))")
	RES_DETAIL+=("$detail")
	log INFO "$id $status"
	print_result "$id" "$status" "$detail"
}

run_selected() {
	local id
	local -a ids=()
	for id in "${C_IDS[@]}"; do
		control_selected "$id" && ids+=("$id")
	done
	[[ ${#ids[@]} -gt 0 ]] || die "no controls selected (check --level/--profile/--only/--skip)"
	log INFO "running ${#ids[@]} controls (mode=$CIS_MODE level=$CIS_LEVEL profile=$CIS_PROFILE dry_run=${CIS_DRY_RUN:-no})"
	while read -r id; do
		run_control "$id"
	done < <(sorted_ids "${ids[@]}")
	[[ $CIS_MODE == remediate ]] && run_deferred
	return 0
}

# ---------------------------------------------------------------- reporting --
_color() { [[ -t 1 && ${CIS_COLOR:-auto} != never ]]; }

print_result() { # id status detail
	local id=$1 st=$2 detail=$3 c="" r=""
	[[ ${CIS_QUIET:-0} -ge 1 && $st =~ ^(PASS|NA|FIXED)$ ]] && return 0
	if _color; then
		case $st in
		PASS | FIXED) c=$'\e[32m' ;;
		FAIL | ERROR) c=$'\e[31m' ;;
		WOULD_FIX | SKIPPED | MANUAL) c=$'\e[33m' ;;
		*) c=$'\e[2m' ;;
		esac
		r=$'\e[0m'
	fi
	printf '%s%-9s%s %-10s %s\n' "$c" "$st" "$r" "$id" "${M_TITLE[$id]}"
	if [[ -n $detail && ($st != PASS || ${CIS_VERBOSE:-0} -ge 1) && $st != NA ]]; then
		printf '%s\n' "$detail" | head -n "${CIS_DETAIL_LINES:-8}" | sed 's/^/                     /'
	fi
}

json_str() { # string -> JSON string literal
	local s=$1
	s=${s//\\/\\\\}
	s=${s//\"/\\\"}
	s=${s//$'\n'/\\n}
	s=${s//$'\r'/\\r}
	s=${s//$'\t'/\\t}
	s=$(printf '%s' "$s" | tr -d '\000-\010\013\014\016-\037')
	printf '"%s"' "$s"
}

# Counts per status -> associative array name passed by reference.
tally() {
	local -n _t=$1
	local s
	for s in PASS FAIL FIXED WOULD_FIX MANUAL SKIPPED NA ERROR; do _t[$s]=0; done
	for s in "${RES_STATUS[@]}"; do _t[$s]=$((${_t[$s]} + 1)); done
}

compliance_pct() { # -> integer percent of scored controls that comply
	local -A t
	tally t
	local good=$((t[PASS] + t[FIXED]))
	local scored=$((good + t[FAIL] + t[ERROR] + t[SKIPPED] + t[WOULD_FIX]))
	((scored == 0)) && {
		echo 100
		return
	}
	echo $((good * 100 / scored))
}

print_summary() {
	local -A t
	tally t
	printf '\n%s\n' "Summary (CIS Ubuntu 24.04 v2.0.0, level $CIS_LEVEL $CIS_PROFILE, mode $CIS_MODE${CIS_DRY_RUN:+, dry-run=$CIS_DRY_RUN})"
	local s
	for s in PASS FIXED WOULD_FIX FAIL ERROR SKIPPED MANUAL NA; do
		((t[$s])) && printf '  %-10s %d\n' "$s" "${t[$s]}"
	done
	printf '  %-10s %s%%\n' "SCORE" "$(compliance_pct)"
	printf '  %-10s %s\n' "LOG" "$CIS_LOG_FILE"
	[[ $CIS_MODE == remediate && ${CIS_DRY_RUN:-no} != yes ]] &&
		printf '  %-10s %s\n' "ROLLBACK" "cis-harden rollback $CIS_RUN_ID"
	return 0
}

write_json_report() { # file
	local f=$1 i tmp
	tmp=$(mktemp "${f}.XXXXXX") || return 1
	{
		printf '{"benchmark":"CIS Ubuntu Linux 24.04 LTS Benchmark v2.0.0",'
		printf '"run_id":%s,"mode":%s,"dry_run":%s,"level":%s,"profile":%s,"host":%s,"started":%s,"duration_ms":%s,"score_pct":%s,' \
			"$(json_str "$CIS_RUN_ID")" "$(json_str "$CIS_MODE")" "$([[ ${CIS_DRY_RUN:-no} == yes ]] && echo true || echo false)" \
			"$CIS_LEVEL" "$(json_str "$CIS_PROFILE")" "$(json_str "$(hostname 2>/dev/null || echo unknown)")" \
			"$(json_str "$CIS_STARTED")" "$(($(_now_ms) - CIS_T0))" "$(compliance_pct)"
		local -A t
		tally t
		printf '"summary":{'
		local s first=1
		for s in PASS FIXED WOULD_FIX FAIL ERROR SKIPPED MANUAL NA; do
			((first)) || printf ','
			first=0
			printf '"%s":%d' "$s" "${t[$s]}"
		done
		printf '},"results":['
		for i in "${!RES_ID[@]}"; do
			((i)) && printf ','
			printf '{"id":%s,"title":%s,"type":%s,"profiles":%s,"status":%s,"duration_ms":%s,"detail":%s}' \
				"$(json_str "${RES_ID[i]}")" "$(json_str "${M_TITLE[${RES_ID[i]}]}")" "$(json_str "${M_TYPE[${RES_ID[i]}]}")" \
				"$(json_str "${M_PROF[${RES_ID[i]}]}")" "$(json_str "${RES_STATUS[i]}")" "${RES_MS[i]}" "$(json_str "${RES_DETAIL[i]}")"
		done
		printf ']}\n'
	} >"$tmp" && mv -f "$tmp" "$f"
}

# Prometheus node_exporter textfile-collector format, written atomically.
write_metrics() { # file
	local f=$1 tmp i s
	tmp=$(mktemp "${f}.XXXXXX") || return 1
	local -A t
	tally t
	local lbl="level=\"$CIS_LEVEL\",profile=\"$CIS_PROFILE\",mode=\"$CIS_MODE\""
	{
		echo "# HELP cis_compliance_ratio Share of scored CIS controls that comply."
		echo "# TYPE cis_compliance_ratio gauge"
		printf 'cis_compliance_ratio{%s} %s\n' "$lbl" "$(awk -v p="$(compliance_pct)" 'BEGIN{printf "%.2f", p/100}')"
		echo "# HELP cis_controls Number of controls per result status."
		echo "# TYPE cis_controls gauge"
		for s in PASS FIXED WOULD_FIX FAIL ERROR SKIPPED MANUAL NA; do
			printf 'cis_controls{%s,status="%s"} %d\n' "$lbl" "$s" "${t[$s]}"
		done
		echo "# HELP cis_control_compliant 1 if the control complies (PASS/FIXED), else 0."
		echo "# TYPE cis_control_compliant gauge"
		for i in "${!RES_ID[@]}"; do
			[[ ${RES_STATUS[i]} == NA ]] && continue
			printf 'cis_control_compliant{id="%s",status="%s"} %d\n' "${RES_ID[i]}" "${RES_STATUS[i]}" \
				"$([[ ${RES_STATUS[i]} =~ ^(PASS|FIXED)$ ]] && echo 1 || echo 0)"
		done
		echo "# HELP cis_run_duration_seconds Wall-clock duration of the last run."
		echo "# TYPE cis_run_duration_seconds gauge"
		printf 'cis_run_duration_seconds{%s} %s\n' "$lbl" "$(awk -v ms="$(($(_now_ms) - CIS_T0))" 'BEGIN{printf "%.3f", ms/1000}')"
		echo "# HELP cis_run_timestamp_seconds Unix time the last run finished."
		echo "# TYPE cis_run_timestamp_seconds gauge"
		printf 'cis_run_timestamp_seconds{%s} %s\n' "$lbl" "$(date +%s)"
	} >"$tmp" && chmod 0644 "$tmp" && mv -f "$tmp" "$f"
}

# Exit code: 0 compliant, 1 non-compliant (FAIL/ERROR/SKIPPED/WOULD_FIX left).
exit_code() {
	local s
	for s in "${RES_STATUS[@]}"; do
		[[ $s =~ ^(FAIL|ERROR|SKIPPED|WOULD_FIX)$ ]] && return 1
	done
	return 0
}
