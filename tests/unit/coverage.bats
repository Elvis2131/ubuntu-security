#!/usr/bin/env bats
# Benchmark coverage: the manifest generated from the CIS PDF is the contract.
# Every recommendation must be implemented exactly once, with the profile
# applicability stated in the document.

load ../helpers

setup() { load_cis; }

@test "manifest holds all 333 recommendations of CIS Ubuntu 24.04 v2.0.0" {
	[[ ${#M_IDS[@]} -eq 333 ]]
	local auto=0 manual=0 id
	for id in "${M_IDS[@]}"; do
		[[ ${M_TYPE[$id]} == automated ]] && auto=$((auto + 1)) || manual=$((manual + 1))
	done
	[[ $auto -eq 318 && $manual -eq 15 ]]
}

@test "every recommendation has exactly one implementation" {
	local id missing=()
	for id in "${M_IDS[@]}"; do
		[[ -n ${C_IMPL[$id]:-} ]] || missing+=("$id")
	done
	[[ ${#missing[@]} -eq 0 ]] || {
		echo "not implemented: ${missing[*]}" >&2
		false
	}
	[[ ${#C_IDS[@]} -eq ${#M_IDS[@]} ]]
}

@test "registering an id twice or an unknown id is rejected" {
	run control 1.1.1.1 kmod cramfs fs
	assert_status 2
	assert_contains "$output" "registered twice"
	run control 9.9.9 kmod x fs
	assert_status 2
	assert_contains "$output" "not in the benchmark manifest"
}

@test "every registered implementation has an audit function" {
	local id
	for id in "${C_IDS[@]}"; do
		declare -F "audit_${C_IMPL[$id]}" >/dev/null || {
			echo "$id: audit_${C_IMPL[$id]} missing" >&2
			false
		}
	done
}

@test "every automated control is remediable or explicitly needs site input" {
	# Automated recommendations without fix_* must be on this reviewed list
	# (site decisions / partitioning / account investigations).
	local allowed=" 5.4.1.6 5.4.2.1 5.4.2.2 5.4.2.3 5.4.2.5 7.1.12 7.2.3 7.2.5 7.2.6 7.2.7 7.2.8 "
	local id bad=()
	for id in "${C_IDS[@]}"; do
		[[ ${M_TYPE[$id]} == automated ]] || continue
		declare -F "fix_${C_IMPL[$id]}" >/dev/null && continue
		[[ $allowed == *" $id "* ]] || bad+=("$id")
	done
	[[ ${#bad[@]} -eq 0 ]] || {
		echo "automated controls without remediation: ${bad[*]}" >&2
		false
	}
}

@test "profile data matches the benchmark document" {
	[[ ${M_PROF[1.1.1.1]} == L1S,L1W ]]
	[[ ${M_PROF[1.1.1.10]} == L1S,L2W ]] # usb-storage: L1 server, L2 workstation
	[[ ${M_PROF[2.1.23]} == L2S ]]       # X server: level 2 server only
	[[ ${M_PROF[3.1.2]} == L1S ]]        # wireless: server only
	[[ ${M_PROF[3.3.1.1]} == L1W,L2S ]]
	[[ ${M_PROF[4.1.4]} == L2S,L2W ]]
	[[ ${M_TYPE[5.3.3.2.3]} == manual ]]
	[[ ${M_TITLE[5.1.20]} == "Ensure sshd PermitRootLogin is disabled" ]]
}

@test "level/profile selection: level 2 is a superset of level 1" {
	local id l1=0 l2=0
	CIS_PROFILE=server CIS_LEVEL=1
	for id in "${C_IDS[@]}"; do control_selected "$id" && l1=$((l1 + 1)); done
	CIS_LEVEL=2
	for id in "${C_IDS[@]}"; do control_selected "$id" && l2=$((l2 + 1)); done
	[[ $l1 -gt 200 && $l2 -gt $l1 ]]
	CIS_LEVEL=1
	for id in "${C_IDS[@]}"; do
		if control_selected "$id"; then
			CIS_LEVEL=2 control_selected "$id" || {
				echo "$id selected at L1 but not L2" >&2
				false
			}
		fi
	done
}

@test "profile selection honours server vs workstation applicability" {
	CIS_LEVEL=1 CIS_PROFILE=server
	control_selected 3.1.2           # wireless: L1 server
	control_selected 1.1.1.10        # usb-storage: L1 server
	! control_selected 3.3.1.1       # ip_forward: L2 server
	CIS_PROFILE=workstation
	! control_selected 3.1.2         # not applicable to workstations
	! control_selected 1.1.1.10      # L2 workstation
	control_selected 3.3.1.1         # L1 workstation
}

@test "--only and --skip accept ids and section prefixes" {
	CIS_LEVEL=2 CIS_PROFILE=server CIS_ONLY=5.1
	control_selected 5.1.20
	! control_selected 5.2.1
	! control_selected 1.5.1         # 5.1 must not match 1.5.1
	CIS_ONLY="" CIS_SKIP="1.1.1,6.2.3.29"
	! control_selected 1.1.1.6
	! control_selected 6.2.3.29
	control_selected 6.2.3.28
	control_selected 1.1.2.1.1
}

@test "disruptive controls are flagged (lockout / workload risk)" {
	local id
	for id in 1.1.1.6 1.1.1.7 4.1.2 4.1.3 4.1.4 5.1.24 5.2.4 6.2.3.29 1.4.1; do
		[[ ${C_FLAGS[$id]} == *d* ]] || {
			echo "$id should be disruptive" >&2
			false
		}
	done
}
