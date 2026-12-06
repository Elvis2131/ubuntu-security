# shellcheck shell=bash
# status/output are set by bats `run`; CIS_* variables are read by the code under test.
# shellcheck disable=SC2154,SC2034
# Shared bats helpers: every unit test runs against a throw-away sandbox root
# (CIS_ROOT) with system commands replaced by stubs, so tests are hermetic,
# fast and never touch the host.

CIS_HOME=$(cd "$BATS_TEST_DIRNAME/../.." && pwd)
export CIS_HOME

STUBBED_CMDS=(systemctl dpkg-query sshd modprobe apt-get apt-config sysctl ufw
	pam-auth-update visudo augenrules auditctl update-grub findmnt mount usermod
	useradd chage passwd groupadd pwconv dconf aa-enforce apparmor_status ss
	aideinit pkill sudo)

setup_sandbox() {
	export CIS_ROOT=$BATS_TEST_TMPDIR/root
	export CIS_STATE_DIR=$BATS_TEST_TMPDIR/state
	export CIS_LOG_DIR=$BATS_TEST_TMPDIR/log
	export STUB_DIR=$BATS_TEST_TMPDIR/stubcfg
	export STUB_LOG=$BATS_TEST_TMPDIR/stub.log
	mkdir -p "$CIS_ROOT"/{etc/{ssh/sshd_config.d,sysctl.d,modprobe.d,security,pam.d,audit/rules.d,sudoers.d,default,profile.d},proc/sys,usr/share/pam-configs,var/log,home,root}
	mkdir -p "$STUB_DIR" "$BATS_TEST_TMPDIR/bin"
	: >"$STUB_LOG"
	local c
	for c in "${STUBBED_CMDS[@]}"; do ln -sf "$CIS_HOME/tests/stubs/stub" "$BATS_TEST_TMPDIR/bin/$c"; done
	export PATH="$BATS_TEST_TMPDIR/bin:$PATH"
	# Minimal identity files.
	printf '%s\n' 'root:x:0:0:root:/root:/bin/bash' 'daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin' \
		'alice:x:1000:1000:Alice:/home/alice:/bin/bash' >"$CIS_ROOT/etc/passwd"
	printf '%s\n' 'root:x:0:' 'daemon:x:1:' 'shadow:x:42:' 'alice:x:1000:' >"$CIS_ROOT/etc/group"
	printf '%s\n' 'root:!:19000:0:99999:7:::' 'daemon:*:19000:0:99999:7:::' \
		'alice:$6$salt$hash:19000:0:99999:7:::' >"$CIS_ROOT/etc/shadow"
	printf '%s\n' /bin/sh /bin/bash /usr/bin/bash >"$CIS_ROOT/etc/shells"
	printf '%s\n' 'UID_MIN 1000' 'PASS_MAX_DAYS 99999' >"$CIS_ROOT/etc/login.defs"
	printf 'ID=ubuntu\nVERSION_ID="24.04"\n' >"$CIS_ROOT/etc/os-release"
}

# Load the framework (libraries + defaults + manifest + all controls).
load_cis() {
	setup_sandbox
	# shellcheck source=../lib/load.sh
	source "$CIS_HOME/lib/load.sh"
	cis_load_controls
	CIS_MODE=${CIS_MODE:-audit}
	CIS_LOG_FILE=$BATS_TEST_TMPDIR/test.log
	cis_init_run
}

# stub CMD [ARG1 [ARG2]] < output     |   stub_rc RC CMD [ARG1 [ARG2]]
stub() {
	local k=$1
	[[ $# -ge 2 ]] && k+=".$2"
	[[ $# -ge 3 ]] && k+=".$3"
	cat >"$STUB_DIR/$k.out"
}
stub_rc() {
	local rc=$1 k=$2
	[[ $# -ge 3 ]] && k+=".$3"
	[[ $# -ge 4 ]] && k+=".$4"
	echo "$rc" >"$STUB_DIR/$k.rc"
}
stub_calls() { grep -c "^$1 " "$STUB_LOG" || true; }
stub_called_with() { grep -qF -- "$1" "$STUB_LOG"; }

# Packages "installed" in the sandbox.
installed_pkgs() { printf 'installed %s\n' "$@" | stub dpkg-query; }

# Run an audit/fix the way the runner does (in a subshell, verdict reset).
audit() { (
	_bad=0 impl=$1
	shift
	"audit_$impl" "$@"
); }
fix() { (
	_bad=0 impl=$1
	shift
	"fix_$impl" "$@"
); }

# Assertions (bats-core without bats-assert).
assert_status() { # expected
	[[ $status -eq $1 ]] || {
		echo "expected status $1, got $status; output:"$'\n'"$output" >&2
		return 1
	}
}
assert_contains() { # haystack needle
	[[ $1 == *"$2"* ]] || {
		echo "expected to find: $2"$'\n'"in: $1" >&2
		return 1
	}
}
refute_contains() {
	[[ $1 != *"$2"* ]] || {
		echo "did not expect: $2"$'\n'"in: $1" >&2
		return 1
	}
}
file_mode() { stat -c '%a' "$1"; }
