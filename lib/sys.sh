# shellcheck shell=bash
# -----------------------------------------------------------------------------
# sys.sh - the only layer that touches the system.
#
#  * ROOT prefix: every path is "$ROOT/..." so unit tests run against a
#    sandbox tree (CIS_ROOT) instead of the live host.
#  * Caching: expensive probes (dpkg, systemctl, sshd -T, filesystem scans)
#    are cached in files for the duration of a run (shared across the per-
#    control subshells) and invalidated after every remediation.
#  * Mutations: write_file / set_kv / ini_set / set_perm / run are dry-run
#    aware, idempotent (no-op when already compliant) and back up the prior
#    state exactly once per run so `cis-harden rollback RUN_ID` can undo it.
# -----------------------------------------------------------------------------

ROOT=${CIS_ROOT:-}

# ------------------------------------------------------------------- caches --
cache() { # key cmd...   -> prints cached stdout of cmd
	local key=$1 f="$CIS_CACHE_DIR/$1"
	shift
	if [[ ! -f $f ]]; then
		log DEBUG "cache miss: $key"
		"$@" >"$f.$BASHPID" 2>/dev/null
		mv -f "$f.$BASHPID" "$f"
	fi
	cat "$f"
}

cache_clear() { rm -f "${CIS_CACHE_DIR:?}"/* 2>/dev/null || true; }

# ----------------------------------------------------------- system probes --
_pkg_list() { dpkg-query -W -f='${db:Status-Status} ${Package}\n' 2>/dev/null | awk '$1=="installed"{print $2}'; }

pkg_installed() { # name[|alt...]   true if any alternative is installed
	local p
	local -a alts
	IFS='|' read -ra alts <<<"$1"
	for p in "${alts[@]}"; do
		cache pkgs _pkg_list | grep -qxF -- "$p" && return 0
	done
	return 1
}

_unit_files() { systemctl list-unit-files --no-legend --no-pager 2>/dev/null | awk '{print $1, $2}'; }
_units() { systemctl list-units --all --no-legend --no-pager --plain 2>/dev/null | awk '{print $1, $3}'; }

unit_exists() { cache unit_files _unit_files | grep -q "^$1 "; }
unit_file_state() { cache unit_files _unit_files | awk -v u="$1" '$1==u{print $2; exit}'; }
unit_enabled() { [[ $(unit_file_state "$1") =~ ^(enabled|enabled-runtime|alias|indirect|linked)$ ]]; }
unit_active() { [[ $(cache units _units | awk -v u="$1" '$1==u{print $2; exit}') == active ]]; }

uid_min() {
	local v
	v=$(awk '/^[[:space:]]*UID_MIN[[:space:]]/{print $2}' "$ROOT/etc/login.defs" 2>/dev/null)
	echo "${v:-1000}"
}

# Valid login shells (from /etc/shells, excluding nologin) as an ERE.
valid_shells_re() {
	local s
	s=$(awk '/^\// && $0 !~ /nologin$/ {print}' "$ROOT/etc/shells" 2>/dev/null | sed 's/[.[\*^$/]/\\&/g' | paste -sd'|' -)
	printf '^(%s)$' "${s:-/bin/bash}"
}

# Local interactive users: "user home" lines.
interactive_users() {
	local re
	re=$(valid_shells_re)
	awk -F: -v re="$re" '$7 ~ re {print $1, $6}' "$ROOT/etc/passwd"
}

ipv6_enabled() {
	[[ -d $ROOT/proc/sys/net/ipv6 ]] || return 1
	[[ $(cat "$ROOT/proc/sys/net/ipv6/conf/all/disable_ipv6" 2>/dev/null) != 1 ]]
}

# Strip the sandbox prefix from paths for display (no-op on a live host).
_unroot() {
	if [[ -n $ROOT ]]; then sed "s#^$ROOT##; s# $ROOT/# /#g"; else cat; fi
}

# ------------------------------------------------------- value comparisons --
# vcheck VALUE CHECK  -> 0 if VALUE satisfies CHECK
#   eq:X  re:ERE  le:N  ge:N  range:A:B  ne:X  set  flag  startups:A:B:C
#   A leading "?" means an absent/empty value is acceptable.
vcheck() {
	local v=$1 c=$2
	if [[ $c == \?* ]]; then
		c=${c#\?}
		[[ -z $v ]] && return 0
	fi
	local op=${c%%:*} arg=${c#*:}
	shopt -s nocasematch
	local rc=1
	case $op in
	eq) [[ $v == "$arg" ]] && rc=0 ;;
	ne) [[ -n $v && $v != "$arg" ]] && rc=0 ;;
	re) [[ $v =~ ^($arg)$ ]] && rc=0 ;;
	set | flag) [[ -n $v ]] && rc=0 ;;
	le) [[ $v =~ ^-?[0-9]+$ ]] && ((v <= arg)) && rc=0 ;;
	ge) [[ $v =~ ^-?[0-9]+$ ]] && ((v >= arg)) && rc=0 ;;
	range) [[ $v =~ ^-?[0-9]+$ ]] && ((v >= ${arg%%:*} && v <= ${arg#*:})) && rc=0 ;;
	startups)
		local a b c2 x y z
		IFS=: read -r a b c2 <<<"$arg"
		IFS=: read -r x y z <<<"$v"
		[[ $x =~ ^[0-9]+$ && $y =~ ^[0-9]+$ && $z =~ ^[0-9]+$ ]] && ((x <= a && y <= b && z <= c2)) && rc=0
		;;
	*) log ERROR "vcheck: unknown check '$c'" ;;
	esac
	shopt -u nocasematch
	return $rc
}

# Human-readable form of a vcheck expression, for audit messages.
vdesc() {
	local c=${1#\?} op arg
	op=${c%%:*} arg=${c#*:}
	case $op in
	eq) echo "$arg" ;;
	ne) echo "not $arg" ;;
	re) echo "${arg//|/ or }" ;;
	le) echo "<= $arg" ;;
	ge) echo ">= $arg" ;;
	range) echo "${arg%%:*}..${arg#*:}" ;;
	set | flag) echo "set" ;;
	startups) echo "$arg or stricter" ;;
	*) echo "$c" ;;
	esac
}

# ------------------------------------------------------ key/value parsing --
# Shared awk: key of a line = first token after optional comment marker,
# terminated by whitespace or '='.
_AWK_KEYOF='function keyof(s,  t){ t=s; sub(/^[ \t]*#?[ \t]*/,"",t); sub(/[ \t=].*$/,"",t); return ci ? tolower(t) : t }'

# kv_get FILE KEY [ci]  -> value of the last active KEY line ("" if bare flag)
#   exit 1 if KEY is not present (active) at all.
kv_get() {
	local f=$1 k=$2 ci=${3:-0}
	[[ -f $f ]] || return 1
	awk -v K="$k" -v ci="$ci" "$_AWK_KEYOF"'
		BEGIN { if (ci) K=tolower(K) }
		/^[ \t]*#/ { next }
		keyof($0)==K { v=$0; sub(/^[ \t]*[^ \t=]+[ \t]*=?[ \t]*/,"",v); sub(/[ \t]+#.*$/,"",v); sub(/[ \t]+$/,"",v); val=v; found=1 }
		END { if (found) { print val; exit 0 } exit 1 }' "$f"
}

# ------------------------------------------------------------ mutations ------
dry() { [[ ${CIS_DRY_RUN:-no} == yes ]]; }

changed() {
	say "${CIS_DRY_RUN_PREFIX:-}$*"
	log INFO "change: $*"
}

# Record an action that cannot be undone by restoring files.
action_log() {
	dry && return 0
	printf 'action\t%s\n' "$*" >>"$CIS_BACKUP_DIR/manifest"
}

# Save state of PATH before its first modification in this run.
backup() { # path [meta|absent]
	#   file    full copy (content + mode + owner)       -> restored on rollback
	#   absent  did not exist                            -> removed on rollback
	#   meta    mode/owner only (permission fixes)       -> reset on rollback
	#   dir     directory created by us (absent before)  -> removed if empty
	# A path is copied at most once per run; a meta record never stands in for
	# a later content change (the file copy is taken then).
	local f=$1 kind=${2:-file} idx=$CIS_BACKUP_DIR/index
	dry && return 0
	grep -qxF -- "data	$f" "$idx" 2>/dev/null && return 0
	if [[ $kind == meta ]]; then
		grep -qxF -- "meta	$f" "$idx" 2>/dev/null && return 0
		[[ -e $f ]] || return 0
		printf 'meta\t%s\t%s\n' "$f" "$(stat -c '%a:%u:%g' "$f")" >>"$CIS_BACKUP_DIR/manifest"
		printf 'meta\t%s\n' "$f" >>"$idx"
		return 0
	fi
	if [[ $kind != absent ]] && [[ -e $f || -L $f ]]; then
		mkdir -p "$CIS_BACKUP_DIR/files${f%/*}"
		cp -a -- "$f" "$CIS_BACKUP_DIR/files$f"
		printf 'file\t%s\n' "$f" >>"$CIS_BACKUP_DIR/manifest"
	else
		# Record missing parent directories outermost first, so the reverse
		# replay on rollback removes them innermost first.
		local d=${f%/*} missing=()
		while [[ -n $d && ! -e $d ]]; do
			missing=("$d" "${missing[@]}")
			d=${d%/*}
		done
		((${#missing[@]})) && printf 'dir\t%s\n' "${missing[@]}" >>"$CIS_BACKUP_DIR/manifest"
		printf 'absent\t%s\n' "$f" >>"$CIS_BACKUP_DIR/manifest"
	fi
	printf 'data\t%s\n' "$f" >>"$idx"
}

# write_file PATH [MODE] < content    (atomic, idempotent, backed up)
write_file() {
	local f=$1 mode=${2:-0644} tmp
	tmp=$(mktemp "$CIS_RUN_DIR/wf.XXXXXX")
	cat >"$tmp"
	if [[ -f $f ]] && cmp -s "$tmp" "$f"; then
		rm -f "$tmp"
		return 0
	fi
	if dry; then
		changed "would write $f"
		[[ -f $f ]] && diff -u "$f" "$tmp" | sed -n '3,12p' | sed 's/^/    /'
		rm -f "$tmp"
		return 0
	fi
	backup "$f"
	mkdir -p "${f%/*}"
	local dst
	dst=$(mktemp "${f%/*}/.cis.XXXXXX")
	cat "$tmp" >"$dst" && chmod "$mode" "$dst" && chown 0:0 "$dst" 2>/dev/null
	mv -f "$dst" "$f"
	rm -f "$tmp"
	changed "wrote $f"
}

# set_kv FILE KEY VALUE [SEP] [ci]
#   Set KEY to VALUE. Re-uses the first active line (or the first commented
#   one when none is active), drops duplicate active lines, appends otherwise.
#   VALUE "@flag" writes a bare KEY (e.g. even_deny_root).
set_kv() {
	local f=$1 k=$2 v=$3 sep=${4:- = } ci=${5:-0} line
	if [[ $v == @flag ]]; then line=$k; else line="$k$sep$v"; fi
	local cur=""
	[[ -f $f ]] && cur=$(cat "$f")
	awk -v K="$k" -v L="$line" -v ci="$ci" "$_AWK_KEYOF"'
		BEGIN { if (ci) K=tolower(K) }
		NR==FNR { if ($0 !~ /^[ \t]*#/ && keyof($0)==K) active=1; next }
		keyof($0)==K {
			isc = ($0 ~ /^[ \t]*#/)
			if (!done && (!isc || !active)) { print L; done=1; next }
			if (!isc) next
		}
		{ print }
		END { if (!done) print L }' <(printf '%s\n' "$cur") <(printf '%s\n' "$cur") |
		sed -e '1{/^$/d}' | write_file "$f" "$(_mode_of "$f" 0644)"
}

# unset_kv FILE KEY [ci]  -> comment out active KEY lines
unset_kv() {
	local f=$1 k=$2 ci=${3:-0}
	[[ -f $f ]] || return 0
	kv_get "$f" "$k" "$ci" >/dev/null || return 0
	awk -v K="$k" -v ci="$ci" "$_AWK_KEYOF"'
		BEGIN { if (ci) K=tolower(K) }
		$0 !~ /^[ \t]*#/ && keyof($0)==K { print "# " $0 "  # disabled by cis-harden"; next }
		{ print }' "$f" | write_file "$f" "$(_mode_of "$f" 0644)"
}

# ini_set FILE SECTION KEY VALUE  (systemd / gdm style "[Section]" files)
ini_set() {
	local f=$1 sec=$2 k=$3 v=$4 cur=""
	[[ -f $f ]] && cur=$(cat "$f")
	awk -v S="[$sec]" -v K="$k" -v L="$k=$v" '
		function keyof(s, t){ t=s; sub(/^[ \t]*#?[ \t]*/,"",t); sub(/[ \t=].*$/,"",t); return t }
		/^[ \t]*\[/ { if (insec && !done) { print L; done=1 } insec = ($0 ~ "^[ \t]*\\[" substr(S,2,length(S)-2) "\\][ \t]*$"); if (insec) seen=1; print; next }
		insec && keyof($0)==K { if (!done) { print L; done=1 } ; next }
		{ print }
		END { if (!done) { if (!seen) print S; print L } }' <(printf '%s\n' "$cur") |
		sed -e '1{/^$/d}' | write_file "$f" "$(_mode_of "$f" 0644)"
}

_mode_of() { # path default -> current octal mode or default
	if [[ -e $1 ]]; then stat -c '%a' "$1"; else echo "$2"; fi
}

# set_perm PATH MAXMODE OWNER GROUP   ('-' leaves owner/group untouched)
#   Removes permission bits not allowed by MAXMODE (never adds bits).
set_perm() {
	local f=$1 max=$2 owner=$3 group=$4 cur new u g
	[[ -e $f ]] || return 0
	read -r cur u g < <(stat -Lc '%a %U %G' "$f")
	new=$(printf '%o' $((8#$cur & 8#$max)))
	local want_u=$u want_g=$g
	[[ $owner != - ]] && want_u=$owner
	[[ $group != - ]] && want_g=$group
	[[ $new == "$cur" && $want_u == "$u" && $want_g == "$g" ]] && return 0
	if dry; then
		changed "would set $f to mode $new owner $want_u:$want_g (was $cur $u:$g)"
		return 0
	fi
	backup "$f" meta
	[[ $want_u != "$u" || $want_g != "$g" ]] && chown "$want_u:$want_g" "$f"
	[[ $new != "$cur" ]] && chmod "$new" "$f"
	changed "set $f mode $new owner $want_u:$want_g (was $cur $u:$g)"
}

# Remove a file (backed up so rollback restores it).
remove_file() {
	local f=$1
	[[ -e $f || -L $f ]] || return 0
	if dry; then
		changed "would remove $f"
		return 0
	fi
	backup "$f"
	rm -f -- "$f"
	changed "removed $f"
}

# xrun CMD...  dry-run aware command execution with timeout + logging.
xrun() {
	if dry; then
		changed "would run: $*"
		return 0
	fi
	log INFO "run: $*"
	local rc=0
	timeout "${CIS_CMD_TIMEOUT:-600}" "$@" || rc=$?
	if ((rc)); then
		say "command failed (rc=$rc): $*"
		log WARN "command failed (rc=$rc): $*"
	else
		changed "ran: $*"
	fi
	return $rc
}

# run_mod "PATH..." CMD... : back up the host PATHs a command will modify,
# then run it - keeps command-driven changes (usermod, chage, ufw, ...)
# restorable by rollback.
run_mod() {
	local p rc=0 created=()
	for p in $1; do
		if [[ -e $ROOT$p ]]; then backup "$ROOT$p"; else created+=("$p"); fi
		# shadow-utils rewrite their "-" backup copies as a side effect
		case $p in /etc/passwd | /etc/shadow | /etc/group | /etc/gshadow) [[ -e $ROOT$p- ]] && backup "$ROOT$p-" ;; esac
	done
	shift
	xrun "$@" || rc=$?
	# Files the command created are removed on rollback.
	for p in "${created[@]}"; do [[ -e $ROOT$p ]] && backup "$ROOT$p" absent; done
	return "$rc"
}

# Deferred hooks: service reloads etc., run once at the end of remediation.
defer() { # hook-function-name
	dry && return 0
	grep -qxF -- "$1" "$CIS_RUN_DIR/deferred" 2>/dev/null || echo "$1" >>"$CIS_RUN_DIR/deferred"
}

run_deferred() {
	local h
	[[ -f $CIS_RUN_DIR/deferred ]] || return 0
	while read -r h; do
		log INFO "deferred hook: $h"
		run_isolated "$CIS_HOOK_TIMEOUT" "$CIS_RUN_DIR/hook.out" "$h" || log WARN "deferred hook $h failed (rc=$?)"
		cat "$CIS_RUN_DIR/hook.out" >>"$CIS_LOG_FILE" 2>/dev/null
	done <"$CIS_RUN_DIR/deferred"
}

# ----------------------------------------------------------------- rollback --
list_runs() {
	local d
	for d in "$CIS_STATE_DIR"/runs/*/; do
		[[ -f $d/backup/manifest ]] || continue
		printf '%s\t%s changes\n' "$(basename "$d")" "$(wc -l <"$d/backup/manifest")"
	done
}

rollback_run() { # run-id
	local id=$1 dir="$CIS_STATE_DIR/runs/$1/backup" kind path meta n=0
	[[ -f $dir/manifest ]] || die "no backup manifest for run '$id' (see: cis-harden runs)" 2
	# Newest change first.
	while IFS=$'\t' read -r kind path meta; do
		case $kind in
		file)
			if dry; then say "would restore $path"; else
				mkdir -p "${path%/*}"
				rm -rf -- "$path"
				cp -a -- "$dir/files$path" "$path" && say "restored $path"
			fi
			;;
		absent)
			if dry; then say "would remove $path"; else rm -f -- "$path" && say "removed $path (did not exist before)"; fi
			;;
		dir)
			if dry; then say "would remove directory $path if empty"; else
				rmdir -- "$path" 2>/dev/null && say "removed directory $path (did not exist before)"
			fi
			;;
		meta)
			local m u g
			IFS=: read -r m u g <<<"$meta"
			if dry; then say "would reset $path to $m $u:$g"; else
				chown "$u:$g" "$path" && chmod "$m" "$path" && say "reset $path to mode $m owner $u:$g"
			fi
			;;
		action) say "MANUAL UNDO: $path" ;;
		esac
		n=$((n + 1))
	done < <(tac "$dir/manifest")
	say "rollback of $id processed $n records."
	say "Reload affected services (sshd, auditd, sysctl --system, update-grub) or reboot to apply restored settings."
}
