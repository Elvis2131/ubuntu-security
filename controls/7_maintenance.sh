# shellcheck shell=bash
# CIS Ubuntu 24.04 v2.0.0 - Section 7: System Maintenance

# ============================================ 7.1 system file permissions
control 7.1.1 perm /etc/passwd 0644 root root
control 7.1.2 perm /etc/passwd- 0644 root root
control 7.1.3 perm /etc/group 0644 root root
control 7.1.4 perm /etc/group- 0644 root root
control 7.1.5 perm /etc/shadow 0640 root 'root|shadow'
control 7.1.6 perm /etc/shadow- 0640 root 'root|shadow'
control 7.1.7 perm /etc/gshadow 0640 root 'root|shadow'
control 7.1.8 perm /etc/gshadow- 0640 root 'root|shadow'
control 7.1.9 perm /etc/shells 0644 root root
control 7.1.10 perm '/etc/security/opasswd /etc/security/opasswd.old' 0600 root root

# One filesystem walk feeds 7.1.11, 7.1.12 and 7.1.13 (cached per run).
# Output lines: "<type> <path>" with type ww-file | ww-dir | unowned | suid
_fs_walk() {
	local mp
	findmnt -n -l -k -it "$CIS_FS_SCAN_EXCLUDE" -o TARGET 2>/dev/null | while read -r mp; do
		find "$ROOT$mp" -xdev \( -path "$ROOT/proc" -o -path "$ROOT/sys" -o -path '*/containers/storage/*' -o -path '*/docker/overlay2/*' \) -prune -o \
			\( -type f -perm -0002 -printf 'ww-file %p\n' \) -o \
			\( -type d -perm -0002 ! -perm -1000 -printf 'ww-dir %p\n' \) -o \
			\( \( -nouser -o -nogroup \) -printf 'unowned %p\n' \) -o \
			\( -type f \( -perm -4000 -o -perm -2000 \) -printf 'suid %p\n' \) 2>/dev/null
	done | sort -u
}
_fs_scan() { cache fs_walk _fs_walk | awk -v t="$1" '$1==t { sub(/^[^ ]+ /,""); print }'; }
# A walk that was killed (timeout) leaves its temp file behind and no result.
# Report that instead of repeating a scan that is known to exceed the limit.
_fs_ready() {
	if [[ ! -f $CIS_CACHE_DIR/fs_walk ]] && compgen -G "$CIS_CACHE_DIR/fs_walk.*" >/dev/null; then
		say "filesystem scan did not finish within the time limit earlier in this run; not repeated (raise the limit with: control -t, or CIS_FS_SCAN_EXCLUDE)"
		return 2
	fi
}

audit_world_writable() {
	_fs_ready || return 2
	local n
	while read -r f; do [[ -n $f ]] && bad "world-writable file: ${f#"$ROOT"}"; done < <(_fs_scan ww-file | head -50)
	while read -r f; do [[ -n $f ]] && bad "world-writable dir without sticky bit: ${f#"$ROOT"}"; done < <(_fs_scan ww-dir | head -50)
	n=$(($(_fs_scan ww-file | wc -l) + $(_fs_scan ww-dir | wc -l)))
	((n > 100)) && say "... $n findings in total"
	verdict
}
fix_world_writable() {
	_fs_ready || return 2
	local f
	while read -r f; do
		[[ -n $f ]] || continue
		if dry; then changed "would chmod o-w $f"; else
			backup "$f" meta
			chmod o-w "$f" && changed "chmod o-w $f"
		fi
	done < <(_fs_scan ww-file)
	while read -r f; do
		[[ -n $f ]] || continue
		if dry; then changed "would chmod +t $f"; else
			backup "$f" meta
			chmod +t "$f" && changed "chmod +t $f"
		fi
	done < <(_fs_scan ww-dir)
}
control -t 1800 7.1.11 world_writable

audit_unowned() {
	_fs_ready || return 2
	local f
	while read -r f; do [[ -n $f ]] && bad "no owner/group: ${f#"$ROOT"}"; done < <(_fs_scan unowned | head -50)
	verdict
}
control -t 1800 7.1.12 unowned

_suid_list() { _fs_ready && _fs_scan suid | _unroot; }
control -t 1800 7.1.13 review "Review SUID/SGID binaries against the approved list:" _suid_list

# ============================================ 7.2 local users and groups
audit_shadowed() {
	local u
	u=$(awk -F: '$2 != "x" {print $1}' "$ROOT/etc/passwd")
	[[ -z $u ]] || bad "accounts not using shadowed passwords: $(paste -sd' ' <<<"$u")"
	verdict
}
fix_shadowed() { run_mod "/etc/passwd /etc/shadow" pwconv; }
control 7.2.1 shadowed

audit_empty_pw() {
	local u
	u=$(awk -F: '$2 == "" {print $1}' "$ROOT/etc/shadow")
	[[ -z $u ]] || bad "accounts with empty password: $(paste -sd' ' <<<"$u")"
	verdict
}
fix_empty_pw() {
	local u
	for u in $(awk -F: '$2 == "" {print $1}' "$ROOT/etc/shadow"); do run_mod /etc/shadow passwd -l "$u" || return 1; done
	return 0
}
control 7.2.2 empty_pw

audit_group_exists() {
	local u
	u=$(awk -F: 'NR==FNR { g[$3]=1; next } !($4 in g) {print $1 "(gid " $4 ")"}' "$ROOT/etc/group" "$ROOT/etc/passwd")
	[[ -z $u ]] || bad "users whose primary group does not exist: $(paste -sd' ' <<<"$u")"
	verdict
}
control 7.2.3 group_exists

audit_shadow_group() {
	local m gid u
	m=$(awk -F: '$1=="shadow"{print $4}' "$ROOT/etc/group")
	[[ -z $m ]] || bad "shadow group has members: $m"
	gid=$(awk -F: '$1=="shadow"{print $3}' "$ROOT/etc/group")
	if [[ -n $gid ]]; then
		u=$(awk -F: -v g="$gid" '$4==g{print $1}' "$ROOT/etc/passwd")
		[[ -z $u ]] || bad "users with shadow as primary group: $u"
	fi
	verdict
}
fix_shadow_group() {
	sed -E 's/^(shadow:[^:]*:[^:]*:)[^:]*$/\1/' "$ROOT/etc/group" | write_file "$ROOT/etc/group" 0644
	sed -E 's/^(shadow:[^:]*:[^:]*:)[^:]*$/\1/' "$ROOT/etc/gshadow" | write_file "$ROOT/etc/gshadow" 0640
	local gid
	gid=$(awk -F: '$1=="shadow"{print $3}' "$ROOT/etc/group")
	if [[ -n $gid ]] && awk -F: -v g="$gid" '$4==g{f=1} END{exit !f}' "$ROOT/etc/passwd"; then
		say "users have shadow as primary group - change with usermod -g"
		return $R_REVIEW
	fi
}
control 7.2.4 shadow_group

# dupes FILE FIELD WHAT
audit_dupes() {
	local d
	d=$(cut -d: -f"$2" "$ROOT$1" | sort | uniq -d)
	[[ -z $d ]] || bad "duplicate $3: $(paste -sd' ' <<<"$d")"
	verdict
}
control 7.2.5 dupes /etc/passwd 3 UIDs
control 7.2.6 dupes /etc/group 3 GIDs
control 7.2.7 dupes /etc/passwd 1 "user names"
control 7.2.8 dupes /etc/group 1 "group names"

audit_home_dirs() {
	local u h own m
	while read -r u h; do
		[[ $u == root ]] && continue
		if [[ ! -d $ROOT$h ]]; then
			bad "home of $u ($h) does not exist"
			continue
		fi
		read -r own m < <(stat -Lc '%U %a' "$ROOT$h")
		[[ $own == "$u" ]] || bad "home $h of $u is owned by $own"
		((8#$m & 8#027)) && bad "home $h of $u is mode $m (max 750)"
	done < <(interactive_users)
	verdict
}
fix_home_dirs() {
	local u h
	while read -r u h; do
		[[ $u == root ]] && continue
		if [[ ! -d $ROOT$h ]]; then
			say "creating missing home $h for $u"
			dry || { mkdir -p "$ROOT$h" && chown "$u:" "$ROOT$h" && chmod 0750 "$ROOT$h" && printf 'absent\t%s\n' "$ROOT$h" >>"$CIS_BACKUP_DIR/manifest"; }
			continue
		fi
		set_perm "$ROOT$h" 0750 "$u" -
	done < <(interactive_users)
}
control 7.2.9 home_dirs

# Dot files: no .forward/.rhost(s); .netrc flagged; mode <= 0644 (.bash_history 0600);
# owned by the user and the user's primary group.
_dotfile_findings() {
	local u h f g
	while read -r u h; do
		[[ -d $ROOT$h ]] || continue
		g=$(id -gn "$u" 2>/dev/null || echo "$u")
		while IFS= read -r f; do
			case ${f##*/} in
			.forward | .rhost | .rhosts) echo "remove $u $g $f" ;;
			.netrc) echo "netrc $u $g $f" ;;
			.bash_history) echo "perm0600 $u $g $f" ;;
			*) echo "perm0644 $u $g $f" ;;
			esac
		done < <(find "$ROOT$h" -xdev -maxdepth 1 -name '.*' -type f 2>/dev/null)
	done < <(interactive_users)
}
audit_dotfiles() {
	local kind u g f
	while read -r kind u g f; do
		case $kind in
		remove) bad "${f#"$ROOT"} must not exist" ;;
		netrc) bad "${f#"$ROOT"} exists - must be site-approved" ;;
		perm0600) perm_check 0600 "$u" "$g" "$f" ;;
		perm0644) perm_check 0644 "$u" "$g" "$f" ;;
		esac
	done < <(_dotfile_findings)
	verdict
}
fix_dotfiles() {
	local kind u g f review=0
	while read -r kind u g f; do
		case $kind in
		remove) remove_file "$f" ;;
		netrc) review=1 ;;
		perm0600) perm_fix 0600 "$u" "$g" "$f" ;;
		perm0644) perm_fix 0644 "$u" "$g" "$f" ;;
		esac
	done < <(_dotfile_findings)
	((review)) && {
		say ".netrc files need a site decision"
		return $R_REVIEW
	}
	return 0
}
control -d 7.2.10 dotfiles
