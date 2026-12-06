# shellcheck shell=bash
# CIS Ubuntu 24.04 v2.0.0 - Section 4: Host Based Firewall (ufw)
#
# Lockout guard: before enabling ufw or setting a default deny, the allow rules
# from CIS_UFW_ALLOW_IN (default: ssh) / CIS_UFW_ALLOW_OUT are applied first.

control 4.1.1 pkg_installed ufw

UFW_FILES="/etc/default/ufw /etc/ufw/ufw.conf /etc/ufw/user.rules /etc/ufw/user6.rules"

_ufw_status() { ufw status verbose 2>/dev/null; }
_ufw_default() { # incoming|outgoing|routed -> policy word
	local p
	p=$(cache ufw_status _ufw_status | awk -F'Default: ' '/^Default:/{print $2}' | tr ',' '\n' |
		awk -v d="($1)" 'index($0,d){print $1}')
	if [[ -z $p ]]; then # ufw inactive: read the persisted policy
		local var
		case $1 in incoming) var=INPUT ;; outgoing) var=OUTPUT ;; routed) var=FORWARD ;; esac
		p=$(awk -F= -v k="DEFAULT_${var}_POLICY" '$1==k{gsub(/"/,"",$2); print $2}' "$ROOT/etc/default/ufw" 2>/dev/null)
		case $p in DROP) p=deny ;; REJECT) p=reject ;; ACCEPT) p=allow ;; esac
	fi
	echo "$p"
}
_ufw_allow_rules() { # in|out
	local r list
	if [[ $1 == in ]]; then list=$CIS_UFW_ALLOW_IN; else list=$CIS_UFW_ALLOW_OUT; fi
	for r in $list; do
		run_mod "$UFW_FILES" ufw allow "$1" "$r" || return 1
	done
}

audit_ufw_enabled() {
	pkg_installed ufw || {
		bad "ufw not installed"
		verdict
		return
	}
	unit_enabled ufw.service || bad "ufw.service is not enabled"
	unit_active ufw.service || bad "ufw.service is not active"
	cache ufw_status _ufw_status | grep -q '^Status: active' || bad "ufw is not active"
	verdict
}
fix_ufw_enabled() {
	_ufw_allow_rules in || return 1
	xrun systemctl unmask ufw.service
	xrun systemctl --now enable ufw.service || return 1
	run_mod "$UFW_FILES" ufw --force enable || return 1
	action_log "ufw enabled (undo: ufw disable)"
}
control -d 4.1.2 ufw_enabled

# ufw_default DIRECTION ACCEPT_ERE POLICY
audit_ufw_default() {
	local p
	p=$(_ufw_default "$1")
	[[ $p =~ ^($2)$ ]] || bad "ufw default $1 policy is '${p:-unknown}' (expected $2)"
	verdict
}
fix_ufw_default() {
	case $1 in
	incoming) _ufw_allow_rules in || return 1 ;;
	outgoing) _ufw_allow_rules out || return 1 ;;
	esac
	run_mod "$UFW_FILES" ufw default "$3" "$1" || return 1
	action_log "ufw default $1 set to $3"
}
control -d 4.1.3 ufw_default incoming 'deny|reject' deny
control -d 4.1.4 ufw_default outgoing 'deny|reject' deny
control 4.1.5 ufw_default routed 'disabled|deny|reject' disabled
