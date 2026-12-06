# shellcheck shell=bash
# Loads the framework: libraries, defaults, benchmark manifest and controls.
# Sourced by the CLI and by the test-suite.

: "${CIS_HOME:?CIS_HOME must point at the cis-harden checkout}"
CIS_MANIFEST=${CIS_MANIFEST:-$CIS_HOME/data/cis_ubuntu2404_v2.0.0.tsv}

# shellcheck source=lib/core.sh
source "$CIS_HOME/lib/core.sh"
# shellcheck source=lib/sys.sh
source "$CIS_HOME/lib/sys.sh"
# shellcheck source=lib/primitives.sh
source "$CIS_HOME/lib/primitives.sh"

cis_load_controls() {
	# shellcheck source=lib/defaults.sh
	source "$CIS_HOME/lib/defaults.sh"
	manifest_load "$CIS_MANIFEST"
	local f
	for f in "$CIS_HOME"/controls/*.sh; do
		# shellcheck disable=SC1090
		source "$f"
	done
}

# Prepare state/log/cache directories for one run.
cis_init_run() {
	CIS_RUN_ID=${CIS_RUN_ID:-$(date +%Y%m%dT%H%M%S)-$$}
	CIS_RUN_DIR=$CIS_STATE_DIR/runs/$CIS_RUN_ID
	CIS_CACHE_DIR=$CIS_RUN_DIR/cache
	CIS_BACKUP_DIR=$CIS_RUN_DIR/backup
	CIS_LOG_FILE=${CIS_LOG_FILE:-$CIS_LOG_DIR/$CIS_RUN_ID.log}
	mkdir -p "$CIS_CACHE_DIR" "$CIS_BACKUP_DIR" "$CIS_LOG_DIR" || die "cannot create state dirs under $CIS_STATE_DIR"
	chmod 0700 "$CIS_STATE_DIR" "$CIS_RUN_DIR" 2>/dev/null
	chmod 0750 "$CIS_LOG_DIR" 2>/dev/null
	[[ -e $CIS_LOG_FILE ]] || : >"$CIS_LOG_FILE"
	[[ -f $CIS_LOG_FILE ]] && chmod 0640 "$CIS_LOG_FILE"
	: >"$CIS_BACKUP_DIR/manifest"
	CIS_T0=$(_now_ms)
	CIS_STARTED=$(_ts)
	export CIS_RUN_ID CIS_RUN_DIR CIS_CACHE_DIR CIS_BACKUP_DIR CIS_LOG_FILE
}

# Drop per-run scratch space; keep backups only for runs that changed things.
cis_finish_run() {
	rm -rf "${CIS_CACHE_DIR:?}"
	rm -f "$CIS_RUN_DIR"/wf.* "$CIS_RUN_DIR"/sudo.* "$CIS_RUN_DIR"/deferred "$CIS_RUN_DIR"/*.err 2>/dev/null
	if [[ ! -s $CIS_BACKUP_DIR/manifest ]]; then
		rm -rf "$CIS_RUN_DIR"
	fi
	# Retention: keep the newest CIS_KEEP_RUNS remediation backups.
	local keep=${CIS_KEEP_RUNS:-20}
	ls -1dt "$CIS_STATE_DIR"/runs/*/ 2>/dev/null | tail -n +$((keep + 1)) | xargs -r rm -rf
	return 0
}
