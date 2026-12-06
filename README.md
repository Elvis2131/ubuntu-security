# cis-harden

`cis-harden` audits and remediates an Ubuntu 24.04 LTS host against the
**CIS Ubuntu Linux 24.04 LTS Benchmark v2.0.0**
([docs/](docs/CIS_Ubuntu_Linux_24.04_LTS_Benchmark_v2.0.0.pdf)). It is written
in Bash 5 and needs nothing beyond what a stock Ubuntu install provides.

- All **333** recommendations are registered: 318 automated and 15 manual.
  They cover Level 1 and Level 2, and the Server and Workstation profiles.
- Each automated control has an **audit**. Remediation is
  **audit → fix → re-audit**, and a control counts as `FIXED` only if the
  re-audit passes.
- Changes are **backed up per run** and can be undone with `rollback`.
- Two kinds of tests: hermetic unit tests that run in a sandbox with command
  stubs, and end-to-end tests that run as root on a real Ubuntu 24.04
  userland.

## Quick start

```bash
sudo ./cis-harden audit                       # Level 1 server, read-only
sudo ./cis-harden audit -l 2 --report r.json  # Level 2, JSON report
sudo ./cis-harden remediate -n                # dry run: show what would change
sudo ./cis-harden remediate -s 1.1.2,5.1.4    # fix, with site exceptions
sudo ./cis-harden runs                        # remediation runs with backups
sudo ./cis-harden rollback 20261206T230635-8  # undo one run
./cis-harden list -l 2                        # every control and whether it is selected
```

Exit codes: `0` compliant, `1` non-compliant, `2` usage/runtime error,
`3` another run holds the lock. Use them to gate CI pipelines or configuration
management.

### Site policy

Copy [etc/cis-harden.conf](etc/cis-harden.conf) to `/etc/cis-harden.conf` and
set the values that are specific to your site. Settings are applied in this
order of precedence: **CLI flags > config file > environment > defaults**.
`validate_config` rejects values weaker than the benchmark allows, for example
`CIS_PWQ_MINLEN=8`, before anything runs.

Some settings cannot be guessed safely. `cis-harden` leaves the following
controls as `MANUAL` until you configure them:

| Setting | Control | Why it is not guessed |
|---|---|---|
| `CIS_SSH_ALLOW_GROUPS` / `CIS_SSH_ALLOW_USERS` | 5.1.4 | A wrong value locks everyone out of SSH |
| `CIS_SSH_LISTEN_ADDRESS` | 5.1.24 | Same |
| `CIS_GRUB_PASSWORD_HASH` | 1.4.1 | Needs a `grub-mkpasswd-pbkdf2` hash |
| `CIS_UFW_ALLOW_IN` / `_OUT` | 4.x | These rules are applied *before* any default-deny policy |

## Reliability features

| Concern | Mechanism |
|---|---|
| A broken control must not break the run | Each control runs in an isolated subshell with a watchdog timeout (`CIS_CONTROL_TIMEOUT`). Crashes and timeouts are reported as `ERROR` and never counted as compliant. |
| Fixes must actually work | Every fix is verified by a fresh re-audit; caches are cleared first. |
| Changes must be reversible | Before any write, `backup` records the original file, its mode and owner, the fact that a file did not exist, or a directory it created. This also covers files that external tools rewrite (`run_mod`: `chage`, `pwconv`, `augenrules`, `ufw`, `update-grub`). `rollback` replays the records newest-first. Changes that cannot be undone automatically (package purges) are listed as `MANUAL UNDO`. |
| Changes must not lock you out | Changes are validated before they take effect: `sshd -t`, `visudo -c`, and a PAM sanity check that restores the previous stack if it fails. Controls that could disrupt workloads are skipped unless `--allow-disruptive` is given (see `cis-harden list`, marked `(d)`). |
| Re-running must be safe | All writes are atomic (temp file + `mv`) and skipped when the content is unchanged. A second `remediate` changes nothing and keeps no backup. |
| Only one run at a time | An `flock` on the state directory; a second run exits with code `3`. |
| Observability | Log file in `/var/log/cis-harden/`, JSON report (`--report`, plus `last-report.json`), and Prometheus textfile metrics (`--metrics`: compliance ratio, per-control status, duration). Metrics are written atomically. |
| Bounded resource use | Expensive probes run once per run and are shared across controls through a file cache: `dpkg` list, systemd units, `sshd -T`, modprobe config, and a single filesystem walk shared by 7.1.11–7.1.13. A Level 2 audit of all controls takes a few seconds. |
| Disk hygiene | Audit-only runs leave no state behind; only the last `CIS_KEEP_RUNS` (20) runs that have backups are kept. Service reloads run once at the end, each bounded by `CIS_HOOK_TIMEOUT`. |

## Architecture (DRY)

```
cis-harden                 CLI: options, config, preflight, lock, dispatch
data/cis_ubuntu2404_v2.0.0.tsv  manifest: id, type, profiles, title (the source of truth)
lib/core.sh                registry, selection, runner, reporting, exit codes
lib/sys.sh                 system layer: probes, caching, atomic writes, backup/rollback
lib/primitives.sh          reusable audit_X / fix_X pairs (packages, services, kernel
                           modules, sysctl, permissions, key=value config, sshd, sudo,
                           PAM, auditd rules, GRUB, dconf, ...)
lib/defaults.sh            every tunable with its CIS default, plus validation
controls/1_*.sh .. 7_*.sh  one line per recommendation, mapped to a primitive
```

A control is usually a single line:

```bash
control 5.1.20 sshd_opt PermitRootLogin eq:no no
control 1.5.11 systemd_conf coredump.conf Coredump ProcessSizeMax eq:0 0
control -d 4.1.3 ufw_default incoming 'deny|reject' deny   # -d = disruptive
```

`control ID IMPL ARGS...` binds a manifest id to the `audit_IMPL` and
`fix_IMPL` functions. Twenty generic primitives in `lib/primitives.sh`
cover most recommendations. Some families use a small table instead: the
3.3 sysctl table lists one `id key accept value` row per control. The
remaining benchmark-specific checks are small `audit_X`/`fix_X` pairs placed
next to the controls that use them. Every primitive works under a `CIS_ROOT` prefix, which
is how the unit tests run hermetically.

Result codes: `PASS`, `FAIL`, `FIXED`, `WOULD_FIX` (dry run), `MANUAL`,
`SKIPPED` (disruptive, not allowed), `NA` (not applicable, e.g. package not
installed), `ERROR`. The compliance score is calculated without `NA` and
`MANUAL` results.

## Tests

Everything runs in an Ubuntu 24.04 container, whatever the host OS:

```bash
make test          # lint + unit + integration
make lint          # bash -n + shellcheck -S warning
make unit          # 111 hermetic tests, parallel (sandbox root + PATH stubs)
make integration   # 13 end-to-end tests as root on a real 24.04 userland
```

- **Unit tests** ([tests/unit](tests/unit)):
  - [coverage.bats](tests/unit/coverage.bats): every manifest id is
    registered and every implementation exists.
  - [runner.bats](tests/unit/runner.bats): isolation, timeouts, status
    mapping, reports.
  - [sys.bats](tests/unit/sys.bats): editing, idempotency, dry run,
    backup/rollback, hooks.
  - [primitives.bats](tests/unit/primitives.bats): the primitives.
  - [controls.bats](tests/unit/controls.bats): control-specific logic.
  - [cli.bats](tests/unit/cli.bats): flags, precedence, exit codes, lock.
- **Integration tests** ([tests/integration/e2e.bats](tests/integration/e2e.bats))
  start from a deliberately insecure image and go through:
  1. baseline audit
  2. proof that the audit is read-only (filesystem snapshot diff)
  3. one cache miss per expensive probe
  4. a dry run that changes nothing
  5. remediation within time limits
  6. lockout guards held
  7. `sshd`, `sudo` and PAM still working
  8. a second run that changes nothing
  9. an audit that agrees with remediation
  10. **rollback that restores the snapshot byte for byte**

In a container some controls cannot pass, and the integration tests assert
exactly this set: there is no systemd as PID 1, `/proc/sys` is read-only,
there is no GRUB, and there are no separate partitions. On a real host these
controls remediate normally.

## Deviations and interpretation notes

- **1.5.10** (core dumps restricted): the PDF has no body for this
  recommendation. It is implemented as `* hard core 0` in
  `/etc/security/limits.d/60-cis-core.conf`. Related settings are covered by
  1.5.4 (`fs.suid_dumpable=0`) and 1.5.11–1.5.12 (systemd-coredump).
- **1.6.6**: the scripts in `/etc/update-motd.d` are held to `0755` instead
  of `0644`, because they must stay executable to work. The other motd and
  issue files are held to `0644`.
- **Unused services** are stopped and masked by default instead of purged,
  so the change can be reversed. Set `CIS_PURGE_SERVICES=yes` to purge.
- **SSH ciphers, KEX and MACs**: weak algorithms are removed through
  `/etc/ssh/sshd_config.d/00-cis-hardening.conf`, a drop-in that is loaded
  first. The benchmark wants `chacha20-poly1305` removed only on hosts
  where Terrapin (CVE-2023-48795) is unpatched. Ubuntu 24.04's OpenSSH is
  patched, so it is not in the default `CIS_SSH_WEAK_CIPHERS`. Add it there
  if your policy requires it.
  Conflicting settings in other drop-ins are commented out (outside `Match`
  blocks), not deleted.
- **Manual recommendations** print the evidence needed for review (for
  example `augenrules --check` output or the list of listening services).
  They never change the system.
