# Lynis report, gates and evidence (3.1.7)

## The report file (`lynis-report.dat`)

Plain text. The first line is `# Lynis Report`, followed by `key=value` lines. Keys ending in `[]` repeat, one line per item. The format is `report_version_major=1`, `report_version_minor=0`. A full macOS run had 876 lines.

| Key | Meaning |
|---|---|
| `lynis_version`, `report_datetime_start`, `report_datetime_end`, `auditor` | Run metadata (`--auditor` sets the auditor) |
| `os`, `os_name`, `os_fullname`, `os_version`, `os_kernel_version`, `hostname`, `hostid`, `hostid2` | Host identity |
| `test_category`, `test_group` | `all`, or the scope from `--tests-from-*` |
| `hardening_index` | 0–100, points earned × 100 / points possible over the tests that ran |
| `tests_executed`, `tests_skipped` | `\|`-separated test IDs |
| `warning[]` | `TEST-ID\|message\|details\|solution\|` (`-` when empty) |
| `suggestion[]` | Same format |
| `manual_event[]` | Items needing a human check, e.g. `AUTH-9328:03` |
| `vulnerable_packages_found`, `vulnerable_package[]` | From the package-audit tests. These need a known package manager, and root on most systems. |
| `plugin_enabled_phase1[]`, `plugins_enabled` | Plugins that ran |
| `lynis_update_available` | 0, 1, or -1 (unknown) |
| inventory keys | `home_directory[]`, `network_listen_port[]`, `network_interface[]`, `network_ipv4_address[]`, `network_mac_address[]`, `installed_package[]`, `deleted_file[]`, `real_user[]`… **sensitive** |

Screen output, report and log differ:
- The **screen** shows per-check statuses (`[ OK ]`, `[ WARNING ]`, `[ SUGGESTION ]`, `[ FOUND ]`…). Those are not the findings list. A home-directory `[ WARNING ]` line was recorded only as `suggestion[]=HOME-9304`.
- The **report** is the authoritative list of findings and metadata.
- The **log** has every test with its result and, for skipped tests, the reason:
  `Skipped test <ID> (<description>)` followed by `Reason to skip: <reason>`. Reasons include:
  - Incorrect guest OS (Linux only)
  - Prerequisites not met (ie missing tool, other type of Linux distribution)
  - This test needs root permissions
  - Requires a known package manager…
  - Skipped by profile setting (skip-test)
  - Redis/MySQL not running…

  The log also has `Reading profile/configuration <file>`, `Hardening: assigned … points`, and `Suggestion: … [test:ID] [details:…] [solution:…]`.

## Parsing without jq

```bash
R=out/lynis-report.dat
sed -n 's/^hardening_index=//p' "$R"
grep -c '^warning\[\]=' "$R"
# findings as TSV: kind, test, message, details
grep -E '^(warning|suggestion)\[\]=' "$R" | sed -E 's/^(warning|suggestion)\[\]=/\1|/' \
  | awk -F'|' '{print $1"\t"$2"\t"$3"\t"$4}'
# executed tests, one per line
sed -n 's/^tests_executed=//p' "$R" | tr '|' '\n' | grep .
# skip reasons
sed -n 's/.*Reason to skip: //p' out/lynis.log | sort | uniq -c | sort -rn
```

`bash ${CLAUDE_SKILL_DIR}/scripts/lynis-report.sh R [log] --json` gives the same data as one JSON object for jq or other tools. It omits the inventory keys.

macOS `sed` doesn't support `\|` alternation in basic regexes. Use `grep -E` or `sed -E`, as above.

## Gates

The audit exit code only tells "warnings present" (78, with `error-on-warnings=yes`) apart from "none" (0). For anything else, gate on the report:

```bash
lynis audit system --no-colors --quiet --profile audit.prf --log-file out/lynis.log --report-file out/lynis-report.dat
rc=$?
case $rc in 0|78) ;; *) echo "lynis failed (exit $rc)"; exit $rc ;; esac
awk -F= -v min=70 '/^hardening_index=/{hi=$2} /^warning\[\]=/{w++}
  END { if (hi < min || w > 0) { print "FAIL index=" hi " warnings=" w+0; exit 3 } print "PASS index=" hi }' out/lynis-report.dat
```

Tested: with index 63, 0 warnings and `min=70`, it printed `FAIL index=63 warnings=0` and exited 3.

To gate on specific controls, check the test IDs you care about against the findings, and against `tests_executed` too, because a test that didn't run produces no finding:

```bash
for id in SSH-7408 AUTH-9286 FIRE-4590; do
  sed -n 's/^tests_executed=//p' "$R" | tr '|' '\n' | grep -qx "$id" || echo "$id NOT RUN"
  grep -qE "^(warning|suggestion)\[\]=$id\|" "$R" && echo "$id FINDING"
done
```

Thresholds and baselines only make sense for one fixed **Lynis version + profile + privilege + scope**. Pin all four in CI. A brew or apt upgrade of Lynis changes tests and points.

## Scheduling and fleets

- `lynis generate systemd-units` prints a service and timer pair. For cron, use `lynis audit system --cronjob --profile … --report-file /var/log/lynis/$(date +%F).dat`.
- Lynis writes a new report each run and keeps no history. Keep dated copies, and diff the finding IDs between runs:
  `diff <(grep -E '^(warning|suggestion)\[\]=' old.dat | cut -d'|' -f1-3 | sort) <(grep -E '^(warning|suggestion)\[\]=' new.dat | cut -d'|' -f1-3 | sort)`
- For many hosts, run Lynis on each host (ssh or a configuration-management tool), fetch the `.dat` files, and summarise each with `lynis-report.sh --json`. `audit system remote` only prints instructions.

## Mapping to controls

Open-source Lynis has no framework mapping: `compliance-standards` does nothing, and "Compliance status" stays `[?]`. If the user needs results per control (CIS, NIST 800-53, SOC 2, ISO 27001, PCI DSS):

1. Get, or agree with the user on, a mapping table: `control-id, lynis-test-id(s), expectation`. **Never invent mappings.** Lynis test descriptions are short and often narrower than a control.
2. For each control, report one of:
   - **finding**: a warning or suggestion with that ID;
   - **passed**: the test ran with no finding;
   - **not assessed**: the test was skipped, with the reason from the log;
   - **manual**: no Lynis test maps to it.
3. Keep the hardening index out of control conclusions. It is a whole-host ratio.

`lynis --log-file /dev/null --report-file /dev/null show tests <ID>` gives a test's description, category, group and OS. `$(lynis show dbdir)/tests.db` lists them all as `ID:type:category:group:OS:description:`. In 3.1.7 that is 449 tests: 332 for any OS, 67 Linux-only, 17 Solaris, 11 FreeBSD, 6 OpenBSD, 5 macOS, plus a few for other systems. Controls link to `https://cisofy.com/lynis/controls/<ID>/`.

## What to keep as evidence

- `lynis-report.dat` and `lynis.log` from the same run, with `--no-colors` screen output if wanted, plus the exact command and exit code.
- The profile files used, at the version used (the log lists them).
- `lynis --version`, whether the run was root, and the host it ran on.
- A summary (`lynis-report.sh`) with every accepted exception (`skip-test`) and the reason for each.
- Remember that the raw report and log hold host inventory data (rule 12 in SKILL.md). Store them like other sensitive system data.

## Observed on macOS 27, Homebrew 3.1.7

Non-root, default profile with `refresh-repositories=no` and `skip-upgrade-test=yes`: 28 seconds; 166 tests executed, 310 skipped; hardening index 63; 0 warnings and 15 suggestions:
- `AUTH-9262`
- `FILE-6310` ×3 (`/home`, `/tmp`, `/var`)
- `NAME-4404`
- `PKGS-7398`
- `FIRE-4590`
- `HTTP-6640`, `HTTP-6643`
- `LOGG-2190`
- `TOOL-5002`
- `FILE-7524`
- `HOME-9304`
- `HRDN-7222`, `HRDN-7230`

There was also 1 manual event, `AUTH-9328:03`. Five tests were skipped for needing root:
- `BOOT-5106`
- `BOOT-5116`
- `AUTH-9229`
- `AUTH-9252`
- `FIRE-4518`

Root run of the same profile, via `sudo … </dev/null`: 19 seconds; 171 tests (the 5 above added), the same 15 suggestions and 0 warnings; hardening index **62**. `FIRE-4518` found pf disabled (0 of 3 points), and `AUTH-9252` logged `/etc/sudoers.d` as "possibly unsafe" without adding a finding. A deeper run can lower the index.

`--tests "AUTH-9262 HOME-9304"` gave `hardening_index=1`. `--tests-from-group ssh` ran SSH-7402 only, because sshd wasn't running.
