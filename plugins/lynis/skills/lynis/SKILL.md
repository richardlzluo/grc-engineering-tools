---
name: lynis
description: Use Lynis (CISOfy, the `lynis` CLI) to audit the security hardening of a Linux, macOS or other Unix host. Covers `lynis audit system` run privileged or non-privileged (pentest mode), scoped runs (`--tests`, `--tests-from-group`, `--tests-from-category`), custom profiles (`.prf`: skip-test, error-on-warnings, a read-only setup without repository refresh or upgrade checks), and the machine-readable report (`lynis-report.dat`: warning[], suggestion[], hardening_index, tests executed and skipped) and log as audit evidence. Also covers CI and cron gates with correct exit codes (78 only with error-on-warnings), tracking the hardening index between runs, mapping Lynis test IDs (AUTH-9262, SSH-7408…) to framework controls through a mapping the user supplies, and `lynis show` lookups. Use whenever a task mentions lynis, a hardening index, a host or server hardening audit, CIS-style checks of a Linux/macOS machine itself, or evidence that a server's OS configuration was reviewed.
argument-hint: "[what to do, e.g. 'audit this server, record the evidence and list what blocks our hardening baseline']"
allowed-tools: Bash(bash ${CLAUDE_SKILL_DIR}/scripts/lynis-env.sh*), Bash(bash ${CLAUDE_SKILL_DIR}/scripts/lynis-report.sh*), Bash(lynis --version*), Bash(lynis -V*), Bash(lynis --help*), Bash(lynis --log-file /dev/null --report-file /dev/null show *)
---

# lynis

Written against **Lynis 3.1.7** (released 2026-06-25). It was tested on macOS 27 with the Homebrew build, both as a normal user and with sudo. Linux-specific behaviour comes from the 3.1.7 source.

If the user typed `/lynis:lynis <request>`, treat `$ARGUMENTS` as the task.

## 1. Check the environment first

```bash
bash ${CLAUDE_SKILL_DIR}/scripts/lynis-env.sh [dir]
```

It reports:
- the binary, its version and how it was installed. That decides where `default.prf` and `custom.prf` are read from.
- whether this is a root run, and whether `sudo lynis` will stop at an ownership prompt.
- the OS and how much of the test set applies to it.
- the default log and report paths, and any earlier report there that an audit would overwrite.
- leftover PID files.
- the profiles in `dir`, with settings that change a run or touch the network.
- Dockerfiles and saved reports in `dir`.

It never runs an audit.

If `lynis` is missing, don't install it yourself. Point the user to `brew install lynis`, their distro package (often old, so check the version), packages.cisofy.com, or `git clone https://github.com/CISOfy/lynis` and run `./lynis` from the checkout.

**Lynis audits the machine it runs on.** Confirm with the user which host it is, and whether a root run is wanted, before you start. As root it reads shadow files, sudoers and every home directory.

## 2. The commands

```bash
mkdir -p out
# Read-only, reproducible audit; the report and log become the evidence
lynis audit system --no-colors --profile audit.prf \
  --log-file out/lynis.log --report-file out/lynis-report.dat > out/lynis-screen.txt 2>&1; echo "exit=$?"

# Privileged run (full test set). With a Homebrew install, add </dev/null (rule 4)
sudo lynis audit system --no-colors --profile audit.prf --log-file out/lynis.log --report-file out/lynis-report.dat </dev/null
sudo chown "$USER" out/lynis.log out/lynis-report.dat      # root writes them mode 640

# Scoped runs (rule 6: hardening index not comparable)
lynis audit system --tests "SSH-7408 AUTH-9262" ...
lynis audit system --tests-from-group "ssh authentication" ...   # groups: lynis show groups

bash ${CLAUDE_SKILL_DIR}/scripts/lynis-report.sh out/lynis-report.dat out/lynis.log [--json]
```

A minimal read-only `audit.prf` for evidence runs:

```
refresh-repositories=no      # else, as root on apt/apk systems: apt-get update / apk update
skip-upgrade-test=yes        # else: DNS TXT lookup of lynis-latest-version.cisofy.com
error-on-warnings=yes        # exit 78 when a warning[] is reported
machine-role=server          # or workstation / personal
#skip-test=HTTP-6640         # an accepted exception: record the reason in your evidence
```

For lookups, put the output options **before** `show`, or a normal user's `~/lynis-report.dat` gets truncated:
`lynis --log-file /dev/null --report-file /dev/null show tests SSH-7408` (also `show groups`, `show categories`, `show settings`, `show profiles`).

Read `references/commands.md` for every command, option, profile key and exit code. Read `references/report-and-evidence.md` before you parse a report, gate CI, track the index over time or map findings to controls.

## 3. Rules that prevent most failures

1. **The exit code says almost nothing.** An audit exits **0** whatever it finds, unless the profile sets `error-on-warnings=yes`. There is no CLI flag for it. With it, the audit exits **78** when at least one `warning[]` is reported. Suggestions never change the exit code. Other codes: 64 for an unknown option, 1 for a fatal error (missing profile, missing Dockerfile, `audit` with no target), 65 and 66 for a bad plugin directory. To gate on anything else (index threshold, specific test IDs), parse `lynis-report.dat`.
2. **Always pass `--log-file` and `--report-file`.** Without them a normal user writes `~/lynis.log` and `~/lynis-report.dat`, and root writes `/var/log/…`. **Any `lynis show …` run by a normal user also rewrites `~/lynis-report.dat`** with a stub, wiping the last audit. `--no-log` covers only the log. Lynis refuses to run if either path is a symlink.
3. **Options go before the command, except for `audit system`.** Parsing stops at `audit dockerfile <file>`, `show`, `generate`, `configure` and `update`. Anything after them is ignored or treated as an argument. `lynis audit dockerfile Dockerfile --log-file x` wrote to `~/lynis.log` and ignored the flag. Only `audit system` accepts options on both sides.
4. **Privilege changes the result.** A normal user runs in pentest mode automatically: root-only tests are skipped and listed at the end of the screen output ("Skipped tests due to non-privileged mode"). Index and findings then differ from a root run. When Lynis's include files aren't owned by root, as with **Homebrew** or a user's git clone, **`sudo lynis` stops at "[X] Security check failed … Press ENTER"** before it reads any option, `--quiet` and `--cronjob` included. Check that the files are trusted (from brew or a verified release), then run with `</dev/null`. That run went through, as Normal mode, with exit 0. Root writes its log and report with mode 640, so `chown` them before you read them as yourself.
5. **Profiles.** `default.prf` (never edit it) and `custom.prf` are loaded from the install's profile directory. Upstream that is `/usr/local/etc/lynis /etc/lynis /usr/local/lynis`. **Homebrew rewrites it to the versioned Cellar directory**, so `/etc/lynis/custom.prf` is ignored and a Cellar `custom.prf` is lost on upgrade. Keep the profile in the repo and pass `--profile`. `--profile` takes **one** value: pass several files as one quoted, space-separated argument. A second `--profile` replaces the first. `--usecwd` only works from a Lynis source checkout. With a brew install it fails on missing `./include`. `skip-test=ID` (or `ID:subtest`) removes a test, and the log records "Skipped by profile setting (skip-test)".
6. **The hardening index is a ratio, not a score.** It is points earned out of points possible, over the tests that ran. It is **not comparable** across privileged and non-privileged runs, OSes, profiles or Lynis versions, nor with `--tests` or `--tests-from-group` (two tests gave an index of **1**). A root run isn't simply "better". On the same Mac, root ran 171 tests against 166 for the normal user, and scored **62 against 63**, because pf turned out to be disabled (0 of 3 points). Compare only runs with the same Lynis version, profile, privilege and scope, and record all four with the number.
7. **Open-source Lynis does no compliance mapping.** `compliance-standards=cis,hipaa,iso27001,pci-dss` is accepted but no test reports against it, so "Compliance status" always shows `[?]`. To report against CIS, NIST, SOC 2, ISO or PCI, use a mapping of test IDs to controls that the **user supplies or approves**. Never invent one. `lynis show tests` and `db/tests.db` give each test's group and description.
8. **Count from the report, not the screen.** The screen's `[ WARNING ]` and `[ SUGGESTION ]` statuses are per check. The record is `warning[]=` and `suggestion[]=` in the report: `TEST-ID|message|details|solution|`. One "Permissions of home directories [ WARNING ]" line appeared only as `suggestion[]=HOME-9304`. `tests_executed` and `tests_skipped` are `|`-separated lists, and the log gives each skip reason ("Incorrect guest OS", "Prerequisites not met", "This test needs root permissions", "Skipped by profile setting").
9. **No findings isn't proof of hardening.** About 450 tests exist. On macOS as a normal user, 166 ran and 310 were skipped: other OS, software not installed, or root needed. A quiet run that skipped SSH, firewall and auditd tests says nothing about them. Report what ran.
10. **macOS gives Linux-oriented false positives.** Examples: `HTTP-6640` and `HTTP-6643` (Apache modules, because macOS ships an `httpd` config even with Apache off), `FILE-6310` (`/home`, `/tmp` and `/var` are symlinks by design) and `AUTH-9262` (a PAM password-quality module). Newer macOS versions print "Unknown macOS version", and end-of-life shows UNKNOWN. Review each finding before reporting it as a gap.
11. **`audit dockerfile` is shallow.** Every finding has the test ID `dockerfile`. It missed an `ENV AWS_SECRET_ACCESS_KEY=…` and `EXPOSE 22`. On macOS a BSD-grep incompatibility gives a false "No maintainer found", and one suggestion comes out with its fields shifted (message in the ID field, `UNKNOWN` as the message). It does honour `error-on-warnings` (exit 78). For Dockerfiles use trivy, checkov or conftest. Use Lynis for hosts.
12. **The report is sensitive.** It lists users' home directories, listening ports, IP and MAC addresses, installed software and open deleted files. Summarise it with `lynis-report.sh` and share the summary. Ask before attaching the raw `.dat` or log to a ticket. `--upload` and `upload=yes` send it to a Lynis Enterprise server.
13. **`audit system remote <host>` runs nothing.** It prints a scp/ssh plan for a git checkout of Lynis. Its retrieval step assumes `/tmp/lynis-report.dat`, which is wrong for a non-root run (rule 2). Run Lynis on the target yourself (ssh, Ansible, cron) with explicit `--report-file`, then collect the files.

## 4. Reference files

- `${CLAUDE_SKILL_DIR}/references/commands.md`: every command, option and alias in 3.1.7; option-order rules; profile keys (skip-test, config-data sysctl checks, permfile/permdir, plugins); install layouts and search paths; exit codes; network use; the PID file.
- `${CLAUDE_SKILL_DIR}/references/report-and-evidence.md`: report.dat format and keys; parsing with awk/jq-less shell; the hardening index; skip reasons from the log; CI, cron and fleet gates; tracking runs over time; mapping test IDs to controls; what to keep as audit evidence; the macOS results observed.

## 5. Reporting back

Report:
- the exact command, whether it ran as root, the exit code, and the profile(s) used (the log's `Reading profile/configuration` lines);
- Lynis version, OS, scan start and end, and the scope (category, group, `--tests`);
- the hardening index, with the conditions it is comparable under (rule 6);
- every `warning[]` and `suggestion[]` by test ID, with details and solution, and your judgement where a finding is a false positive for this OS (rule 10);
- what didn't run: root-only skips, profile skips, and the main groups skipped as other-OS or missing software;
- `manual_event[]` items that need a human check;
- framework controls only through a mapping the user supplied or approved.
