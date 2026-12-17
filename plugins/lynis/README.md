# lynis plugin

Teaches Claude Code to use [Lynis](https://cisofy.com/lynis/) for compliance work. Lynis is CISOfy's open-source security auditing tool for Linux, macOS and other Unix hosts. It audits the hardening of the machine it runs on and writes a machine-readable report. This plugin was written against **Lynis 3.1.7**.

## What it adds

One skill, `lynis`. Claude uses it automatically for host-hardening and Lynis work, or you can invoke it directly:

```
/lynis:lynis audit this server, record the evidence and list what blocks our hardening baseline
```

The skill covers:
- `lynis audit system` as root or as a normal user (pentest mode), with explicit log and report paths, and a read-only profile that skips the repository refresh and the upgrade lookup;
- scoped runs with `--tests`, `--tests-from-group` and `--tests-from-category`, and accepted exceptions with `skip-test`;
- CI and cron gates. The exit code is 0 even with warnings unless the profile sets `error-on-warnings=yes`, which gives 78. Other gates read the report: hardening-index thresholds, or specific test IDs that must run and pass;
- reading `lynis-report.dat` and the log: `warning[]`, `suggestion[]`, tests executed and skipped, and why each test was skipped;
- comparing runs over time, and why the hardening index is only comparable under fixed conditions;
- mapping Lynis test IDs to CIS, NIST, SOC 2, ISO or PCI controls through a mapping you supply. Open-source Lynis has none of its own;
- `lynis show` lookups for tests, groups and settings, without overwriting an earlier report.

It also flags the cases, found in testing, where Lynis misleads:
- options placed after `show`, `audit dockerfile <file>` and the other non-audit commands are ignored, so the run writes to `~/lynis.log` and `~/lynis-report.dat`;
- a plain `lynis show …` run by a normal user rewrites `~/lynis-report.dat`, wiping the last audit;
- with Homebrew, `sudo lynis` stops at a "Security check failed … Press ENTER" prompt before it reads any option. Homebrew also ignores `/etc/lynis/custom.prf`, and keeps `custom.prf` in the versioned Cellar, where an upgrade loses it;
- a second `--profile` replaces the first;
- `compliance-standards` in the profile does nothing in the open-source edition;
- the hardening index of a scoped run is meaningless: two tests gave an index of 1;
- the screen's `[ WARNING ]` lines aren't the findings list;
- macOS shows Linux-oriented false positives (Apache modules, symlinked `/tmp`, PAM);
- `audit dockerfile` is shallow and buggy on macOS.

The skill folder contains:
- `skills/lynis/SKILL.md`: the core rules and workflows.
- `skills/lynis/references/*.md`: a command, option and profile reference, and a guide to the report format, gates and audit evidence. They're loaded only when needed.
- `skills/lynis/scripts/lynis-env.sh`: a read-only probe. It reports:
  - the binary, version and install type, and where profiles are read from;
  - whether a root run would stop at the ownership prompt;
  - how much of the test set the OS gets;
  - default output paths and earlier reports that a run would overwrite;
  - the profiles in a directory, with settings that touch the network or change the exit code.
- `skills/lynis/scripts/lynis-report.sh`: a read-only summary of a report and its log, as text or JSON. It never prints the host inventory (users, ports, addresses) that the raw report contains.

## Requirements

`lynis` must be on `PATH` or named in `LYNIS_BIN`. This plugin doesn't install it:

```bash
brew install lynis          # or: your distro's package (often older), packages.cisofy.com, or git clone https://github.com/CISOfy/lynis
```

Lynis audits the machine it runs on. A root run sees the most. A normal user's run skips the root-only tests. Neither needs network access when the profile sets `refresh-repositories=no` and `skip-upgrade-test=yes`.

Tested on macOS 27 with the Homebrew build, both as a normal user and with sudo. The sudo run hit the ownership prompt, and `</dev/null` got past it. Linux-specific behaviour was taken from the 3.1.7 source and not run: the package-manager refresh, the auditd, systemd and AppArmor/SELinux tests, and distro packages. Lynis Enterprise features (`--upload`, compliance plugins) are out of scope.

## Install

```bash
npx grc-engineering-tools install lynis
# or, in Claude Code:
/plugin marketplace add richardlzluo/grc-engineering-tools
/plugin install lynis@grc-engineering-tools
```
