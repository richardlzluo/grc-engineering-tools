# Lynis 3.1.7: commands, options, profiles

Taken from `lynis --help`, `lynis show help <cmd>`, `lynis show options`, the man page, and `include/parameters` and `include/profiles` in the 3.1.7 source. Behaviour marked *observed* was seen on macOS with the Homebrew build. *source* marks behaviour read from the code only.

## Commands

| Command | What it does |
|---|---|
| `audit system [options]` | Local host audit, the main use. Runs as the current user. Non-root means pentest mode. |
| `audit system remote <host> [options]` | **Prints** a 6-step scp/ssh plan for a git checkout of Lynis. Runs nothing. |
| `audit dockerfile <file>` | Static Dockerfile checks (image tag, maintainer, ENTRYPOINT, USER, ADD downloads, installed packages). Options must come **before** `audit`. |
| `show <item>` | Lookups: `categories changelog [ver] commands dbdir details <TEST-ID> environment eol groups help hostids includedir language license logfile man options os pidfile plugindir profiles release releasedate report settings [--brief --nocolors] tests [TEST-ID\|skipped] version workdir` |
| `update info` / `update check` | Version status, from a DNS TXT lookup of `lynis-latest-version.cisofy.com`. `check` prints `status=up-to-date`. |
| `generate hostids [--save]` | Random hostid and hostid2. `--save` writes them (*source*). |
| `generate systemd-units` | Prints systemd service and timer units for a scheduled audit. |
| `configure settings …` | Edits `custom.prf`. "No help available yet", and with no `custom.prf` it says so and stops (*observed*). Edit the profile by hand. |
| `upload-only` | Uploads an existing report to Lynis Enterprise. Takes no other options. |

`lynis show details <TEST-ID>` prints that test's section from the **log file**. Point it at your log with the option first: `lynis --log-file out/lynis.log --report-file /dev/null show details SSH-7408`.

## Option order (*observed* and *source*)

The parser walks the arguments left to right and **stops** (`break`) at `audit dockerfile <file>`, `audit system remote <host>`, `show`, `generate`, `configure` and `update`. Everything after those goes to the helper as arguments, or is dropped. Only `audit system` keeps parsing, so options work on both sides of it. Safe habit: `lynis <options> <command>`.

## Options (`audit system`)

| Option (aliases) | Effect |
|---|---|
| `--auditor "Name"` | Name recorded as `auditor=` in the report |
| `--profile <file>` | Extra profile(s), loaded **after** default.prf and custom.prf. One value: several files go in one quoted, space-separated string. A repeated `--profile` replaces the earlier one. A missing file is fatal (exit 1). |
| `--log-file <f>` (`--logfile`) | Log path. Default: `/var/log/lynis.log` (root), `~/lynis.log` (user). |
| `--report-file <f>` | Report path. Default: `/var/log/lynis-report.dat` (root), `~/lynis-report.dat` (user). |
| `--no-log` (`--nolog`) | Log to /dev/null. The report is still written. |
| `--tests "ID ID"` | Only these test IDs (quote the list) |
| `--tests-from-group "g g"` | Only these groups (`lynis show groups`: accounting, authentication, banners, boot_services, containers, crypto, databases, dns, file_integrity, file_permissions, filesystems, firewalls, hardening, homedirs, insecure_services, kerberos, kernel, kernel_hardening, ldap, logging, mac_frameworks, mail_messaging, malware, memory_processes, nameservices, networking, php, ports_packages, printers_spoolers, scheduling, shells, snmp, squid, ssh, storage, storage_nfs, system_integrity, time, tooling, usb, virtualization, webservers) |
| `--tests-from-category <c>` | `performance`, `privacy` or `security` |
| `--pentest` (`--pen-test`) | Non-privileged mode. Automatic for non-root, and ignored for root (root resets it). |
| `--forensics` | Forensics on a running or mounted system. Use with `--rootdir <dir>`. |
| `--rootdir <dir>` (`--root-dir`) | Root of a mounted system to audit (*source*) |
| `--bindirs "dirs"` | Where to look for binaries, e.g. a mounted system's (*source*) |
| `--cronjob` (`--cron`, `--cron-job`) | No colours, no pauses, quick |
| `--quick` / `-Q` | Don't wait for keypresses (the default) |
| `--wait` | Pause between sections |
| `--quiet` / `-q` / `--silent` | No screen output (implies quick) |
| `--warnings-only` | Quiet, except the warning lines |
| `--no-colors` (`--nocolors`, `--no-colour`) | Plain output. Use it for anything you save. |
| `--reverse-colors` | For light terminals |
| `--verbose` / `--debug` / `--developer` / `--devops` | More output. `--developer` also does strict test checks. |
| `--no-plugins` (`--skip-plugins`) | Skip plugins (the open-source build ships `pam` and `systemd`) |
| `--plugindir <path>` | Plugin directory. A trailing slash exits 65; a missing directory exits 66. |
| `--slow-warning <sec>` | Threshold for "slow test" notices (default 10) |
| `--upload` | Upload the report to Lynis Enterprise (`upload-server` in the profile) |
| `--usecwd` | Use `./include`, `./db` and `./*.prf`. Works only from a Lynis source checkout. |
| `--version` / `-V`, `--help` / `-h`, `--man` | Info. `--man` needs `lynis.8` in the CWD; otherwise use `man lynis`. |

Deprecated options exit with a message: `-c`/`--check-all` (use `audit system`), `--info`/`--check-update` (use `update info`), `--dump-options` (use `show options`), `--license-key` (put it in the profile), `--view-categories` (use `show categories`).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Normal end, **including audits with warnings and suggestions**, unless error-on-warnings is set |
| 78 | `error-on-warnings=yes` in a profile, and at least one `warning[]` (audit system and audit dockerfile, both *observed*) |
| 64 | Unknown option, or no command (`lynis` alone, `lynis audit system --bogus`) |
| 1 | Fatal: profile not found, Dockerfile not found, `audit` without a target, security-check failures, a symlinked PID/log/report file |
| 65 | Plugin dir with a trailing slash; "incorrect data" (man page) |
| 66 | Plugin dir doesn't exist; no default profile found |

## Profiles

Lynis reads `default.prf`, then `custom.prf` from the first directory where each is found, then the `--profile` files. The last value wins. The log lists them as `Reading profile/configuration <path>`, and `lynis show profiles` shows what was found.

Search paths:
- Upstream, git or tarball: `/usr/local/etc/lynis /etc/lynis /usr/local/lynis`, or `.` with `--usecwd`.
- Homebrew: **only** `$(brew --prefix)/Cellar/lynis/<version>`. Homebrew rewrites `tPROFILE_TARGETS`, and the include, DB and plugin paths, to the Cellar.

Syntax is `key=value`, one per line, with `#` for comments. Lynis validates profile lines strictly and refuses odd characters.

Keys that matter for audits:

| Key | Default | Notes |
|---|---|---|
| `error-on-warnings` | no | Set yes for exit 78 on warnings. There is no CLI flag. |
| `refresh-repositories` | yes | As root: runs `apt-get update`, `apk update`, `emerge-webrsync` or `pkg audit -F` before the vulnerable-package tests (*source*). Set no for read-only runs. |
| `skip-upgrade-test` | no | yes skips the DNS lookup of the latest version |
| `skip-test` | — | `skip-test=SSH-7408` or `skip-test=SSH-7408:permitrootlogin`, one per line. `lynis show tests skipped` lists them. |
| `machine-role` | server | `server`, `workstation` or `personal`. Changes some expectations. |
| `test-scan-mode` | full | `light`, `normal` or `full` |
| `ssl-certificate-paths`, `ssl-certificate-paths-to-ignore` | see default.prf | colon-separated |
| `ignore-home-dir` | — | Skip a home directory in home-dir checks |
| `if_promisc:<iface>:<desc>:` | — | Accept a promiscuous interface |
| `config-data=sysctl;<key>;<expected>;<points>;<desc>;<cmd>;<solution>;category:<c>;` | many | The sysctl hardening checks (KRNL-6000). Add your own keys or override values. |
| `permfile=<file>:<perms>:<owner>:<group>:WARN\|NOTICE:` / `permdir=…` | many | File and directory permission checks (FILE-7524) |
| `plugin=<name>` / `disable-plugin=<name>` | list | The open-source build ships `pam` and `systemd` (phase 1). The others are Enterprise. |
| `compliance-standards` | cis,hipaa,iso27001,pci-dss | **No effect in open-source Lynis.** No test emits compliance findings. |
| `upload`, `upload-server`, `upload-options`, `license-key`, `hostid`, `hostid2`, `tags`, `system-groups`, proxy-* | — | Lynis Enterprise |
| `quick`, `colors`, `show-tool-tips`, `show-report-solution`, `verbose`, `debug`, `pause-between-tests`, `language` | — | Display |

`lynis show settings [--brief]` prints the effective settings with comments.

## Install layouts

| Install | Binary | Include/DB/plugins | Profiles |
|---|---|---|---|
| Homebrew | `$(brew --prefix)/bin/lynis` → Cellar | Cellar `include/ db/ plugins/` | Cellar only |
| Distro package | `/usr/bin/lynis` or `/usr/sbin/lynis` | `/usr/share/lynis` | `/etc/lynis` |
| git clone or tarball | `./lynis` | `./include` | `/usr/local/etc/lynis /etc/lynis /usr/local/lynis` (or `.` with `--usecwd`) |

**Root ownership check** (*observed*): before parsing options, Lynis checks that `include/consts` and `include/functions` are owned by root or by the calling user. When root runs a user-owned copy (Homebrew, a git clone), it prints "[X] Security check failed" and waits on `read`. Feed it `</dev/null` (observed: the audit then ran in Normal mode and exited 0), or `chown -R 0:0` a dedicated copy. Don't do that to Homebrew's Cellar, because it breaks `brew upgrade`.

**PID file**: `/var/run/lynis.pid` (root) or `~/lynis.pid` (user). It's written at start and removed at the end. A symlinked PID file is fatal.

## Network use

- Upgrade check: a DNS TXT query (`dig`, `host` or `drill`) for `lynis-latest-version.cisofy.com`, unless `skip-upgrade-test=yes`.
- Repository refresh as root: see `refresh-repositories`.
- `--upload` or `upload=yes`: an HTTPS POST to the Enterprise server.
- Nothing else. The audit itself reads the local system.

## Timing

A full non-root audit on macOS took about 28 seconds (*observed*). Root runs on busy Linux servers take longer: package and file-permission tests dominate.
