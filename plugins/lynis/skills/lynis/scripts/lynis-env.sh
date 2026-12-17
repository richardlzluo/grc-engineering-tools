#!/usr/bin/env bash
# lynis-env.sh [dir]
#
# Read-only probe the lynis skill runs before an audit. It reports:
#   - which `lynis` binary will be used, its version (compared with the version
#     the skill was written against) and how it was installed (Homebrew, a
#     distro package or a git/tarball checkout), because that decides where
#     default.prf and custom.prf are looked for;
#   - whether the current user is root, and whether a root run will stop at the
#     "Security check failed ... Press ENTER" prompt (include files not owned
#     by root, as with Homebrew);
#   - the OS and how much of Lynis's test set applies to it;
#   - where an audit would write its log and report by default, and whether an
#     earlier report there would be overwritten (any `lynis show ...` run as a
#     normal user also truncates ~/lynis-report.dat);
#   - leftover PID files;
#   - profiles (*.prf) in [dir], with settings that change a run silently or
#     touch the network (refresh-repositories, skip-upgrade-test, upload,
#     error-on-warnings, compliance-standards, skip-test);
#   - Dockerfiles and saved lynis reports in [dir].
#
# Never runs an audit, never touches the network, writes nothing. Always
# exits 0, even when lynis is missing. Read the output, not the exit status.
#
# Environment:
#   LYNIS_BIN   use this lynis binary instead of the one on PATH.
set -u
dir="${1:-$PWD}"
TESTED_VERSION="3.1.7"   # keep in step with the version stated in SKILL.md
uid="$(id -u 2>/dev/null || echo '?')"

# --- Binary, version, install type ------------------------------------------------------
bin="${LYNIS_BIN:-$(command -v lynis 2>/dev/null || true)}"
if [ -n "$bin" ] && [ ! -x "$bin" ]; then
  echo "lynis: LYNIS_BIN=$bin is not an executable"; bin=""
elif [ -z "$bin" ]; then
  echo "lynis: NOT FOUND (not on PATH, LYNIS_BIN unset)"
  echo "install: brew install lynis | apt/dnf install lynis (often old: check the version) | packages.cisofy.com | git clone https://github.com/CISOfy/lynis (run ./lynis from the checkout)"
fi

if [ -n "$bin" ]; then
  real="$bin"
  # resolve symlinks without readlink -f (not on older macOS)
  while [ -L "$real" ]; do
    l="$(ls -l "$real" | sed 's/.* -> //')"
    case "$l" in /*) real="$l" ;; *) real="$(dirname "$real")/$l" ;; esac
  done
  # The main script is plain shell: read its settings instead of running it.
  # (Running it as root on a non-root-owned install stops at a prompt.)
  ver="$(sed -n 's/^[[:space:]]*PROGRAM_VERSION="\([^"]*\)".*/\1/p' "$real" 2>/dev/null | head -n 1)"
  rdate="$(sed -n 's/^[[:space:]]*PROGRAM_RELEASE_DATE="\([^"]*\)".*/\1/p' "$real" 2>/dev/null | head -n 1)"
  echo "lynis: $bin$( [ "$real" != "$bin" ] && echo " -> $real")"
  echo "version: ${ver:-unknown}${rdate:+ (released $rdate)}   (skill written against $TESTED_VERSION)"
  case "$ver" in
    3.1.7|"") ;;
    3.1.*) echo "NOTE: not 3.1.7: test IDs and report keys are usually stable within 3.1.x, but check 'lynis show tests'" ;;
    3.0.*|2.*|1.*) echo "WARNING: older than 3.1: distro packages often lag; options, tests and macOS support differ" ;;
    *) echo "NOTE: newer than the skill: re-check 'lynis show options' and the report keys" ;;
  esac

  # Where it looks for include files, the DB and profiles
  inc="$(sed -n 's/^[[:space:]]*tINCLUDE_TARGETS="\([^"]*\)".*/\1/p' "$real" | head -n 1)"
  prof="$(grep -h 'tPROFILE_TARGETS="' "$(dirname "$real")/../include/functions" 2>/dev/null | grep -v '"\."' | sed 's/.*tPROFILE_TARGETS="\([^"]*\)".*/\1/' | head -n 1)"
  incdir=""
  for d in $inc; do
    [ "$d" = "./include" ] && d="$(dirname "$real")/include"
    [ -f "$d/functions" ] && { incdir="$d"; break; }
  done
  [ -z "$prof" ] && [ -n "$incdir" ] && prof="$(grep -h 'tPROFILE_TARGETS="' "$incdir/functions" | grep -v '"\."' | sed 's/.*tPROFILE_TARGETS="\([^"]*\)".*/\1/' | head -n 1)"
  case "$real" in
    */Cellar/lynis/*)
      echo "install: Homebrew ($(dirname "$(dirname "$real")"))"
      echo "  profiles are searched ONLY in: ${prof:-the Cellar dir}  (Homebrew patches out /etc/lynis)"
      echo "  -> a custom.prf there is lost on 'brew upgrade': keep your profile elsewhere and pass --profile <file>" ;;
    */usr/bin/lynis|*/usr/sbin/lynis)
      echo "install: distro package (profiles searched in: ${prof:-/etc/lynis ...})" ;;
    *)
      echo "install: checkout/tarball at $(dirname "$real") (profiles searched in: ${prof:-/usr/local/etc/lynis /etc/lynis /usr/local/lynis .})" ;;
  esac
  for p in $prof; do
    [ "$p" = "." ] && continue
    [ -f "$p/default.prf" ] && echo "  default.prf: $p/default.prf (do not edit; copy changes into a custom profile)"
    [ -f "$p/custom.prf" ] && echo "  custom.prf: $p/custom.prf (applied automatically to every run)"
  done
  if [ -n "$incdir" ]; then
    owner="$(ls -n "$incdir/functions" 2>/dev/null | awk '{print $3}')"
    if [ "$uid" = "0" ]; then
      echo "running as: root (privileged audit: all tests, report in /var/log unless --report-file)"
    else
      echo "running as: uid $uid (non-privileged = pentest mode: root-only tests are skipped; log/report default to \$HOME)"
    fi
    if [ -n "$owner" ] && [ "$owner" != "0" ]; then
      echo "  NOTE: include files are owned by uid $owner, not root -> 'sudo lynis ...' stops at"
      echo "        \"[X] Security check failed ... Press ENTER\" BEFORE reading options (even --quiet/--cronjob)."
      echo "        Unattended: confirm the files are trusted, then run with </dev/null; or install a root-owned copy."
    fi
  fi
fi

# --- OS ----------------------------------------------------------------------------------
os="$(uname -s 2>/dev/null)"
case "$os" in
  Linux)
    name="$(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-Linux}")"
    echo "os: $name  (Lynis's main target: most tests apply)"
    for pm in apt-get dnf yum zypper apk pacman; do
      command -v "$pm" >/dev/null 2>&1 && { echo "  package manager: $pm"; break; }
    done
    if command -v apt-get >/dev/null 2>&1 || command -v apk >/dev/null 2>&1; then
      echo "  NOTE: as root, the default profile runs 'apt-get update' / 'apk update' (refresh-repositories=yes): network + package cache change; set refresh-repositories=no for a read-only audit"
    fi
    [ -f /.dockerenv ] || grep -qa 'container=' /proc/1/environ 2>/dev/null && echo "  container: yes (many host tests do not apply)" ;;
  Darwin)
    echo "os: macOS $(sw_vers -productVersion 2>/dev/null)  (partial: in testing about 166 of ~450 tests ran; the rest are other-OS-only or need software/root)"
    echo "  NOTE: macOS versions newer than Lynis's table print 'Unknown macOS version' and End-of-life UNKNOWN; harmless" ;;
  *BSD|SunOS|AIX) echo "os: $os (supported; fewer tests than Linux)" ;;
  *) echo "os: $os" ;;
esac

# --- Default output locations --------------------------------------------------------------
if [ "$uid" = "0" ]; then dlog=/var/log/lynis.log; drep=/var/log/lynis-report.dat; dpid=/var/run/lynis.pid
else dlog="$HOME/lynis.log"; drep="$HOME/lynis-report.dat"; dpid="$HOME/lynis.pid"; fi
echo "default log/report (when --log-file/--report-file are not given): $dlog, $drep"
for f in "$dlog" "$drep"; do
  if [ -L "$f" ]; then echo "  WARNING: $f is a symlink: lynis refuses to run (symlink-attack guard)"
  elif [ -f "$f" ]; then
    ts="$(sed -n 's/^report_datetime_start=//p' "$f" 2>/dev/null | head -n 1)"
    echo "  exists: $f$( [ -n "$ts" ] && echo " (report of $ts)") -> the next audit, and for the report even 'lynis show', OVERWRITES it"
  fi
done
for p in "$dpid" "$HOME/lynis.pid" /var/run/lynis.pid; do
  [ -f "$p" ] && echo "  PID file present: $p (another lynis may be running, or a crashed run left it)"
done 2>/dev/null | sort -u

# --- Profiles, Dockerfiles and saved reports in dir -----------------------------------------
if [ ! -d "$dir" ]; then echo "dir: $dir is not a directory"; exit 0; fi
abs="$(cd "$dir" && pwd)"
echo "dir: $abs"
pfind() { find "$abs" -maxdepth 4 \( -name .git -o -name node_modules -o -name .venv -o -name vendor \) -prune -o "$@" 2>/dev/null; }

prfs="$(pfind -type f -name '*.prf' -print)"
if [ -n "$prfs" ]; then
  echo "profiles (pass ONE --profile; several files go in one quoted, space-separated value; a second --profile replaces the first):"
  printf '%s\n' "$prfs" | while IFS= read -r f; do
    echo "  ${f#$abs/}"
    get() { grep -E "^[[:space:]]*$1[[:space:]]*=" "$f" | tail -n 1 | sed 's/^[^=]*=[[:space:]]*//'; }
    rr="$(get refresh-repositories)"; su="$(get skip-upgrade-test)"; ew="$(get error-on-warnings)"
    up="$(get upload)"; cs="$(get compliance-standards)"; mr="$(get machine-role)"
    nskip="$(grep -cE '^[[:space:]]*skip-test[[:space:]]*=' "$f" || true)"
    case "$rr" in no|0|false) ;; *) echo "    refresh-repositories not 'no': a root run on apt/apk systems updates the package index (network)" ;; esac
    case "$su" in yes|1|true) ;; *) echo "    skip-upgrade-test not 'yes': the audit does a DNS TXT lookup of lynis-latest-version.cisofy.com" ;; esac
    case "$ew" in yes|1|true) echo "    error-on-warnings=yes: exit 78 when a warning[] is reported (suggestions never change the exit code)" ;;
                  *) echo "    error-on-warnings not set: the audit exits 0 even with warnings" ;; esac
    case "$up" in yes|1|true) echo "    WARNING: upload=yes sends the report to $(get upload-server) (Lynis Enterprise)" ;; esac
    [ -n "$cs" ] && echo "    compliance-standards=$cs has NO effect in open-source Lynis ('Compliance status [?]')"
    [ -n "$mr" ] && echo "    machine-role=$mr"
    [ "$nskip" -gt 0 ] && echo "    skip-test entries: $nskip (they appear in tests_skipped; the log says 'Skipped by profile setting')"
    bad="$(grep -nvE '^[[:space:]]*(#|$)|^[a-z0-9_-]+[[:space:]]*=' "$f" | head -n 3)"
    [ -n "$bad" ] && echo "    lines lynis will not parse: $(printf '%s' "$bad" | tr '\n' ' ')"
  done
fi

dfs="$(pfind -type f \( -name Dockerfile -o -name 'Dockerfile.*' -o -name '*.Dockerfile' -o -name Containerfile \) -print)"
[ -n "$dfs" ] && echo "dockerfiles: $(printf '%s\n' "$dfs" | sed "s|^$abs/||" | head -n 5 | paste -sd ' ' -)  ('lynis audit dockerfile' is shallow: prefer trivy/checkov for these)"

reps="$(pfind -type f -name '*.dat' -print | xargs grep -l '^# Lynis Report' 2>/dev/null || true)"
if [ -n "$reps" ]; then
  echo "saved lynis reports (summarise with lynis-report.sh):"
  printf '%s\n' "$reps" | while IFS= read -r f; do
    echo "  ${f#$abs/}: $(sed -n 's/^lynis_version=//p' "$f" | head -n 1), $(sed -n 's/^report_datetime_start=//p' "$f" | head -n 1), hardening_index=$(sed -n 's/^hardening_index=//p' "$f" | head -n 1)"
  done
fi
exit 0
