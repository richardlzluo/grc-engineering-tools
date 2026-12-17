#!/usr/bin/env bash
# lynis-report.sh <report.dat> [lynis.log] [--json]
#
# Read-only summary of a Lynis report file (lynis-report.dat), optionally with
# its log file. It prints:
#   - Lynis version, OS, scan time, profile scope (test category/group), and
#     whether the run was privileged (from the log: root-only tests skipped);
#   - hardening index, with a note when it isn't comparable (subset of tests,
#     non-privileged run);
#   - every warning[] and suggestion[] as TEST-ID | message | details | solution;
#   - manual_event[] items, vulnerable packages, and the counts of executed and
#     skipped tests;
#   - with the log: why tests were skipped (wrong OS, missing prerequisites,
#     needs root, skipped by profile), grouped by reason.
# With --json it prints one JSON object instead (no jq needed).
#
# The report holds host details (users' home directories, listening ports,
# IP/MAC addresses, open deleted files); this script prints none of them, but
# say so before the report itself is shared.
#
# Writes nothing. Exits 0 when the file was read, 2 when it is missing or isn't a
# Lynis report.
set -u
rep="" log="" json=0
for a in "$@"; do
  case "$a" in
    --json) json=1 ;;
    *) if [ -z "$rep" ]; then rep="$a"; else log="$a"; fi ;;
  esac
done
if [ -z "$rep" ] || [ ! -r "$rep" ]; then echo "usage: lynis-report.sh <lynis-report.dat> [lynis.log] [--json]  (file not readable: ${rep:-none})"; exit 2; fi
if ! head -n 1 "$rep" | grep -q '^# Lynis Report'; then echo "$rep: not a Lynis report (first line is not '# Lynis Report')"; exit 2; fi

val() { sed -n "s/^$1=//p" "$rep" | tail -n 1; }
arr() { sed -n "s/^$1\[\]=//p" "$rep"; }

ver="$(val lynis_version)"; os="$(val os_fullname)"; start="$(val report_datetime_start)"; end="$(val report_datetime_end)"
cat_="$(val test_category)"; grp="$(val test_group)"; hi="$(val hardening_index)"
executed="$(val tests_executed | tr '|' '\n' | grep -c . || true)"
skipped="$(val tests_skipped | tr '|' '\n' | grep -c . || true)"
warnings="$(arr warning)"; suggestions="$(arr suggestion)"; manual="$(arr manual_event)"
vulnpk="$(val vulnerable_packages_found)"; vulnlist="$(arr vulnerable_package)"
nw="$(printf '%s' "$warnings" | grep -c . || true)"; ns="$(printf '%s' "$suggestions" | grep -c . || true)"

priv="unknown (pass the log file)"
reasons=""
if [ -n "$log" ] && [ -r "$log" ]; then
  if grep -q 'This test needs root permissions\|as we are non-privileged' "$log"; then priv="no (non-privileged/pentest mode: root-only tests skipped)"; else priv="yes"; fi
  reasons="$(sed -n 's/.*Reason to skip: //p' "$log" | sed -E 's/Incorrect guest OS \(.*\)/Incorrect guest OS (not this OS)/' | sort | uniq -c | sort -rn)"
  profiles="$(sed -n 's/.*Reading profile\/configuration //p' "$log" | paste -sd ' ' -)"
fi

notes=""
if [ "$cat_" != "all" ] || [ "$grp" != "all" ] || [ "$executed" -lt 60 ]; then
  notes="${notes}hardening index not comparable: only $executed tests ran (category=$cat_, group=$grp, or --tests); "
fi
case "$priv" in no*) notes="${notes}non-privileged run: index and findings differ from a root run; " ;; esac
[ "$ns$nw" = "00" ] && [ "$executed" -gt 0 ] && notes="${notes}no findings: check tests_executed/skipped before calling the host clean; "

if [ "$json" -eq 1 ]; then
  esc() { sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/	/ /g'; }
  items() { # $1 = lines "ID|msg|details|solution|"
    printf '%s\n' "$1" | grep . | awk -F'|' 'BEGIN{ORS=""; n=0}
      { for (i=1;i<=4;i++) { gsub(/\\/,"\\\\",$i); gsub(/"/,"\\\"",$i) }
        if (n++) print ",";
        printf "{\"test\":\"%s\",\"message\":\"%s\",\"details\":\"%s\",\"solution\":\"%s\"}", $1,$2,$3,$4 }'
  }
  printf '{"report":"%s","lynis_version":"%s","os":"%s","start":"%s","end":"%s",' "$(printf '%s' "$rep" | esc)" "$ver" "$(printf '%s' "$os" | esc)" "$start" "$end"
  printf '"test_category":"%s","test_group":"%s","privileged":"%s","hardening_index":%s,' "$cat_" "$grp" "$(printf '%s' "$priv" | esc)" "${hi:-null}"
  printf '"tests_executed":%s,"tests_skipped":%s,"warning_count":%s,"suggestion_count":%s,' "$executed" "$skipped" "$nw" "$ns"
  printf '"vulnerable_packages_found":%s,' "${vulnpk:-null}"
  printf '"warnings":[%s],"suggestions":[%s],' "$(items "$warnings")" "$(items "$suggestions")"
  printf '"manual_events":[%s],' "$(printf '%s\n' "$manual" | grep . | sed 's/.*/"&"/' | paste -sd, -)"
  printf '"notes":"%s"}\n' "$(printf '%s' "$notes" | esc)"
  exit 0
fi

echo "report: $rep"
echo "lynis $ver on $os, $start -> $end"
echo "scope: category=$cat_ group=$grp; privileged: $priv"
[ -n "${profiles:-}" ] && echo "profiles: $profiles"
echo "hardening index: ${hi:-n/a}   tests executed: $executed, skipped: $skipped"
echo "warnings ($nw):"
[ "$nw" -gt 0 ] && printf '%s\n' "$warnings" | sed 's/|$//; s/^/  /'
echo "suggestions ($ns):"
[ "$ns" -gt 0 ] && printf '%s\n' "$suggestions" | sed 's/|$//; s/^/  /'
[ -n "$manual" ] && echo "manual events (need a human check): $(printf '%s\n' "$manual" | paste -sd ' ' -)"
[ -n "$vulnpk" ] && echo "vulnerable packages found: $vulnpk$( [ -n "$vulnlist" ] && printf ' (%s)' "$(printf '%s\n' "$vulnlist" | head -n 10 | paste -sd ' ' -)")"
if [ -n "$reasons" ]; then
  echo "skip reasons (from log):"
  printf '%s\n' "$reasons" | sed 's/^/  /'
fi
[ -n "$notes" ] && echo "notes: $notes"
exit 0
