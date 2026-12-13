#!/usr/bin/env bash
# prowler-env.sh [dir]
#
# Read-only probe the prowler skill runs before a scan. It reports:
#   - which `prowler` binary will be used and its version, compared with the
#     version the skill was written against, and where its package lives
#     (custom checks passed with -x are copied INTO that package, so it must
#     be writable);
#   - whether trivy is on PATH (the iac and image providers run it; without
#     it `prowler iac` has 0 checks);
#   - LOG_LEVEL, which overrides --log-level, and other PROWLER_* / TRIVY_*
#     settings that change a run;
#   - which providers have credentials available, by NAME only (environment
#     variables set, AWS profiles, kubeconfig contexts); no secret is printed;
#   - in [dir] (default: the working directory): mutelist, config,
#     custom-metadata and checks-file candidates, with the mistakes that make
#     prowler ignore them silently; custom check folders whose name doesn't
#     start with an existing service; .trivyignore / trivy.yaml; and earlier
#     prowler output inside the tree.
#
# Never runs a scan, never calls a cloud API, writes nothing. Always exits 0.
#
# Environment:
#   PROWLER_BIN   use this prowler binary instead of the one on PATH.
set -u
dir="${1:-$PWD}"
TESTED_VERSION="5.54.0"   # keep in step with the version stated in SKILL.md

# --- Binary, version, package dir ------------------------------------------------
bin="${PROWLER_BIN:-$(command -v prowler 2>/dev/null || true)}"
pkg=""
if [ -n "$bin" ] && [ ! -x "$bin" ]; then
  echo "prowler: PROWLER_BIN=$bin is not an executable"
  bin=""
elif [ -z "$bin" ]; then
  echo "prowler: NOT FOUND (not on PATH, PROWLER_BIN unset)"
  echo "install: pipx install prowler (or pip install prowler in a Python 3.10-3.13 venv), brew install prowler, or the prowlercloud/prowler image"
else
  echo "prowler: $bin"
  # Read the version from the package instead of `prowler -v`, which also
  # contacts GitHub to check for a newer release.
  py="$(head -n 1 "$bin" 2>/dev/null | sed -n 's/^#!//p' | awk '{print $1}')"
  if [ -n "$py" ] && [ -x "$py" ]; then
    info="$("$py" -I -c 'import os, prowler; from prowler.config.config import prowler_version as v; print(v); print(os.path.dirname(prowler.__file__))' 2>/dev/null)"
    ver="$(printf '%s\n' "$info" | sed -n 1p)"
    pkg="$(printf '%s\n' "$info" | sed -n 2p)"
  fi
  echo "version: ${ver:-unknown (could not import prowler; broken venv or not a Python install?)}   (skill written against $TESTED_VERSION)"
  case "${ver:-}" in
    5.*|"") ;;
    *) echo "WARNING: not Prowler 5.x; flags, outputs and providers in the skill may not match" ;;
  esac
  if [ -n "$pkg" ]; then
    echo "package: $pkg"
    [ -w "$pkg/providers" ] || echo "  WARNING: package dir is not writable -> custom checks (-x) can't be installed for the run"
  fi
fi

if command -v trivy >/dev/null 2>&1; then
  echo "trivy: $(command -v trivy) ($(trivy --version 2>/dev/null | sed -n 's/^Version: //p' | head -n 1))  (used by the iac and image providers)"
else
  echo "trivy: not on PATH -> 'prowler iac' / 'prowler image' can't scan (iac lists 0 checks)"
fi

# --- Environment that changes a run ---------------------------------------------------
[ -n "${LOG_LEVEL:-}" ] && echo "LOG_LEVEL=$LOG_LEVEL is set: it OVERRIDES --log-level"
envs="$(env | grep -E '^(PROWLER_|TRIVY_)' | grep -v '^PROWLER_BIN=' | sed -E 's/^([A-Z0-9_]*(KEY|TOKEN|SECRET|PASSWORD)[A-Z0-9_]*=).*/\1****/' || true)"
[ -n "$envs" ] && { echo "env overrides:"; printf '%s\n' "$envs" | sed 's/^/  /'; }
[ -n "${PROWLER_CLOUD_API_KEY:-}" ] && echo "NOTE: PROWLER_CLOUD_API_KEY is set; --push-to-cloud would UPLOAD findings"

# --- Credentials by provider (names only) -------------------------------------------------
echo "credentials visible (names only; a live check needs a real run):"
isset() { [ -n "$(printenv "$1" 2>/dev/null)" ]; }
names() { for v in "$@"; do isset "$v" && printf '%s ' "$v"; done; }
aws_env="$(names AWS_PROFILE AWS_ACCESS_KEY_ID AWS_SESSION_TOKEN AWS_ROLE_ARN AWS_WEB_IDENTITY_TOKEN_FILE AWS_DEFAULT_REGION AWS_REGION)"
aws_cfg="${AWS_CONFIG_FILE:-$HOME/.aws/config}"
aws_profiles=""
[ -f "$aws_cfg" ] && aws_profiles="$(sed -n 's/^\[profile \(.*\)\]$/\1/p; s/^\[default\]$/default/p' "$aws_cfg" | paste -sd ' ' -)"
[ -f "$HOME/.aws/credentials" ] && aws_profiles="$aws_profiles $(sed -n 's/^\[\(.*\)\]$/\1/p' "$HOME/.aws/credentials" | paste -sd ' ' -)"
if [ -n "$aws_env$aws_profiles" ]; then
  echo "  aws: env[ ${aws_env}] profiles[ $(printf '%s\n' $aws_profiles | sort -u | head -n 12 | paste -sd ' ' -) ]"
  grep -q 'sso_' "$aws_cfg" 2>/dev/null && echo "       SSO profiles present: an expired token fails with TokenRetrievalError (exit 1); run 'aws sso login' first"
fi
az="$(names AZURE_CLIENT_ID AZURE_CLIENT_SECRET AZURE_TENANT_ID)"
[ -n "$az" ] || [ -d "$HOME/.azure" ] && echo "  azure/m365: env[ ${az}] $( [ -d "$HOME/.azure" ] && echo '~/.azure present (az login)')"
gcp="$(names GOOGLE_APPLICATION_CREDENTIALS CLOUDSDK_CORE_PROJECT)"
[ -n "$gcp" ] || [ -f "$HOME/.config/gcloud/application_default_credentials.json" ] && echo "  gcp: env[ ${gcp}] $( [ -f "$HOME/.config/gcloud/application_default_credentials.json" ] && echo 'ADC file present')"
kc="${KUBECONFIG:-$HOME/.kube/config}"
if [ -f "${kc%%:*}" ]; then
  ctx="$(sed -n 's/^current-context: *//p' "${kc%%:*}" | head -n 1)"
  echo "  kubernetes: kubeconfig ${kc%%:*} (current-context: ${ctx:-none})"
fi
gh="$(names GITHUB_PERSONAL_ACCESS_TOKEN GITHUB_OAUTH_APP_TOKEN GITHUB_APP_ID GITHUB_APP_KEY)"
[ -n "$gh" ] && echo "  github: env[ ${gh}]"
command -v gh >/dev/null 2>&1 && [ -z "$gh" ] && echo "  github: no token env var; 'gh' CLI present (pass its token: GITHUB_PERSONAL_ACCESS_TOKEN=\"\$(gh auth token)\")"
ok="$(names OKTA_ORG_DOMAIN OKTA_CLIENT_ID OKTA_PRIVATE_KEY)"; [ -n "$ok" ] && echo "  okta: env[ ${ok}]"
gw="$(names GOOGLEWORKSPACE_CREDENTIALS_FILE GOOGLEWORKSPACE_CREDENTIALS_CONTENT GOOGLEWORKSPACE_DELEGATED_USER)"; [ -n "$gw" ] && echo "  googleworkspace: env[ ${gw}]"
echo "  iac/image: no cloud credentials needed (local path or public image)"

# --- Files in the working tree ------------------------------------------------------------
if [ ! -d "$dir" ]; then
  echo "dir: $dir is not a directory"
  exit 0
fi
abs="$(cd "$dir" && pwd)"
echo "dir: $abs"
pfind() { find "$abs" -maxdepth 4 \( -name .git -o -name node_modules -o -name .venv -o -name venv -o -name .terraform \) -prune -o "$@" 2>/dev/null; }

yamls="$(pfind -type f \( -name '*.yaml' -o -name '*.yml' \) -print)"
mutes="$(printf '%s\n' "$yamls" | grep . | tr '\n' '\0' | xargs -0 grep -l '^Mutelist:' 2>/dev/null || true)"
for f in $mutes; do
  echo "mutelist: ${f#$abs/}   (use with -w; a malformed file is ignored and logged only at --log-level ERROR)"
  grep -q '^  Accounts:' "$f" || echo "  WARNING: no '  Accounts:' key -> schema error, NOTHING is muted"
  nchecks=$(grep -cE '^        "?[A-Za-z0-9_*.-]+"?:[[:space:]]*$' "$f" || true)
  nres=$(grep -cE '^[[:space:]]+Resources:' "$f" || true)
  nreg=$(grep -cE '^[[:space:]]+Regions:' "$f" || true)
  nexc=$(grep -cE '^[[:space:]]+Exceptions:' "$f" || true)
  # Exceptions blocks carry their own Resources/Regions keys; don't count them as missing.
  [ "$nres" -lt "$nchecks" ] && echo "  WARNING: $nchecks check entries but $nres 'Resources:' keys; every check needs Regions and Resources, else NOTHING is muted"
  [ "$nreg" -lt "$nchecks" ] && echo "  WARNING: $nchecks check entries but $nreg 'Regions:' keys"
  ndesc=$(grep -cE '^[[:space:]]+(Description|Reason):' "$f" || true)
  [ "$ndesc" -lt "$nchecks" ] && echo "  NOTE: $((nchecks - ndesc)) of $nchecks entries have no Description (record the exception ID and approver)"
  : "$nexc"
done
cfgs="$(printf '%s\n' "$yamls" | grep . | tr '\n' '\0' | xargs -0 grep -lE '^(aws|azure|gcp|kubernetes|m365|github|okta|googleworkspace):[[:space:]]*$' 2>/dev/null | tr '\n' '\0' | xargs -0 grep -L -E '^(Mutelist|CustomChecksMetadata):' 2>/dev/null || true)"
for f in $cfgs; do
  echo "config file candidate: ${f#$abs/}   (use with --config-file; out-of-range values are dropped to defaults, unknown keys ignored, a bad file falls back to ALL defaults; only --log-level WARNING shows it)"
done
metas="$(printf '%s\n' "$yamls" | grep . | tr '\n' '\0' | xargs -0 grep -l '^CustomChecksMetadata:' 2>/dev/null || true)"
for f in $metas; do echo "custom metadata: ${f#$abs/}   (use with --custom-checks-metadata-file)"; done
cfiles="$(pfind -type f -name '*.json' -size -200k -print | tr '\n' '\0' | xargs -0 grep -lE '^\{[[:space:]]*$' 2>/dev/null | tr '\n' '\0' | xargs -0 grep -lE '^[[:space:]]*"(aws|azure|gcp|kubernetes|m365|github)":[[:space:]]*\[' 2>/dev/null | grep -v '\.metadata\.json$' || true)"
for f in $cfiles; do echo "checks file candidate: ${f#$abs/}   (use with -C/--checks-file)"; done

# Custom check folders: <dir>/<service>_<name>/<service>_<name>.metadata.json
cmeta="$(pfind -type f -name '*.metadata.json' -print)"
if [ -n "$cmeta" ]; then
  printf '%s\n' "$cmeta" | xargs -n1 dirname | xargs -n1 dirname | sort -u | while IFS= read -r parent; do
    n=$(printf '%s\n' "$cmeta" | grep -c "^$parent/[^/]*/[^/]*\.metadata\.json$" || true)
    [ "$n" -gt 0 ] || continue
    echo "custom checks folder: ${parent#$abs/} ($n checks)   (use with -x; they ADD to the selected checks; run only them with -x DIR -c <ids>)"
    printf '%s\n' "$cmeta" | grep "^$parent/[^/]*/[^/]*\.metadata\.json$" | while IFS= read -r m; do
      cdir="$(dirname "$m")"; cname="$(basename "$cdir")"
      prov="$(sed -n 's/.*"Provider"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$m" | head -n 1)"
      cid="$(sed -n 's/.*"CheckID"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$m" | head -n 1)"
      svc="${cname%%_*}"
      [ "$cid" = "$cname" ] || echo "  WARNING: $cname: CheckID '$cid' differs from the folder name"
      [ -f "$cdir/$cname.py" ] || echo "  WARNING: $cname: no $cname.py"
      if [ -n "$pkg" ] && [ -n "$prov" ] && [ ! -d "$pkg/providers/$prov/services/$svc" ]; then
        echo "  WARNING: $cname: '$svc' is not a $prov service -> 'Invalid check(s) specified' (exit 1). The folder name must start with an existing service."
      fi
    done
  done
fi

# Trivy reads these from the WORKING DIRECTORY, not from --scan-path.
for f in .trivyignore .trivyignore.yaml trivy.yaml; do
  [ -f "$PWD/$f" ] && echo "trivy config: $PWD/$f   (applies to 'prowler iac' run from here; ignored findings DISAPPEAR, they are not muted)"
  [ "$abs" != "$PWD" ] && [ -f "$abs/$f" ] && echo "trivy config: $abs/$f is NOT applied unless prowler runs with $abs as the working directory"
done
outs="$(pfind -type f \( -name 'prowler-output-*' -o -name '*.ocsf.json' \) -print | head -n 5)"
[ -n "$outs" ] && { echo "earlier prowler output in this tree (default -o is ./output under the working directory):"; printf '%s\n' "$outs" | sed "s|^$abs/|  |"; }
exit 0
