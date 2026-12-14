#!/usr/bin/env bash
# trivy-env.sh [dir]
#
# Read-only probe the trivy skill runs before scanning. It reports:
#   - which `trivy` binary will be used and its version, compared with the
#     version the skill was written against;
#   - the cached vulnerability DB and checks bundle (dates, digest), or that a
#     first scan will download them (network);
#   - settings that silently change a run: TRIVY_* variables, and trivy.yaml /
#     .trivyignore / trivy-secret.yaml in the WORKING directory (applied) versus
#     the scanned directory (not applied), plus .trivyignore.yaml, which is only
#     read with --ignorefile;
#   - what is in [dir]: IaC types, lockfiles and manifests, SBOMs, images refs
#     are not resolved;
#   - compliance specs and their check-ID mistakes (AVD- prefix or lowercase:
#     never match; unknown prefix: run fails; manual controls: always PASS);
#   - custom Rego checks and the mistakes that make Trivy skip them silently
#     (builtin.* package, missing --check-namespaces, terraform-raw without
#     --raw-config-scanners, IDs that a compliance spec can't reference);
#   - inline trivy:ignore comments: expired ones, ones in plain Kubernetes YAML
#     (unsupported), and the fact that none of them show in --show-suppressed;
#   - whether a kubeconfig exists (trivy k8s would use it).
#
# Never runs a scan, never touches the network, writes nothing. Skips .git,
# node_modules, .terraform, .venv and vendor directories. Always exits 0, even
# when trivy is missing. Read the output, not the exit status.
#
# Environment:
#   TRIVY_BIN   use this trivy binary instead of the one on PATH.
set -u
dir="${1:-$PWD}"
TESTED_VERSION="0.77.0"   # keep in step with the version stated in SKILL.md
today="$(date +%Y-%m-%d)"

# --- Binary, version, cache ----------------------------------------------------------
bin="${TRIVY_BIN:-$(command -v trivy 2>/dev/null || true)}"
if [ -n "$bin" ] && [ ! -x "$bin" ]; then
  echo "trivy: TRIVY_BIN=$bin is not an executable"; bin=""
elif [ -z "$bin" ]; then
  echo "trivy: NOT FOUND (not on PATH, TRIVY_BIN unset)"
  echo "install: brew install trivy, the aquasec/trivy image, or github.com/aquasecurity/trivy/releases"
fi
if [ -n "$bin" ]; then
  vj="$("$bin" version -f json 2>/dev/null || true)"
  ver="$(printf '%s' "$vj" | sed -n 's/.*"Version":"\([^"]*\)".*/\1/p' | head -n 1)"
  [ -z "$ver" ] && ver="$("$bin" --version 2>/dev/null | sed -n 's/^Version: //p' | head -n 1)"
  echo "trivy: $bin"
  echo "version: ${ver:-unknown}   (skill written against $TESTED_VERSION)"
  case "$ver" in
    0.77.*|"") ;;
    0.*) echo "NOTE: not 0.77.x: check IDs, flags and compliance behaviour in the skill may differ" ;;
    *)   echo "WARNING: not Trivy 0.x: the skill may not match" ;;
  esac
  dbu="$(printf '%s' "$vj" | sed -n 's/.*"VulnerabilityDB":{[^}]*"UpdatedAt":"\([^"]*\)".*/\1/p')"
  cbd="$(printf '%s' "$vj" | sed -n 's/.*"CheckBundle":{[^}]*"Digest":"\([^"]*\)".*/\1/p')"
  cbt="$(printf '%s' "$vj" | sed -n 's/.*"CheckBundle":{[^}]*"DownloadedAt":"\([^"]*\)".*/\1/p')"
  if [ -n "$dbu" ]; then echo "vuln DB: updated ${dbu%%.*} (auto-updates on the next vuln scan unless --skip-db-update)"
  else echo "vuln DB: not cached -> the first vuln scan downloads ~150 MiB from mirror.gcr.io/ghcr.io (network)"; fi
  if [ -n "$cbd" ]; then echo "checks bundle: ${cbd:0:19}… downloaded ${cbt%%.*} (refreshes itself unless --skip-check-update)"
  else echo "checks bundle: not cached -> fetched from mirror.gcr.io/aquasec/trivy-checks:2 (falls back to embedded checks offline)"; fi
fi

# --- Environment and config files -----------------------------------------------------
envs="$(env | grep -E '^TRIVY_' | grep -v '^TRIVY_BIN=' || true)"
if [ -n "$envs" ]; then
  echo "env overrides (flag > env > trivy.yaml):"
  printf '%s\n' "$envs" | sed -E 's/^((TRIVY_[A-Z_]*(TOKEN|PASSWORD|SECRET|KEY|USERNAME))=).*/\1****/' | sed 's/^/  /'
  printf '%s\n' "$envs" | grep -qE '^TRIVY_(CONFIG|IGNOREFILE|SECRET_CONFIG)=$' \
    && echo "  NOTE: an empty TRIVY_CONFIG/IGNOREFILE/SECRET_CONFIG does NOT disable loading; use the flag with \"\""
fi

if [ ! -d "$dir" ]; then
  echo "dir: $dir is not a directory (trivy would exit 1: lstat … no such file or directory)"
  exit 0
fi
abs="$(cd "$dir" && pwd)"
cwd="$(pwd)"
echo "dir: $abs"
[ "$abs" != "$cwd" ] && echo "cwd: $cwd   (trivy.yaml, .trivyignore and trivy-secret.yaml are read from HERE, not from dir)"

for f in trivy.yaml trivy-secret.yaml .trivyignore; do
  if [ -f "$cwd/$f" ]; then
    echo "APPLIED from cwd: $f"
    if [ "$f" = trivy.yaml ]; then
      sed 's/^/  /' "$cwd/$f" | head -n 12
      grep -Eq '^[[:space:]]*(severity|exit-code|ignorefile|skip-dirs|skip-files|scanners|ignore-unfixed)[[:space:]]*:' "$cwd/$f" \
        && echo "  WARNING: this file filters or gates silently; pass --config \"\" to ignore it, or --config <path> to pin one"
    fi
  fi
  if [ "$abs" != "$cwd" ] && [ -f "$abs/$f" ]; then
    echo "NOT applied (in dir, not cwd): $f -> cd there, or pass --config/--ignorefile/--secret-config"
  fi
done
for base in "$abs" "$cwd"; do
  for f in .trivyignore.yaml .trivyignore.yml; do
    [ -f "$base/$f" ] || continue
    echo "found $base/$f: only read with --ignorefile $f"
    n=$(grep -cE '^[[:space:]]*-[[:space:]]*id:' "$base/$f" || true)
    ns=$(grep -cE '^[[:space:]]*statement:' "$base/$f" || true)
    echo "  entries: $n, with statement: $ns"
    grep -nE 'expired_at:' "$base/$f" | while IFS= read -r l; do
      d="$(printf '%s' "$l" | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}')"
      [ -n "$d" ] && [[ "$d" < "$today" ]] && echo "  expired (finding is back): line ${l%%:*} ($d)"
    done
  done
  [ "$base" = "$cwd" ] && break
done
if [ -f "$cwd/.trivyignore" ]; then
  grep -nE 'exp:[0-9]{4}-[0-9]{2}-[0-9]{2}' "$cwd/.trivyignore" | while IFS= read -r l; do
    d="$(printf '%s' "$l" | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}')"
    [[ "$d" < "$today" ]] && echo "  .trivyignore expired entry (finding is back): line ${l%%:*}"
  done
fi

# --- Inventory ---------------------------------------------------------------------------
pfind() { find "$abs" -mindepth 1 \( -name .git -o -name node_modules -o -name .terraform -o -name .venv -o -name venv \
          -o -name vendor -o -name .external_modules \) -prune -o "$@" 2>/dev/null; }
count() { printf '%s' "$1" | grep -c . || true; }
rel() { sed "s|^$abs/||"; }

tf="$(pfind -type f -name '*.tf' -print)"
yamls="$(pfind -type f \( -name '*.yaml' -o -name '*.yml' \) -print)"
jsons="$(pfind -type f -name '*.json' -size -20000k -print)"
plans="$(printf '%s\n' "$jsons" | grep . | tr '\n' '\0' | xargs -0 grep -l '"resource_changes"' 2>/dev/null || true)"

charts="$(pfind -type f -name Chart.yaml -print)"
k8s="$(printf '%s\n' "$yamls" | grep . | grep -v '/templates/' | tr '\n' '\0' | xargs -0 grep -lE '^apiVersion:' 2>/dev/null | tr '\n' '\0' | xargs -0 grep -lE '^kind:' 2>/dev/null || true)"
dockerfiles="$(pfind -type f \( -name Dockerfile -o -name 'Dockerfile.*' -o -name '*.Dockerfile' -o -name Containerfile \) -print)"
arm="$(printf '%s\n' "$jsons" | grep . | tr '\n' '\0' | xargs -0 grep -l 'deploymentTemplate.json' 2>/dev/null || true)"
ansible="$(printf '%s\n' "$yamls" | grep . | tr '\n' '\0' | xargs -0 grep -lE '^[[:space:]]*-?[[:space:]]*hosts:' 2>/dev/null || true)"
locks="$(pfind -type f \( -name package-lock.json -o -name yarn.lock -o -name pnpm-lock.yaml -o -name 'requirements*.txt' \
         -o -name poetry.lock -o -name Pipfile.lock -o -name uv.lock -o -name go.mod -o -name Cargo.lock -o -name pom.xml \
         -o -name gradle.lockfile -o -name Gemfile.lock -o -name composer.lock -o -name packages.lock.json -o -name '*.deps.json' \
         -o -name mix.lock -o -name pubspec.lock -o -name Package.resolved \) -print)"
sboms="$(printf '%s\n' "$jsons" | grep . | tr '\n' '\0' | xargs -0 grep -lE '"bomFormat"[[:space:]]*:[[:space:]]*"CycloneDX"|"spdxVersion"' 2>/dev/null || true)"
reports="$(printf '%s\n' "$jsons" | grep . | tr '\n' '\0' | xargs -0 grep -l '"SchemaVersion"' 2>/dev/null | tr '\n' '\0' | xargs -0 grep -l '"ArtifactType"' 2>/dev/null || true)"
# CloudFormation: skip trivy reports and SBOMs, which quote template code
cfn="$( { printf '%s\n' "$yamls"; printf '%s\n' "$jsons" | grep -vxF -f <(printf '%s\n%s\n' "$reports" "$sboms" | grep . || echo /nonexistent); } | grep . \
       | tr '\n' '\0' | xargs -0 grep -lE 'AWSTemplateFormatVersion|^[[:space:]]*"?Type"?:[[:space:]]*"?AWS::' 2>/dev/null || true)"

echo "found (trivy config handles IaC; trivy fs handles lockfiles, secrets and, with --scanners misconfig, IaC):"
[ -n "$tf" ]          && echo "  terraform:      $(count "$tf") .tf files in $(printf '%s\n' "$tf" | xargs -n1 dirname | sort -u | grep -c .) dirs"
[ -n "$plans" ]       && echo "  terraform plan: $(printf '%s\n' "$plans" | rel | head -n 3 | paste -sd ' ' -)"
[ -n "$cfn" ]         && echo "  cloudformation: $(count "$cfn")"
[ -n "$k8s" ]         && echo "  kubernetes:     $(count "$k8s") manifests"
[ -n "$charts" ]      && echo "  helm:           $(count "$charts") charts (rendered internally; no helm binary needed)"
[ -n "$dockerfiles" ] && echo "  dockerfile:     $(count "$dockerfiles")"
[ -n "$arm" ]         && echo "  azure-arm:      $(count "$arm")"
[ -n "$ansible" ]     && echo "  ansible?:       $(count "$ansible") YAML files with hosts: (pass --ansible-playbook if they are playbooks)"
[ -n "$locks" ]       && echo "  lockfiles:      $(printf '%s\n' "$locks" | xargs -n1 basename | sort | uniq -c | awk '{printf "%s×%s ", $1, $2}')"
[ -n "$sboms" ]       && echo "  SBOMs:          $(printf '%s\n' "$sboms" | rel | head -n 4 | paste -sd ' ' -)  (scan with trivy sbom FILE)"
if [ -n "$reports" ]; then
  echo "  trivy JSON reports: $(printf '%s\n' "$reports" | rel | head -n 4 | paste -sd ' ' -)  (re-render or map with trivy convert)"
fi
[ -z "$tf$plans$cfn$k8s$charts$dockerfiles$arm$locks$sboms" ] && echo "  nothing recognised: a scan would give Results: [] and exit 0"

# --- Compliance specs -----------------------------------------------------------------------
specs="$(printf '%s\n' "$yamls" | grep . | tr '\n' '\0' | xargs -0 grep -lE '^spec:' 2>/dev/null | tr '\n' '\0' | xargs -0 grep -lE '^[[:space:]]+controls:' 2>/dev/null || true)"
if [ -n "$specs" ]; then
  echo "compliance specs (run with --compliance @<path>):"
  printf '%s\n' "$specs" | while IFS= read -r f; do
    sid="$(sed -n 's/^[[:space:]]*id:[[:space:]]*"\{0,1\}\([^"#]*\)"\{0,1\}.*/\1/p' "$f" | head -n 1 | tr -d ' ')"
    # check IDs: "- id:" items inside a checks: block, or flow style checks: [{id: X}]
    ids="$(awk '
      /^[[:space:]]*checks:/ { match($0, /^[[:space:]]*/); ci=RLENGTH; inck=1;
        line=$0; while (match(line, /id:[[:space:]]*["'\'']?[A-Za-z0-9_.-]+/)) { s=substr(line, RSTART, RLENGTH); sub(/id:[[:space:]]*["'\'']?/, "", s); print s; line=substr(line, RSTART+RLENGTH) }
        next }
      inck { match($0, /^[[:space:]]*/); if (RLENGTH <= ci && $0 !~ /^[[:space:]]*$/) { inck=0; next }
             if ($0 ~ /id:/) { s=$0; sub(/.*id:[[:space:]]*["'\'']?/, "", s); sub(/["'\''[:space:]}].*/, "", s); print s } }
    ' "$f")"
    nctl=$(grep -cE '^[[:space:]]+-[[:space:]]+(id|name):' "$f" || true)
    manual=$(grep -cE '^[[:space:]]*checks:[[:space:]]*(null|~|\[\])?[[:space:]]*$' "$f" || true)
    # a "checks:" line with nothing after it is either a block list or null; count only the ones not followed by "- id"
    manual=$(awk '/^[[:space:]]*checks:[[:space:]]*(null|~|\[\])[[:space:]]*$/ {n++} /^[[:space:]]*checks:[[:space:]]*$/ {getline nx; if (nx !~ /-[[:space:]]*id:/) n++} END {print n+0}' "$f")
    echo "  $(printf '%s' "$f" | rel): id=$sid, $(count "$ids") check refs, $manual manual control(s) (always PASS)"
    avd="$(printf '%s\n' "$ids" | grep -E '^[Aa][Vv][Dd]-(AWS|AZU|GCP|DIG|NIF|OCI|CLDSTK|GIT|KSV|KCV|DS|KUBE|OPNSTK)-' || true)"
    [ -n "$avd" ] && echo "    WARNING: built-in IDs with the old AVD- prefix never match in 0.77 (control shows PASS): $(printf '%s ' $avd)"
    low="$(printf '%s\n' "$ids" | grep -E '[a-z]' | grep -vE '^(AVD-[A-Z0-9-]+)$' || true)"
    [ -n "$low" ] && echo "    WARNING: lowercase IDs never match (case-sensitive): $(printf '%s ' $low)"
    bad="$(printf '%s\n' "$ids" | grep . | grep -viE '^(cve-|dla-|ghsa-|vuln-|secret-|avd-|(aws|azu|gcp|dig|nif|oci|cldstk|git|ksv|kcv|ds|kube|opnstk)-)' || true)"
    [ -n "$bad" ] && echo "    ERROR: unsupported ID prefix, the run will fail (exit 1): $(printf '%s ' $bad)"
  done
fi

# --- Custom checks -----------------------------------------------------------------------------
regos="$(pfind -type f -name '*.rego' ! -name '*_test.rego' -print | tr '\n' '\0' | xargs -0 grep -l '^# METADATA' 2>/dev/null \
        | tr '\n' '\0' | xargs -0 grep -lE '^#[[:space:]]+custom:' 2>/dev/null || true)"
if [ -n "$regos" ]; then
  echo "custom Trivy checks (--config-check <dir> --check-namespaces <prefix>):"
  printf '%s\n' "$regos" | xargs -n1 dirname | sort -u | while IFS= read -r d; do
    echo "  $(printf '%s' "$d" | rel)/: $(printf '%s\n' "$regos" | grep -c "^$d/[^/]*$") check(s)"
  done
  pkgs="$(printf '%s\n' "$regos" | tr '\n' '\0' | xargs -0 sed -n 's/^package[[:space:]]\{1,\}\([A-Za-z0-9_.]*\).*/\1/p' | sort -u)"
  prefixes="$(printf '%s\n' "$pkgs" | cut -d. -f1 | sort -u | grep -v '^builtin$' | paste -sd, -)"
  [ -n "$prefixes" ] && echo "  namespaces to pass: --check-namespaces $prefixes   (without it these checks never run)"
  printf '%s\n' "$pkgs" | grep -q '^builtin\.' && echo "  WARNING: a custom check uses package builtin.*: it can collide with or shadow built-in checks"
  printf '%s\n' "$regos" | while IFS= read -r f; do
    id="$(sed -n 's/^#[[:space:]]*id:[[:space:]]*"\{0,1\}\([^" ]*\).*/\1/p' "$f" | head -n 1)"
    [ -z "$id" ] && echo "  WARNING: $(printf '%s' "$f" | rel) has no custom.id"
    if [ -n "$id" ] && ! printf '%s' "$id" | grep -qiE '^(avd-|(aws|azu|gcp|dig|nif|oci|cldstk|git|ksv|kcv|ds|kube|opnstk)-)'; then
      echo "  NOTE: $(printf '%s' "$f" | rel) id $id can't be referenced from a compliance spec (unsupported check ID); use AVD-$id"
    fi
    if grep -q 'terraform-raw' "$f"; then
      echo "  NOTE: $(printf '%s' "$f" | rel) uses terraform-raw: add --raw-config-scanners terraform"
    fi
    if grep -qE 'schema\["cloud"\]' "$f" && grep -qE '\.tags\b' "$f"; then
      echo "  WARNING: $(printf '%s' "$f" | rel) reads .tags from the cloud schema, where buckets have none: the check is dropped (ERROR log, hidden by -q)"
    fi
    grep -qE '^#[[:space:]]+schemas:' "$f" || echo "  NOTE: $(printf '%s' "$f" | rel) has no schemas: no type-checking, wrong paths just never match"
  done
  echo "  tip: run once with -d and grep 'rego' to confirm each check loaded"
fi

# --- Inline ignores -------------------------------------------------------------------------------
srcs="$(printf '%s\n' "$tf" "$yamls" "$dockerfiles" "$cfn" | grep . | sort -u || true)"
if [ -n "$srcs" ]; then
  ig="$(printf '%s\n' "$srcs" | tr '\n' '\0' | xargs -0 grep -HnE 'trivy:ignore:' 2>/dev/null || true)"
  if [ -n "$ig" ]; then
    echo "inline trivy:ignore comments: $(count "$ig") (NOT listed by --show-suppressed: attach this list to evidence)"
    printf '%s\n' "$ig" | head -n 8 | rel | sed 's/^/  /'
    printf '%s\n' "$ig" | grep -oE 'exp:[0-9]{4}-[0-9]{2}-[0-9]{2}' | sort -u | while IFS= read -r e; do
      d="${e#exp:}"; [[ "$d" < "$today" ]] && echo "  expired $e: those findings are back"
    done
    if [ -n "$k8s" ]; then
      k8sig="$(printf '%s\n' "$ig" | grep -F -f <(printf '%s\n' "$k8s") || true)"
      [ -n "$k8sig" ] && echo "  WARNING: inline ignores in plain Kubernetes YAML are not supported; use .trivyignore.yaml with paths: $(printf '%s\n' "$k8sig" | cut -d: -f1 | rel | sort -u | paste -sd ' ' -)"
    fi
  fi
fi

# --- Live targets ----------------------------------------------------------------------------------
if [ -n "${KUBECONFIG:-}" ] || [ -f "$HOME/.kube/config" ]; then
  echo "kubeconfig: present -> 'trivy k8s' would scan the CURRENT context and start a node-collector Job; confirm the cluster first"
fi
exit 0
