#!/usr/bin/env bash
# grc-env.sh [dir]
#
# Read-only probe the grc-router skill runs before choosing a tool. It reports:
#   - which of the eight GRC CLIs are on PATH (path only: no version calls,
#     because checkov, prowler and oscal-cli take seconds to start);
#   - what is in [dir] that points at one tool or another: OSCAL documents by
#     model and oscal-version, a trestle workspace, IaC (Terraform, plan JSON,
#     CloudFormation, Kubernetes, Helm, Kustomize, Dockerfiles, CI pipelines),
#     Rego, and each tool's own config files;
#   - whether live targets are configured (kubeconfig, cloud and GitHub
#     credentials), by name only. It never prints a value or calls an API.
# [dir] defaults to the current directory.
#
# Always exits 0. Read the output, not the exit status.
set -u
set -f            # no globbing of file names in the loops below
IFS=$'\n'        # loop over newline-separated paths, so spaces in names are safe
dir="${1:-$PWD}"
if ! cd "$dir" 2>/dev/null; then
  echo "directory: $dir (not readable)"
  exit 0
fi
echo "directory: $PWD"

# --- Tools on PATH --------------------------------------------------------
echo "tools on PATH:"
for t in trestle oscal-cli c2pcli lula opa conftest checkov prowler trivy kyverno kyverno-1.19 lynis; do
  p="$(command -v "$t" 2>/dev/null || true)"
  printf '  %-10s %s\n' "$t" "${p:-not found}"
done

# --- Files in the tree ----------------------------------------------------
# Depth 5, skipping VCS, dependency, virtualenv, Terraform cache and output dirs.
files="$(find . -maxdepth 5 \
  \( -name .git -o -name node_modules -o -name .venv -o -name venv -o -name .terraform \
     -o -name __pycache__ -o -name dist -o -name output \) -prune -o -type f -print 2>/dev/null)"
count() { [ -n "$files" ] || { echo 0; return; }; printf '%s\n' "$files" | grep -cE "$1"; }
pick()  { [ -n "$files" ] && printf '%s\n' "$files" | grep -E "$1"; }
has_dir() { find . -maxdepth 5 -type d -name "$1" ! -path '*/node_modules/*' ! -path '*/.git/*' 2>/dev/null | head -n 1; }

echo "signals in tree:"
said=0
say() { echo "  $*"; said=1; }

# trestle workspace: a .trestle directory here or above.
d="$PWD"
while [ -n "$d" ]; do
  if [ -d "$d/.trestle" ]; then say "trestle workspace: $d"; break; fi
  [ "$d" = "/" ] && break
  d="$(dirname "$d")"
done

# OSCAL documents: JSON/YAML/XML that carry an oscal-version. The model is the
# first OSCAL root key found in the file.
models='catalog|profile|component-definition|system-security-plan|assessment-plan|assessment-results|plan-of-action-and-milestones|mapping-collection'
oscal=""
for f in $(pick '\.(json|ya?ml|xml)$' | head -n 2000); do
  grep -qE 'oscal-version' "$f" 2>/dev/null || continue
  m="$(grep -oE "(\"|^|<)($models)(\"[[:space:]]*:|:|[[:space:]>])" "$f" 2>/dev/null | head -n 1 | tr -d '"<>: ')"
  v="$(grep -oE 'oscal-version("[[:space:]]*:[[:space:]]*"|:[[:space:]]*"?|>)[0-9.]+' "$f" 2>/dev/null | head -n 1 | grep -oE '[0-9.]+$')"
  oscal="$oscal${m:-unknown} ${v:-?} $f
"
done
if [ -n "$oscal" ]; then
  n="$(printf '%s' "$oscal" | grep -c .)"
  say "OSCAL documents: $n"
  printf '%s' "$oscal" | head -n 15 | while IFS=" " read -r m v f; do echo "    $m (oscal $v): $f"; done
  [ "$n" -gt 15 ] && echo "    ... $((n - 15)) more"
  vs="$(printf '%s' "$oscal" | cut -d' ' -f2 | sort -u | tr '\n' ' ')"
  case " $vs" in *" 1.2."*) say "note: OSCAL 1.2.x present; Lula 1 reads only 1.0.x-1.1.3";; esac
fi

# IaC and config that scanners and conftest read.
n=$(count '\.tf$');                     [ "$n" -gt 0 ] && say "Terraform .tf files: $n"
for f in $(pick '\.json$' | head -n 500); do
  grep -qE '"(planned_values|resource_changes)"' "$f" 2>/dev/null && say "Terraform plan JSON: $f"
done
for f in $(pick '\.(ya?ml|json|template)$' | head -n 2000); do
  grep -qE 'AWSTemplateFormatVersion' "$f" 2>/dev/null && say "CloudFormation: $f"
done
k8s=0
for f in $(pick '\.ya?ml$' | head -n 2000); do
  grep -qE '^apiVersion:' "$f" 2>/dev/null && grep -qE '^kind:' "$f" 2>/dev/null && k8s=$((k8s + 1))
done
[ "$k8s" -gt 0 ] && say "Kubernetes manifests (apiVersion + kind): $k8s"
n=$(count '/Chart\.yaml$');              [ "$n" -gt 0 ] && say "Helm charts: $n"
n=$(count '/kustomization\.ya?ml$');     [ "$n" -gt 0 ] && say "Kustomize overlays: $n"
n=$(count '/Dockerfile[^/]*$|\.dockerfile$'); [ "$n" -gt 0 ] && say "Dockerfiles: $n"
n=$(count '/\.github/workflows/[^/]+\.ya?ml$|/\.gitlab-ci\.yml$|/Jenkinsfile$|azure-pipelines\.ya?ml$')
[ "$n" -gt 0 ] && say "CI pipeline files: $n"

# Dependency lockfiles and SBOMs (vulnerability scanning: trivy).
n=$(count '/(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|requirements[^/]*\.txt|poetry\.lock|Pipfile\.lock|uv\.lock|go\.mod|Cargo\.lock|pom\.xml|gradle\.lockfile|Gemfile\.lock|composer\.lock|packages\.lock\.json)$')
[ "$n" -gt 0 ] && say "dependency lockfiles/manifests: $n"
sb=0
for f in $(pick '\.json$' | head -n 500); do
  grep -qE '"bomFormat"[[:space:]]*:[[:space:]]*"CycloneDX"|"spdxVersion"' "$f" 2>/dev/null && sb=$((sb + 1))
done
[ "$sb" -gt 0 ] && say "SBOMs (CycloneDX/SPDX JSON): $sb"

# Kyverno policies (CEL vs legacy) and CLI tests.
kc=0; kl=0; kt=0
for f in $(pick '\.ya?ml$' | head -n 2000); do
  grep -qE '^apiVersion:[[:space:]]*policies\.kyverno\.io/' "$f" 2>/dev/null && kc=$((kc + 1))
  grep -qE '^apiVersion:[[:space:]]*kyverno\.io/v[12]' "$f" 2>/dev/null && kl=$((kl + 1))
  grep -qE '^apiVersion:[[:space:]]*cli\.kyverno\.io/' "$f" 2>/dev/null && kt=$((kt + 1))
done
[ "$kc" -gt 0 ] && say "Kyverno CEL policy files (policies.kyverno.io): $kc"
[ "$kl" -gt 0 ] && say "Kyverno legacy policy files (kyverno.io ClusterPolicy/Policy/PolicyException): $kl (Kyverno CLI 1.20 refuses these; needs 1.19)"
[ "$kt" -gt 0 ] && say "Kyverno CLI test files: $kt"

# Rego and policy-tool config.
n=$(count '\.rego$')
if [ "$n" -gt 0 ]; then
  t=$(count '_test\.rego$')
  say "Rego files: $n ($t tests)"
  v0=0
  for f in $(pick '\.rego$' | head -n 500); do
    grep -qE '^(deny|warn|violation|allow)[A-Za-z0-9_]*\[[a-z_]+\][[:space:]]*\{' "$f" 2>/dev/null && v0=$((v0 + 1))
  done
  [ "$v0" -gt 0 ] && say "note: $v0 Rego file(s) look like v0 syntax (rule[x] { ... })"
fi
for f in $(pick '/(conftest\.(toml|ya?ml|json)|\.manifest|lula-config\.ya?ml|c2p-config\.ya?ml|\.checkov\.ya?ml|mutelist[^/]*\.ya?ml|\.trivyignore(\.ya?ml)?|trivy\.ya?ml)$'); do
  say "config: $f"
done
c2pd="$(has_dir c2p-plugins)"; [ -n "$c2pd" ] && say "c2p plugin dir: $c2pd"

# Lula: validation files (domain + provider) and components that link them.
lv=0; ll=0
for f in $(pick '\.ya?ml$' | head -n 2000); do
  grep -qE '^domain:' "$f" 2>/dev/null && grep -qE '^provider:' "$f" 2>/dev/null && lv=$((lv + 1))
  grep -qE 'rel:[[:space:]]*lula' "$f" 2>/dev/null && ll=$((ll + 1))
done
for f in $(pick '\.json$' | head -n 2000); do
  grep -qE '"rel"[[:space:]]*:[[:space:]]*"lula"' "$f" 2>/dev/null && ll=$((ll + 1))
done
[ "$lv" -gt 0 ] && say "Lula validation files: $lv"
[ "$ll" -gt 0 ] && say "files with rel: lula links: $ll"

# c2p reads Rule_Id / Check_Id props in the trestle namespace.
for f in $(printf '%s' "$oscal" | awk '$1=="component-definition"' | cut -d' ' -f3-); do
  grep -qE 'Rule_Id' "$f" 2>/dev/null && say "component definition with Rule_Id props (c2p input): $f"
done

[ "$said" -eq 0 ] && echo "  none found (no OSCAL, IaC, Rego or tool config within depth 5)"

# --- Live targets (names only) --------------------------------------------
echo "live targets configured:"
lt=0
live() { echo "  $*"; lt=1; }
[ -n "${KUBECONFIG:-}" ] || [ -f "$HOME/.kube/config" ] && live "kubeconfig"
{ [ -n "${AWS_PROFILE:-}" ] || [ -n "${AWS_ACCESS_KEY_ID:-}" ] || [ -f "$HOME/.aws/config" ] || [ -f "$HOME/.aws/credentials" ]; } && live "aws (profile/config present)"
{ [ -n "${AZURE_CLIENT_ID:-}" ] || [ -d "$HOME/.azure" ]; } && live "azure (env or ~/.azure)"
{ [ -n "${GOOGLE_APPLICATION_CREDENTIALS:-}" ] || [ -d "$HOME/.config/gcloud" ]; } && live "gcp (env or gcloud config)"
{ [ -n "${GITHUB_PERSONAL_ACCESS_TOKEN:-}" ] || [ -n "${GITHUB_OAUTH_APP_TOKEN:-}" ] || [ -n "${GITHUB_APP_ID:-}" ]; } && live "github (prowler token variable set)"
[ "$lt" -eq 0 ] && echo "  none"
exit 0
