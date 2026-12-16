#!/usr/bin/env bash
# kyverno-env.sh [dir]
#
# Read-only probe the kyverno skill runs before evaluating policies. It reports:
#   - the `kyverno` CLI and its version, and a legacy CLI for kyverno.io
#     policies (KYVERNO_LEGACY_BIN, or kyverno-1.19 / kyverno-1.18 / ... on PATH);
#   - every YAML document under [dir], classified: CEL policies and exceptions
#     (policies.kyverno.io), legacy policies and exceptions (kyverno.io), test
#     files (cli.kyverno.io Test, or the old `kyverno create test` format), and
#     other Kubernetes objects;
#   - which CLI can run each policy file (1.20 refuses kyverno.io kinds);
#   - the loader traps that make `kyverno apply` silently load 0 policies:
#     non-policy objects mixed into policy files or directories, policies under
#     dot-named directories, and the `.` path itself;
#   - policy problems: plural-less resource names (`pod`), Audit/Warn actions
#     (still "fail" in the CLI), no control-ID annotation;
#   - exceptions without a recorded reason, ones relying on metadata.namespace
#     for scope, and their compensating controls;
#   - test files the runner rejects (create-test format) and expected resource
#     names that no resource file defines (the expectation then applies to ALL
#     resources);
#   - whether a kubeconfig exists (--cluster and migrate would use it).
#
# Never runs a policy, never contacts a cluster or registry, writes nothing.
# Skips .git, node_modules, .terraform, .venv and vendor. Always exits 0.
# Deep checks need python3 with PyYAML (set KYVERNO_ENV_PYTHON to pick one);
# without it only a grep-based summary is printed.
#
# Environment:
#   KYVERNO_BIN         use this kyverno binary instead of the one on PATH
#   KYVERNO_LEGACY_BIN  a CLI <= 1.19 for kyverno.io/v1 ClusterPolicy and friends
#   KYVERNO_ENV_PYTHON  python with PyYAML for the deep checks
set -u
dir="${1:-$PWD}"
TESTED_CURRENT="1.20.0"; TESTED_LEGACY="1.19.2"   # keep in step with SKILL.md

ver_of() { "$1" version 2>/dev/null | sed -n 's/^Version: //p' | head -n 1; }

# --- Binaries -------------------------------------------------------------------------
bin="${KYVERNO_BIN:-$(command -v kyverno 2>/dev/null || true)}"
if [ -n "$bin" ] && [ -x "$bin" ]; then
  v="$(ver_of "$bin")"
  echo "kyverno: $bin"
  echo "version: ${v:-unknown}   (skill written against $TESTED_CURRENT)"
  case "$v" in
    1.2[0-9]*|1.[3-9][0-9]*) echo "  runs CEL policies (policies.kyverno.io) only; kyverno.io ClusterPolicy/Policy/v2 PolicyException exit 1" ;;
    1.19*) echo "  1.19 runs both CEL and legacy kyverno.io policies (legacy with deprecation warnings on stdout)" ;;
    1.1[0-8]*) echo "  NOTE: older than 1.19: CEL policy support and API versions differ from the skill" ;;
  esac
else
  echo "kyverno: NOT FOUND (not on PATH, KYVERNO_BIN unset)"
  echo "install: brew install kyverno, or a release archive from github.com/kyverno/kyverno/releases"
fi
legacy="${KYVERNO_LEGACY_BIN:-}"
if [ -z "$legacy" ]; then
  for c in kyverno-1.19 kyverno-1.18 kyverno-1.17 kyverno119 kyverno-legacy; do
    p="$(command -v "$c" 2>/dev/null || true)"; [ -n "$p" ] && { legacy="$p"; break; }
  done
fi
if [ -n "$legacy" ] && [ -x "$legacy" ]; then
  echo "legacy CLI: $legacy  version: $(ver_of "$legacy")   (tested: $TESTED_LEGACY)"
else
  echo "legacy CLI: none (needed only for kyverno.io/v1 ClusterPolicy/Policy; v1.19.2 release archive, verify with checksums.txt)"
fi
[ -n "${KYVERNO_EXPERIMENTAL:-}" ] && echo "KYVERNO_EXPERIMENTAL=${KYVERNO_EXPERIMENTAL} (fix/oci commands enabled)"

if [ ! -d "$dir" ]; then
  echo "dir: $dir is not a directory"
  exit 0
fi
abs="$(cd "$dir" && pwd)"
echo "dir: $abs"
case "$(basename "$abs")" in .*) echo "WARNING: this directory's name starts with '.': 'kyverno apply <it>' loads 0 policies (exit 0); pass the files or a renamed directory" ;; esac
echo "NOTE: never pass '.' or './' as the policy path: it loads 0 policies (exit 0); use \"\$PWD\" or a named subdirectory"

# --- Deep scan (python + PyYAML) ------------------------------------------------------------
py="${KYVERNO_ENV_PYTHON:-python3}"
if command -v "$py" >/dev/null 2>&1 && "$py" -c 'import yaml' >/dev/null 2>&1; then
  "$py" - "$abs" <<'PYEOF'
import os, sys, re, yaml
root = sys.argv[1]
SKIP = {'.git', 'node_modules', '.terraform', '.venv', 'venv', 'vendor'}
CEL_POL = {'ValidatingPolicy','MutatingPolicy','GeneratingPolicy','ImageValidatingPolicy','DeletingPolicy',
           'NamespacedValidatingPolicy','NamespacedMutatingPolicy','NamespacedGeneratingPolicy',
           'NamespacedImageValidatingPolicy','NamespacedDeletingPolicy'}
ADM = {'ValidatingAdmissionPolicy','ValidatingAdmissionPolicyBinding','MutatingAdmissionPolicy','MutatingAdmissionPolicyBinding'}
LEGACY = {'ClusterPolicy','Policy','CleanupPolicy','ClusterCleanupPolicy','PolicyException'}

def rel(p): return os.path.relpath(p, root)
def cls(d):
    av, k = str(d.get('apiVersion','')), str(d.get('kind',''))
    g = av.split('/')[0] if '/' in av else ''
    if g == 'policies.kyverno.io':
        return 'cel-exception' if k == 'PolicyException' else ('cel-policy' if k in CEL_POL else 'cel-unknown-kind')
    if g == 'kyverno.io' and k in LEGACY: return 'legacy-exception' if k == 'PolicyException' else 'legacy-policy'
    if g == 'admissionregistration.k8s.io' and k in ADM: return 'admission-policy'
    if g == 'cli.kyverno.io' and k == 'Test': return 'test'
    if g == 'cli.kyverno.io': return 'cli-other'
    if not av and 'policies' in d and 'results' in d: return 'test-old-format'
    if av and k: return 'k8s-object'
    return 'other'

files = {}
for dp, dns, fns in os.walk(root):
    dns[:] = [x for x in dns if x not in SKIP]
    for fn in fns:
        if not fn.endswith(('.yaml','.yml')): continue
        p = os.path.join(dp, fn)
        try:
            docs = [d for d in yaml.safe_load_all(open(p, encoding='utf-8', errors='replace')) if isinstance(d, dict)]
        except Exception as e:
            files[p] = [('unparseable', None)]; continue
        files[p] = [(cls(d), d) for d in docs]

policyish = {'cel-policy','cel-exception','legacy-policy','legacy-exception','admission-policy'}
count = {}
for p, ds in files.items():
    for c, _ in ds: count[c] = count.get(c, 0) + 1
if not any(c in policyish or c.startswith('test') for c in count):
    print("found: no Kyverno policies, exceptions or tests")
else:
    print("found: " + ", ".join(f"{k}={v}" for k, v in sorted(count.items())))

# per policy file
pol_files = [p for p, ds in files.items() if any(c in policyish for c, _ in ds)]
for p in sorted(pol_files):
    ds = files[p]
    kinds = sorted({(d.get('kind') if d else '?') for c, d in ds if c in policyish})
    names = [d['metadata'].get('name') for c, d in ds if c in policyish and isinstance(d.get('metadata'), dict)]
    leg = any(c.startswith('legacy') for c, _ in ds)
    cli = 'kyverno-1.19 (legacy)' if leg else 'kyverno 1.20'
    print(f"  {rel(p)}: {','.join(kinds)} [{', '.join(n for n in names if n)}] -> {cli}")
    others = [d.get('kind') for c, d in ds if c not in policyish and c not in ('other',)]
    if others:
        print(f"    WARNING: also contains {', '.join(map(str, others))}: 'apply' drops EVERY policy in this file (0 loaded, exit 0)")
    if leg and any(c.startswith('cel') for c, _ in ds):
        print("    WARNING: legacy and CEL kinds in one file: 1.20 refuses the whole file")
    for c, d in ds:
        if c != 'cel-policy': continue
        md = d.get('metadata') or {}; sp = d.get('spec') or {}
        n = md.get('name'); ann = md.get('annotations') or {}
        acts = sp.get('validationActions') or []
        if any(a in ('Audit','Warn') for a in acts):
            print(f"    NOTE: {n}: validationActions {acts}: the CLI still reports fail and exits 1")
        for rr in ((sp.get('matchConstraints') or {}).get('resourceRules') or []):
            for r in rr.get('resources') or []:
                if r in ('pod','deployment','service','namespace','configmap','secret','statefulset','daemonset','job','cronjob','ingress'):
                    print(f"    WARNING: {n}: resources: [{r}] is singular: matches nothing; use the plural ({r}s)")
        if not any(re.search(r'control|nist|cis|soc|iso|pci', k + str(v), re.I) for k, v in ann.items()):
            print(f"    NOTE: {n}: no control-ID annotation (reports can't be mapped to controls without one)")
        if (sp.get('evaluation') or {}).get('mode') == 'JSON':
            print(f"    NOTE: {n}: JSON mode: run with --json <payload>; report resources are empty, put identities in messageExpression")

# directories: mixtures that break 'apply DIR'
by_dir = {}
for p, ds in files.items():
    by_dir.setdefault(os.path.dirname(p), []).append((p, ds))
for d, items in sorted(by_dir.items()):
    has_pol = any(c in policyish for _, ds in items for c, _ in ds)
    if not has_pol: continue
    sub = [(p, ds) for p, ds in files.items() if p.startswith(d + os.sep)]   # the whole subtree, not just this level
    strays = sorted({rel(p) for p, ds in sub if any(c in ('k8s-object','cli-other','cel-unknown-kind','unparseable') for c, _ in ds)})
    leg = any(c.startswith('legacy') for _, ds in items for c, _ in ds)
    cel = any(c.startswith('cel') for _, ds in items for c, _ in ds)
    r = rel(d) if d != root else '.'
    if strays:
        print(f"  WARNING: 'kyverno apply {r}' (or any parent directory) loads 0 policies, exit 0: non-policy files here: {' '.join(strays[:5])}")
    if leg and cel:
        print(f"  WARNING: {r} mixes legacy kyverno.io and CEL policies: 1.20 fails the whole directory; split them")
    if any(c == 'cel-exception' or c == 'legacy-exception' for _, ds in items for c, _ in ds):
        print(f"  NOTE: {r} holds exceptions: 'apply {r}' ignores them unless --exceptions-within-policies")
    if any(part.startswith('.') and part not in ('.',) for part in os.path.relpath(d, root).split(os.sep)):
        print(f"  WARNING: {r} is under a dot-named directory: passing it to 'apply' loads 0 policies")

# exceptions
for p, ds in sorted(files.items()):
    for c, d in ds:
        if c not in ('cel-exception','legacy-exception'): continue
        md = d.get('metadata') or {}; sp = d.get('spec') or {}
        n = md.get('name'); ann = md.get('annotations') or {}
        reason = any(re.search(r'ticket|reason|exception-id|approv|justif|expir', k, re.I) for k in ann)
        comp = len(sp.get('validations') or [])
        mc = ' '.join(str(x.get('expression','')) for x in (sp.get('matchConditions') or []))
        print(f"  exception {n} ({rel(p)}): compensating controls={comp}" + ("" if reason else "  WARNING: no reason/ticket/approver annotation"))
        if c == 'cel-exception' and md.get('namespace') and 'namespace' not in mc:
            print(f"    NOTE: scoped only by metadata.namespace={md.get('namespace')}: the CLI applies it in every namespace; add a namespace matchCondition")
        if c == 'legacy-exception':
            print("    NOTE: kyverno.io PolicyException: legacy CLI only")

# tests
res_names = {}
for p, ds in files.items():
    for c, d in ds:
        if c == 'k8s-object' and isinstance(d.get('metadata'), dict):
            res_names.setdefault(os.path.abspath(p), set()).add(d['metadata'].get('name'))
for p, ds in sorted(files.items()):
    for c, d in ds:
        if c == 'test-old-format':
            print(f"  WARNING: {rel(p)}: old/create-test format (no apiVersion: cli.kyverno.io/v1alpha1, kind: Test): 'kyverno test' rejects it; 'fix test' can't repair it")
        if c != 'test': continue
        base = os.path.dirname(p)
        defined = set()
        for rf in (d.get('resources') or []):
            defined |= res_names.get(os.path.abspath(os.path.join(base, rf)), set())
        pols = d.get('policies') or []
        missing = [x for x in pols if not str(x).startswith(('http://','https://')) and not os.path.exists(os.path.join(base, x))]
        print(f"  test {rel(p)}: {len(d.get('results') or [])} expectations, {len(pols)} policy file(s)")
        if missing: print(f"    WARNING: policy files not found: {' '.join(missing)}")
        for r in (d.get('results') or []):
            if 'namespace' in r or 'resource' in r:
                print("    WARNING: result uses 'resource'/'namespace' (create-test format): rejected by 'kyverno test'")
                break
        if d.get('resources'):
            unknown = sorted({n.split('/')[-1] for r in (d.get('results') or []) for n in (r.get('resources') or [])} - defined)
            if unknown:
                print(f"    WARNING: expected resource names not in the test's resource files: {' '.join(unknown)} -> those expectations apply to ALL resources")
PYEOF
else
  echo "deep checks skipped: no python with PyYAML (set KYVERNO_ENV_PYTHON). Basic scan:"
  find "$abs" \( -name .git -o -name node_modules -o -name .terraform -o -name .venv -o -name vendor \) -prune -o \
       -type f \( -name '*.yaml' -o -name '*.yml' \) -print 2>/dev/null \
    | while IFS= read -r f; do
        a="$(grep -hE '^apiVersion:' "$f" | sort -u | tr '\n' ' ')"
        case "$a" in *kyverno.io*) echo "  ${f#$abs/}: $a";; esac
      done | head -n 40
fi

# --- Live targets ------------------------------------------------------------------------
if [ -n "${KUBECONFIG:-}" ] || [ -f "$HOME/.kube/config" ]; then
  echo "kubeconfig: present -> 'apply --cluster' and 'migrate' would use the CURRENT context; confirm first"
fi
exit 0
