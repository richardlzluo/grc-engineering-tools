# Evidence, CI gates and handing results on (Kyverno CLI 1.20.0 / 1.19.2)

Observed with the CLI versions named, unless marked *docs*.

## Report shape (`apply -p`)

`kyverno apply … -p` prints one merged report. The default is YAML; `--output-format json` gives JSON. Without `-p`, `--output-format json` only prints `Warning: --output-format json has no effect without --policy-report or --generate-exceptions`.

```text
{ apiVersion: "openreports.io/v1alpha1", kind: "ClusterReport", metadata: {name: "merged"},
  summary: {pass, fail, warn, error, skip},
  results: [ { source: "KyvernoValidatingPolicy" | "kyverno" (legacy),
               policy, rule: "validation" | "exception" | "" | <legacy rule name>,
               result: "pass"|"fail"|"warn"|"error"|"skip", scored, message,
               resources: [ {apiVersion, kind, namespace, name} ],     # [{}] for JSON payloads
               properties: {process, "cel.validationIndex"?, exceptions?},
               timestamp: {seconds, nanos} } ] }
```

- It is **not** a `wgpolicyk8s.io` PolicyReport, the kind clusters write and c2pcli reads. See the c2pcli section.
- With 1.20, CEL results carry `rule: validation`; with 1.19, `rule: null`. Exceptions give `rule: exception`. Resources excluded by `matchConditions` give `skip` with an empty rule.
- 1.20 writes JSON to stdout and the progress text to stderr, so `2>/dev/null > out/report.json` is clean. **1.19 prints `Warning: … deprecated` on stdout** before the JSON when legacy kinds load. Add `| grep -v '^Warning: '`.

```bash
jq -r '.summary | "pass=\(.pass) fail=\(.fail) warn=\(.warn) error=\(.error) skip=\(.skip)"' out/report.json
jq -r '.results[] | select(.result=="fail" or .result=="error")
       | [.policy, (.resources[0] | "\(.kind // "")/\(.namespace // "")/\(.name // "")"), .message] | @tsv' out/report.json
jq -r '.results[] | select(.rule=="exception") | [.policy, .resources[0].name, .properties.exceptions] | @tsv' out/report.json
```

To add control IDs, join the report with the policies' annotations (needs PyYAML):

```bash
python3 - <<'EOF' > out/policy-controls.json
import glob, json, yaml
m = {}
for f in glob.glob('policies/*.yaml'):
    for d in yaml.safe_load_all(open(f)):
        if d and d.get('kind', '').endswith('Policy'):
            m[d['metadata']['name']] = (d['metadata'].get('annotations') or {}).get('compliance.example.com/controls', 'UNMAPPED')
print(json.dumps(m))
EOF
jq -r --slurpfile m out/policy-controls.json '.results[] | select(.result=="fail")
       | [($m[0][.policy] // "UNMAPPED"), .policy, .resources[0].name, .message] | @tsv' out/report.json
```

## CI gate that can't pass on nothing

```bash
set -u
export KYVERNO_EXPERIMENTAL=1
mkdir -p out
kyverno version | head -1 > out/kyverno-version.txt

# 1. Preflight: every file under policies/ and exceptions/ must load (stray objects and legacy kinds exit 1)
kyverno oci validate policies/ || exit 1

# 2. Unit tests: every folder with a kyverno-test.yaml
kyverno test tests/ --require-tests || exit 1

# 3. Gate: evaluate the real manifests and check that policies actually loaded
kyverno apply policies/ --resource manifests/ --exceptions-within-policies \
  --warn-no-pass --warn-exit-code 3 > out/apply.txt 2>&1
rc=$?
n=$(grep -oE 'Applying [0-9]+ policy rule' out/apply.txt | grep -oE '[0-9]+')
[ "${n:-0}" -gt 0 ] || { echo "no policies loaded"; exit 1; }

# 4. Evidence: the same evaluation as a report (-p suppresses the "Applying N" line, so it can't be the gate)
kyverno apply policies/ --resource manifests/ --exceptions-within-policies -p --output-format json \
  2>/dev/null > out/report.json

case $rc in 0) echo pass ;; 3) echo "nothing evaluated"; exit 3 ;; *) echo "violations or error"; exit 1 ;; esac
```

- Step 1 catches what `apply` silently drops. A non-policy object or legacy kind makes `oci validate` exit 1 and print the file.
- `oci validate --strict` also fails on warnings such as an expired exception (help text).
- `apply` prints `Applying N policy rule(s) to M resource(s)` only **without** `-p` (observed), so the gate and the evidence are two runs over the same inputs.
- If exceptions sit outside the policy directory, pass each with `--exception`.
- Rendered Helm or Kustomize output must be produced first (`helm template`, `kustomize build`). Kyverno reads only plain manifests.

**Legacy policies in the same pipeline:** run them in a separate step with `kyverno-1.19`. 1.20 fails the whole run if any legacy kind is present. Keep `policies/` (CEL) and `policies-legacy/` apart.

## Evidence to keep

1. The policy and exception files (the exceptions carry the ticket, approver and expiry annotations, which no report reproduces).
2. `out/report.json` with its summary, plus `out/apply.log` (it shows how many policy rules were applied).
3. Test results (`tests.json` or JUnit), which show each policy was exercised with passing and failing fixtures.
4. CLI versions (`kyverno version`, and `kyverno-1.19 version` if used) and which policies ran on which CLI.
5. The control mapping: the policy annotations, or the user's matrix.

State the limits:
- an offline `apply` checks the manifests in the repo, not what is running;
- `Audit`/`Warn` policies were evaluated as `Deny`;
- JSON-mode reports don't identify resources beyond the message.

## Handing results to c2pcli (`result2oscal`), tested with c2pcli 2.0.0-rc.1

c2pcli's Kyverno plugin reads four `v1 List` files from `policy-results-dir` and matches report results to checks by **policy name = `Check_Id`** (see the c2pcli skill). Tested facts from its source and runs:
- It reads results **only** from `policyreports.wgpolicyk8s.io.yaml`. `clusterpolicyreports.wgpolicyk8s.io.yaml` must exist and parse, but its results are **never used**. A CLI report placed there produced observations with no subjects, exit 0.
- Each resource needs a `uid`. Without one, `result2oscal` fails OSCAL schema validation (exit 1). The CLI's report has no UIDs; cluster reports do.
- The report's `apiVersion`/`kind` (`openreports.io` `ClusterReport`) didn't matter, since only `results[].policy/result/message/resources` are read.
- It worked for a legacy ClusterPolicy (1.19) **and** a 1.20 ValidatingPolicy. c2pcli's Kyverno `oscal2policy` only copies the policy folder, so CEL policies are fine.

```bash
kyverno apply policies/ --resource manifests/ -p --output-format json 2>/dev/null | grep -v '^Warning: ' > out/report.json
python3 - <<'EOF'
import json, uuid, yaml   # PyYAML
rep = json.load(open('out/report.json'))
for r in rep['results']:
    for res in r.get('resources', []):
        key = f"{res.get('apiVersion')}/{res.get('kind')}/{res.get('namespace','')}/{res.get('name')}"
        res.setdefault('uid', str(uuid.uuid5(uuid.NAMESPACE_URL, key)))   # deterministic, per resource
def lst(items): return {"apiVersion": "v1", "kind": "List", "items": items}
d = 'policy-results/'
yaml.safe_dump(lst([rep]), open(d + 'policyreports.wgpolicyk8s.io.yaml', 'w'))
for f in ('clusterpolicyreports.wgpolicyk8s.io.yaml', 'policies.kyverno.io.yaml', 'clusterpolicies.kyverno.io.yaml'):
    yaml.safe_dump(lst([]), open(d + f, 'w'))
EOF
c2pcli result2oscal -c c2p-config.yaml -d cd.json -n nist_800_53 -p ./c2p-plugins -o assessment-results.json
```

**Observed:** `cm-7_smt` → `not-satisfied`, with two subjects (`good`: pass, `bad`: fail) and the policy messages as reasons. Tell the user that the UIDs are synthetic (derived from kind/namespace/name), and that the result describes the manifests checked offline, not a cluster.
