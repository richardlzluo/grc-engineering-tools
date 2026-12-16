---
name: kyverno
description: Use the Kyverno CLI (`kyverno apply`, `kyverno test`) to evaluate Kubernetes policies offline. Covers writing CEL policies (`policies.kyverno.io/v1` ValidatingPolicy, with notes on Mutating/Generating/ImageValidating/Deleting) for Kubernetes manifests and for JSON payloads such as Terraform plans; unit-testing them with `kyverno-test.yaml`; CI gates on `kyverno apply` that can't silently pass on zero policies; PolicyExceptions with compensating controls and recorded reasons; policy reports (openreports ClusterReport) as audit evidence and as c2pcli result2oscal input; bundle checks with `kyverno oci validate`; and legacy `kyverno.io/v1` ClusterPolicy/Policy, which CLI 1.20 refuses, run with a 1.19 CLI or migrated to CEL. Use whenever a task mentions kyverno, ClusterPolicy, ValidatingPolicy, PolicyException, kyverno-test.yaml, admission policies for Kubernetes, or checking manifests against controls such as Pod Security or NIST 800-53 CM-7.
argument-hint: "[what to do, e.g. 'write and test a kyverno policy that blocks privileged pods, mapped to NIST CM-7']"
allowed-tools: Bash(bash ${CLAUDE_SKILL_DIR}/scripts/kyverno-env.sh*), Bash(kyverno version*), Bash(kyverno-1.19 version*), Bash(kyverno --help*), Bash(kyverno * --help*), Bash(kyverno-1.19 --help*), Bash(kyverno-1.19 * --help*)
---

# kyverno

Written against **Kyverno CLI 1.20.0** (current, CEL policies only) and **1.19.2** (the last CLI that runs legacy `kyverno.io` policies). Unmarked rules were observed with those versions; *docs* marks behaviour taken from the docs only.

If the user typed `/kyverno:kyverno <request>`, treat `$ARGUMENTS` as the task.

## 1. Check the environment first

```bash
bash ${CLAUDE_SKILL_DIR}/scripts/kyverno-env.sh [dir]
```

It finds `kyverno` and a legacy CLI (`$KYVERNO_LEGACY_BIN`, `kyverno-1.19` or similar) and reports their versions. It lists every policy, exception and test file by kind, and says which CLI can run each one. It flags anything that makes `apply` load nothing, such as non-policy objects mixed into policy files or a `.`-named path, along with `create test`-style test files and exceptions without a reason. It never contacts a cluster.

If `kyverno` is missing, don't install it yourself. Point the user to `brew install kyverno` or the release archives at github.com/kyverno/kyverno/releases. For legacy policies, name the 1.19.x release archive and its checksums file.

## 2. Pick the CLI by policy API

| Files contain | Run with | Notes |
|---|---|---|
| `policies.kyverno.io/v1` ValidatingPolicy, MutatingPolicy, GeneratingPolicy, ImageValidatingPolicy, DeletingPolicy, PolicyException (and `Namespaced*`) | **1.20** (`kyverno`) | 1.19 also runs these. |
| `kyverno.io/v1` ClusterPolicy / Policy, `kyverno.io/v2` PolicyException, CleanupPolicy (*docs*) | **1.19** (`kyverno-1.19`) | **1.20 exits 1**: `Kyverno v1.20 removed execution of legacy kyverno.io policy types`. One legacy file anywhere in the path fails the whole 1.20 run. |

Ask which Kyverno version the **cluster** runs before choosing what to write. A 1.20 cluster rejects `ClusterPolicy` objects. Older clusters may serve only the `v1alpha1`/`v1beta1` versions of `policies.kyverno.io`, so check with `kubectl api-resources --api-group=policies.kyverno.io`, with the user's go-ahead. The CLI itself loads `v1alpha1`, `v1beta1` and `v1`. For new policies, write `ValidatingPolicy`. To migrate legacy ones, see `references/policies-and-tests.md`.

## 3. Core loop

```bash
KYVERNO_EXPERIMENTAL=1 kyverno oci validate policies/          # strict preflight: stray files and legacy kinds fail (exit 1)
kyverno test tests/ --require-tests                            # unit tests (kyverno-test.yaml per folder)
kyverno apply policies/ --resource manifests/ --exceptions-within-policies   # gate: exit 1 on any fail
kyverno apply policies/ --resource manifests/ -p --output-format json 2>/dev/null \
  | grep -v '^Warning: ' > out/report.json                     # evidence (openreports ClusterReport)
kyverno apply policies/tf-plan.yaml --json plan.json           # ValidatingPolicy in JSON mode on terraform show -json
```

Read `references/policies-and-tests.md` before writing a policy, exception or test. Read `references/evidence-and-ci.md` before wiring CI, producing evidence or handing results to c2pcli. `references/commands.md` has every flag.

## 4. Rules that prevent most failures

1. **`apply` can pass on zero policies, with exit 0.** Each of these silently loads nothing: a policy path that doesn't exist; a path named `.` or `./` or a dot-directory (the loader treats any name starting with `.` as hidden, so use `"$PWD"` or a named directory); a misspelled `kind`; and **any non-policy object** (a ConfigMap, a CRD, a Pod) in the same file, the same directory or **any subdirectory**, which drops **every** policy loaded from that path. Keep policies and the resources they're tested on in separate trees. The skip is logged only at `-v 3` (`skipping invalid YAML file`). Always check the `Applying N policy rule(s)` line for the expected N. Better, run `KYVERNO_EXPERIMENTAL=1 kyverno oci validate <policy dir>` first: it exits 1 on all of these and never touches the network.
2. **`apply` exit codes:** 1 when any result is `fail` or `error`, or on a load error that isn't skipped (a missing `--resource` file, a CEL compile error, a legacy kind on 1.20, no `--resource`/`--json`/`--cluster`). 0 otherwise, including when **no resource matched** (`pass: 0, fail: 0 … skip: 0`) or every resource was skipped. Add `--warn-no-pass --warn-exit-code 3` to fail when nothing passed. A **misspelled field** in CEL with `?.`/`orValue()` (`c.?secContext`) just passes everything, and `resources: [pod]` instead of `[pods]` matches nothing. Every policy needs a failing fixture (rule 4).
3. **`validationActions` don't change the CLI result.** `Audit` and `Warn` policies still report `fail` and exit 1 (observed), and `--audit-warn` "currently has no effect" (help text). Pick the policies to gate on by path, not by action.
4. **`kyverno test` checks only what it can match.** Write test files by hand, with `apiVersion: cli.kyverno.io/v1alpha1`, `kind: Test`, and results that use `resources: [names]`. **`kyverno create test` writes a format `kyverno test` rejects** (`unknown field "namespace"`), and `kyverno fix test` can't repair it (it logs `ERROR` and exits 0). If no name in `resources:` matches, the expectation is applied to **every** resource in the test, of any kind, and a typo is never reported. Use `-o json` and confirm each expected resource appears as its own row. A directory with no test file exits 0 unless you pass `--require-tests`. A misspelled policy name shows `Not found` and fails, which is correct.
5. **Exceptions:** `--exception file` (or `--exceptions-within-policies` when exceptions sit in the policy directory, which are **ignored otherwise**). The exception's own namespace doesn't scope it in the CLI: put the namespace in `matchConditions`. `spec.validations` are **compensating controls**: if one is false, the exception isn't granted and the resource fails, with the control's message. The report shows `result: skip` with `rule: exception` and `properties.exceptions: <name>`. Ticket IDs and approvers live only in the exception's own annotations, so keep the exception files with the evidence.
6. **The 1.19 CLI writes deprecation warnings to stdout.** That corrupts `--output-format json` and `-o json` output (`Warning: … ClusterPolicy is deprecated` precedes the JSON). Filter with `grep -v '^Warning: '`. On 1.19, CEL policies report `rule: null`; on 1.20 they report `rule: validation`.
7. **Reports are `openreports.io/v1alpha1` `ClusterReport`**, not the `wgpolicyk8s.io` PolicyReport that clusters and older tools use. `--output-format json` does nothing without `-p` (it only prints a warning). In JSON mode the report's `resources` is `[{}]`, so put the failing item's identity in `messageExpression`.
8. **Autogen:** a policy on `pods` also evaluates Deployments and other Pod controllers by default. A legacy ClusterPolicy reports one rule as `autogen-<rule>` per controller, so 1 rule shows as "3 policy rule(s)". Name `autogen-<rule>` in legacy tests for controller resources. For controllers, autogen **rewrites the expression text** `object.spec` to the pod spec: `object.kind` and `object.metadata` stay the controller's, but `object.spec.template…` errors. In an exception's compensating controls, reach the pod template with `object.?spec.?template.?metadata…`, which isn't rewritten (observed).
9. **Never use `--cluster`, `migrate` or `--registry` without the user's go-ahead.** `--cluster` reads the current kube context, `migrate` **rewrites stored objects in the cluster**, and `--registry` uses local Docker credentials. `--explain` prints the values the policy read, including Secret data, so treat its output as sensitive.

## 5. Reference files

- `${CLAUDE_SKILL_DIR}/references/policies-and-tests.md`: ValidatingPolicy anatomy, CEL patterns, JSON mode for Terraform plans, control-ID annotations, exceptions with compensating controls, the test file format, legacy ClusterPolicy and migrating it to CEL.
- `${CLAUDE_SKILL_DIR}/references/evidence-and-ci.md`: report shapes and jq, CI gates that can't pass on nothing, evidence to keep, and the tested handoff to c2pcli `result2oscal`.
- `${CLAUDE_SKILL_DIR}/references/commands.md`: every command and flag in 1.20.0, the experimental commands, and the 1.19 differences.

## 6. Reporting back

Report:
- the CLI (and version) used, with each command and its exit code;
- `Applying N policy rule(s) to M resource(s)` and the pass, fail, warn, error and skip counts;
- each failure as policy → resource → message, with the control IDs from the policy's annotations;
- each exception used, with its compensating controls and annotations;
- for tests, the per-row results and any expectation that didn't match a named resource;
- anything that weakens the result: legacy policies run on 1.19, policies skipped, no resources matched, `Audit`/`Warn` policies.

Map policies to controls only through annotations or a mapping the user supplies. Never invent control IDs.
