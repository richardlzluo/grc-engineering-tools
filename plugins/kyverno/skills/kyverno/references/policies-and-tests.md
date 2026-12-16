# Policies, exceptions and tests (Kyverno CLI 1.20.0 / 1.19.2)

Everything here was run with the CLI versions named, unless marked *docs*.

## ValidatingPolicy for Kubernetes resources

```yaml
apiVersion: policies.kyverno.io/v1
kind: ValidatingPolicy
metadata:
  name: disallow-privileged                     # the name reports and c2pcli Check_Id use
  annotations:
    policies.kyverno.io/title: Disallow privileged containers
    compliance.example.com/controls: "NIST-800-53:CM-7,AC-6"   # your mapping; not interpreted by Kyverno
spec:
  validationActions: [Deny]                     # Deny | Audit | Warn: in-cluster only; the CLI treats all as fail
  matchConstraints:
    resourceRules:
    - apiGroups: ['']
      apiVersions: [v1]
      operations: [CREATE, UPDATE]
      resources: [pods]                         # plural resource names: [pod] matches nothing, silently
  validations:
  - expression: >-
      object.spec.containers.all(c, !(c.?securityContext.?privileged.orValue(false)))
    message: Privileged containers are not allowed.
```

**Observed:**
- With the pods test set, `good` passes and `bad` fails.
- The same policy also evaluated a Deployment, through autogen (on by default for Pod controllers). Use `spec.autogen.podControllers.controllers` to choose the controllers (*docs*).
- A CEL syntax error fails the run: `failed to compile policy … Syntax error`, exit 1.

CEL patterns that matter for compliance checks:
- **Optional fields:** `c.?securityContext.?privileged.orValue(false)` is safe on missing fields. Its downside: a misspelled field (`c.?secContext`) also returns the default, so every resource passes. Keep a failing fixture for every policy.
- **All containers:** `(object.spec.containers + object.spec.?initContainers.orValue([]) + object.spec.?ephemeralContainers.orValue([])).all(c, …)` (*docs*).
- **Labels:** `'owner' in object.metadata.?labels.orValue({})`.
- **Messages naming the culprit:** `messageExpression: "'privileged: ' + object.spec.containers.filter(c, c.?securityContext.?privileged.orValue(false)).map(c, c.name).join(', ')"`.
- **Preconditions:** use `spec.matchConditions` (a list of `{name, expression}`). A resource that fails a match condition is **skipped**, not passed.
- **Shared values:** `spec.variables` (`{name, expression}`), read as `variables.<name>` (*docs*).

Namespaced variants (`NamespacedValidatingPolicy`) apply only in their own namespace in a cluster (*docs*).

## ValidatingPolicy for JSON payloads (Terraform plans, API exports)

```yaml
apiVersion: policies.kyverno.io/v1
kind: ValidatingPolicy
metadata:
  name: rds-encrypted
  annotations:
    compliance.example.com/controls: "NIST-800-53:SC-28"
spec:
  evaluation:
    mode: JSON
  matchConditions:
  - name: is-terraform-plan
    expression: has(object.planned_values) && has(object.terraform_version)
  validations:
  - expression: >-
      object.planned_values.root_module.resources
        .filter(r, r.type == 'aws_db_instance').all(r, r.values.storage_encrypted == true)
    messageExpression: >-
      'unencrypted RDS: ' + object.planned_values.root_module.resources
        .filter(r, r.type == 'aws_db_instance' && !r.values.storage_encrypted).map(r, r.address).join(', ')
```

```bash
terraform show -json tfplan > plan.json
kyverno apply policies/rds-encrypted.yaml --json plan.json
```

**Observed:**
- Output was `fail` with `unencrypted RDS: aws_db_instance.main`, exit 1.
- A payload that doesn't satisfy the match conditions is `skip` with exit 0. Add `--warn-no-pass --warn-exit-code 3` so that "nothing evaluated" fails.
- The report's `resources` is `[{}]` for JSON payloads, so the `messageExpression` is the only place resource addresses appear.
- Resources inside modules are under `planned_values.root_module.child_modules[].resources`. Cover both levels, or the module resources are never checked.
- In tests, list payloads under `jsonPayloads:` (*source*: the `Test` type).

## PolicyException with compensating controls

```yaml
apiVersion: policies.kyverno.io/v1
kind: PolicyException
metadata:
  name: allow-bad-with-ticket
  namespace: default                         # does NOT scope the exception in the CLI (observed)
  annotations:
    compliance.example.com/exception-id: EXC-42
    compliance.example.com/approved-by: "CISO 2026-11-30"
    compliance.example.com/expires: "2027-03-31"   # informational only; Kyverno doesn't enforce it
spec:
  policyRefs:
  - name: disallow-privileged
    kind: ValidatingPolicy
  matchConditions:                           # which resources the exception may cover
  - name: bad-pod-in-default
    expression: "object.metadata.namespace == 'default' && object.metadata.name == 'bad'"
  validations:                               # compensating controls: all must hold
  - expression: "object.metadata.?annotations[?'security.example.com/ticket'].orValue('') != ''"
    message: "exception needs a security ticket annotation"
```

**Observed:**
- Without the ticket annotation: `fail` with `exception needs a security ticket annotation`, exit 1.
- With the annotation: `skip`, exit 0. The report row has `rule: exception`, `message: rule is skipped due to policy exception: default/allow-bad-with-ticket` and `properties.exceptions: allow-bad-with-ticket`.
- An exception with `namespace: other` still applied to a Pod in `default`. Put namespace scoping in `matchConditions`.
- Exceptions in the policy directory load only with `--exceptions-within-policies`. Otherwise use `--exception file`, repeated as needed.
- For Pod controllers (Deployment, DaemonSet, …) the exception sees `object.kind` and `object.metadata` of the controller, but **`object.spec` is rewritten to the pod spec** (a probe printed `specKeys=containers` for a Deployment). So `object.spec.template.metadata…` gives `error`. `object.?spec.?template.?metadata.?annotations[?'k'].orValue('')` reaches the real template: it granted the exception with the annotation and denied it without. Fixtures for both cases belong in the tests.
- Compensating controls are evaluated only for exceptions to `ValidatingPolicy`/`NamespacedValidatingPolicy` (*docs*).
- `reportResult: pass` reports exceptions as `pass` instead of `skip` (*docs*). Avoid it for audit evidence, because it hides that an exception was used.
- Image-based (`allowedImages`) and value-based (`allowedValues`) exceptions also exist (*docs*).

## Test files (`kyverno test`)

Write them by hand: `kyverno create test` output is rejected (see SKILL rule 4).

```yaml
apiVersion: cli.kyverno.io/v1alpha1
kind: Test
metadata:
  name: disallow-privileged
policies: [../../policies/disallow-privileged.yaml]
resources: [resources/pods.yaml, resources/deploy.yaml]
exceptions: [../../exceptions/allow-bad-with-ticket.yaml]   # optional
# jsonPayloads: [plan.json]                                  # for JSON-mode policies
results:
- policy: disallow-privileged
  isValidatingPolicy: true          # set for CEL ValidatingPolicy results (the source's own tests do)
  kind: Pod
  resources: [good]                 # names, or namespace/name
  result: pass
- policy: disallow-privileged
  isValidatingPolicy: true
  kind: Pod
  resources: [bad]
  result: fail
- policy: disallow-privileged
  isValidatingPolicy: true
  kind: Deployment
  resources: [web]
  result: fail
```

```bash
kyverno test tests/ --require-tests                 # each folder with kyverno-test.yaml
kyverno test tests/ -o json 2>/dev/null | sed -n '/^\[/,/^\]/p' | jq -s 'add' > out/tests.json   # one array per test file, merged
for d in tests/*/; do n=$(basename "$d")                                                  # JUnit: one XML document per test,
  kyverno test "$d" -o junit 2>/dev/null | sed -n '/^<?xml/,$p' > "out/junit-$n.xml"; done  # so write one file per folder
```

**Observed:**
- Results: `pass`, `fail`, `skip`, `warn`, `error`. A wrong expectation shows `Want fail, got pass` and exits 1.
- Matching is by resource **name** (or `namespace/name`) only, and `kind` is not used for matching. A name that matches nothing makes the expectation apply to **all** resources, so `[badd]` silently turned into "every resource should fail". After a run, check that the JSON has one row per named resource and no unexpected rows.
- `-o json` and `-o junit` print progress lines (`Loading test …`) on **stdout** before each document, and a run over several test folders prints **one document per test file**. Cut and merge them as above. Concatenated JUnit is not valid XML.
- Exceptions in a test are matched as `rule: exception` rows with `result: skip`. A resource excluded by `matchConditions` is also `skip`, with an empty rule. JSON payload rows show the resource as `/plan.json`.
- With `--require-tests`, every folder containing a `kyverno-test.yaml` runs. Test file paths are relative to the test file.
- Policy-path loading in `test` is strict: a ConfigMap in the policies list fails the test (exit 1). That's unlike `apply`, which drops the policies silently.
- `--test-case-selector "policy=x, rule=*, resource=y"` runs a subset. `--fail-only` and `--detailed-results` change the table.

## Legacy ClusterPolicy (1.19 CLI only)

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: disallow-privileged
spec:
  validationFailureAction: Enforce
  rules:
  - name: no-privileged
    match:
      any:
      - resources:
          kinds: [Pod]
    validate:
      message: "Privileged containers are not allowed."
      pattern:
        spec:
          containers:
          - =(securityContext):
              =(privileged): "false"
```

```bash
kyverno-1.19 apply cpol.yaml --resource pods.yaml           # Warning: … deprecated (stdout), then results
kyverno-1.19 test legacy-tests/
```

**Observed with 1.19.2:**
- Same results as the CEL version: `good` pass, `bad` fail, exit 1.
- Tests use `rule: no-privileged` for Pods and `rule: autogen-no-privileged` for Deployments.
- `kyverno.io/v2` PolicyException works with a deprecation warning.

**With 1.20:** both kinds fail to load (exit 1), in `apply`, `test` and `oci validate`.

### Migrating to CEL (from the upstream migration guide, *docs*)

| ClusterPolicy | ValidatingPolicy |
|---|---|
| `rules[].match` / `preconditions` / `celPreconditions` | `matchConstraints` + `matchConditions` |
| `rules[].exclude` | `matchConstraints.excludeResourceRules` |
| `rules[].context` | `variables` |
| `validate.pattern` / `anyPattern` / `cel` | `validations[].expression` |
| `validate.deny` | `validations[].expression`, with the logic inverted |
| `validate.foreach` | CEL `all()` / `exists()` / `exists_one()` |
| `validate.message` | `validations[].message` or `messageExpression` |
| `validationFailureAction` / `failureAction` | `validationActions` |
| `allowExistingViolations`, `failureActionOverrides` | not supported: use PolicyExceptions |
| `spec.background` / `spec.admission` | `evaluation.background.enabled` / `evaluation.admission.enabled` |
| `spec.emitWarning` | `validationActions: [Warn]` |
| `rules[].reportProperties` | `auditAnnotations` |
| mutate / generate / verifyImages | MutatingPolicy / GeneratingPolicy / ImageValidatingPolicy |

Migration check:
1. Keep the legacy tests.
2. Write the CEL policy with the same `metadata.name`, so reports and c2pcli `Check_Id`s keep matching.
3. Run the same resources through `kyverno-1.19 apply legacy.yaml` and `kyverno apply cel.yaml`.
4. Diff the pass/fail per resource from both JSON reports (rule names differ: `no-privileged` vs `validation`).
