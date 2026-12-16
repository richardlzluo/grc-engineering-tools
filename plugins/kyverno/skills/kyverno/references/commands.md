# Kyverno CLI command reference (1.20.0, with 1.19.2 differences)

Taken from `kyverno <command> --help` for 1.20.0. Notes marked **observed** come from runs. Experimental commands (`fix`, `oci`) need `KYVERNO_EXPERIMENTAL=1` (or `true`). Global klog flags (`-v N`, `--log_file`, …) work on every command: **`-v 3` shows the policy files `apply` skipped**.

## Commands

| Command | Purpose | Notes |
|---|---|---|
| `apply` | Evaluate policies against resources, JSON payloads or a cluster | Offline with `--resource`/`--json`. `--cluster` reads the current kube context: ask first. |
| `test [dir|git-url]…` | Run `kyverno-test.yaml` test suites | Recurses into folders. Remote git repos with `--git-branch`. |
| `create test|values|user-info|cluster-role|metrics-config` | Scaffold files | **Observed**: `create test` writes a legacy format that `kyverno test` rejects (`unknown field "namespace"`). Don't use it. |
| `fix test [dir]` (experimental) | Rewrite old test files | **Observed**: can't fix `create test` output; logs `ERROR` and exits 0. `--save` writes in place. |
| `oci push|pull|validate|inspect|resolve` (experimental) | CEL policy bundles in OCI registries | `validate DIR` is local and strict (see below). `push`/`pull`/`inspect`/`resolve` use the network and registry credentials. |
| `jp query|parse|function` | JMESPath with Kyverno functions | For legacy policies. CEL policies don't use JMESPath. |
| `migrate --resource <plural.group>` | Rewrite stored objects in a **cluster** to the storage version | Changes the cluster. Only with explicit approval. Doesn't translate legacy policies to CEL. |
| `docs` | Generate CLI reference docs | |
| `version [-o json|yaml]` | CLI version | **Observed**: `{"version":"1.20.0","time":"---","gitCommitId":"---"}` for the Homebrew build. |

## `apply`

| Flag | Meaning |
|---|---|
| positional `PATH…` | Policy files, directories, URLs or git URLs (with `-b`). **Observed**: a missing path, `.`/`./` or any dot-named path, a misspelled kind, or a non-policy object in a file or directory each load **0 policies, exit 0**. |
| `-r, --resource` / `--resources PATH` | Resource files or directories. Repeatable. A missing file exits 1. |
| `--json PATH` | JSON payloads for `evaluation.mode: JSON` policies. |
| `--http-payload`, `--envoy-payload` | Payloads for HTTP and Envoy authorization policies. |
| `-c, --cluster` | Evaluate against the live cluster (`--context`, `--kubeconfig`, `-n`, `--cluster-wide-resources`, `--batch-size`, `--concurrent`). Not tested for this skill. |
| `-e, --exception` / `--exceptions FILE` | PolicyExceptions to apply. |
| `--exceptions-within-policies` | Also load exceptions found in the policy paths. **Observed**: without it they are ignored. |
| `--exceptions-with-resources`, `--exceptions-within-resources` | Load exceptions from the resource paths. |
| `--generate-exceptions`, `--generated-exception-ttl 720h` | Write a PolicyException for every violation (with `--output-format json|yaml`). Review before committing: blanket exceptions hide findings. |
| `-p, --policy-report` | Print an `openreports.io/v1alpha1` `ClusterReport` (YAML by default). **Observed**: suppresses the `Applying N policy rule(s)` line. |
| `--output-format yaml|json|table` | Report format with `-p`; `table` for results. JSON without `-p` only warns. |
| `-t, --table` | Results as a table. Exit codes unchanged (**observed**). |
| `--detailed-results` | More rows per result. |
| `--explain` | Trace each CEL policy's evaluation, **including the values it read** (Secret data too). Sensitive. |
| `--warn-exit-code N` | Exit N when there are warnings but no failures or errors. |
| `--warn-no-pass` | Count "no resource passed" as a warning. With `--warn-exit-code`, this makes an empty evaluation fail. **Observed**: a ConfigMap-only resource set gave exit 3 with `--warn-no-pass --warn-exit-code 3`. |
| `--warnings-as-errors` | Treat deprecation warnings as errors. |
| `--continue-on-fail` | Keep applying after a failure. |
| `--audit-warn` | "Currently has no effect" (help text). |
| `-s, --set k=v`, `-f, --values-file` | Variables for legacy policies (`create values` scaffolds the file). |
| `--context-file` | Context data for CEL policies (e.g. resource lookups). |
| `--parameter-resource` | Params for ValidatingAdmissionPolicy and MutatingAdmissionPolicy. |
| `--crd-paths` | CRDs, so custom resources can be validated. |
| `--target-resource(s)` | Existing resources for mutate-existing policies. |
| `-u, --userinfo FILE` | Admission user info (`create user-info`). |
| `--output-dir`, `--output-file` | Where mutated or generated resources go (1.20; 1.19 had `-o, --output`). |
| `--registry` | Use local Docker credentials for image data (network). |
| `--remove-color` | Plain output. |

**Exit codes (observed, 1.20 and 1.19):**
- 0: no `fail`/`error` results, including when nothing matched or nothing loaded.
- 1: any `fail` or `error`. Also any fatal error: a missing resource file, no `--resource`/`--json`/`--cluster`, a CEL compile error, or a legacy kind on 1.20.
- N: `--warn-exit-code N`, when only warnings (or `--warn-no-pass` with nothing passing).

`validationActions: [Audit]` or `[Warn]` still give `fail` and exit 1.

## `test`

| Flag | Meaning |
|---|---|
| `-f, --file-name` | Test file name (default `kyverno-test.yaml`). |
| `-t, --test-case-selector "policy=…, rule=…, resource=…"` | Run a subset. |
| `--require-tests` | Exit 1 when no test file is found. **Observed**: otherwise `No test yamls available`, exit 0. |
| `-o, --output-format json|yaml|markdown|junit` | Machine-readable results. **Observed**: progress lines precede each document on stdout, with one document per test file. |
| `--fail-only`, `--detailed-results`, `--remove-color` | Table options. |
| `-b, --git-branch` | For git URLs. |
| `--registry`, `--warnings-as-errors` | As for `apply`. |

**Exit codes (observed):** 0 when all expectations match (or there are no tests). 1 when any `Want …, got …` or `Not found` row appears, or on a load error (including a non-policy object in `policies:`).

## `oci validate` (experimental, local mode)

```bash
KYVERNO_EXPERIMENTAL=1 kyverno oci validate policies/            # exit 1 on any file push would reject
KYVERNO_EXPERIMENTAL=1 kyverno oci validate policies/ --strict   # also fail on warnings (expired exceptions, …)
```

**Observed:** `Validated N resource(s) from policies/` and exit 0 for CEL policies and exceptions. Exit 1 for a ConfigMap (`policy type not supported`) or a legacy ClusterPolicy. No network call in local mode (help text). This is the strict loader that `apply` lacks.

## 1.19.2 differences (observed)

- It runs `kyverno.io/v1` ClusterPolicy/Policy and `kyverno.io/v2` PolicyException, printing `Warning: … deprecated` **on stdout** (which corrupts JSON output). It also runs the CEL types.
- `apply -o, --output` instead of `--output-dir`/`--output-file`. No `--explain`.
- CEL results report `rule: null`.
- Same loader traps as 1.20 (dot paths, stray objects, missing files: 0 policies, exit 0).
- Install: the `kyverno-cli_v1.19.2_<os>_<arch>.tar.gz` asset from the v1.19.2 GitHub release. Verify it against `checksums.txt`, and keep it under a separate name (e.g. `kyverno-1.19`) so it doesn't shadow 1.20.
