# kyverno plugin

Teaches Claude Code to use the [Kyverno CLI](https://kyverno.io/docs/subprojects/kyverno-cli/) offline for policy-as-code compliance. It writes and tests Kyverno policies against Kubernetes manifests and JSON payloads such as Terraform plans, gates CI on them, and produces policy reports as evidence. This plugin was written against **Kyverno CLI 1.20.0**, plus **1.19.2** for legacy policies.

Kyverno 1.20 removed the legacy `kyverno.io/v1` `ClusterPolicy`/`Policy` and `kyverno.io/v2` `PolicyException`: the 1.20 CLI exits 1 on them. The skill writes new policies as CEL `ValidatingPolicy` (`policies.kyverno.io/v1`). It runs existing legacy policies with a separately installed 1.19 CLI, and shows how to migrate them.

## What it adds

One skill, `kyverno`. Claude uses it automatically for Kyverno and Kubernetes policy work, or you can invoke it directly:

```
/kyverno:kyverno write and test a policy that blocks privileged pods, mapped to NIST CM-7, and gate CI on it
```

The skill covers:
- choosing the CLI by policy API: CEL policies on 1.20, legacy `kyverno.io` policies on 1.19;
- writing `ValidatingPolicy` CEL checks, JSON-mode policies for Terraform plans, and control-ID annotations;
- unit tests in `kyverno-test.yaml`, written in the format the runner actually accepts;
- `PolicyException`s with compensating controls (CEL conditions that must hold for the exception to apply) and recorded reasons;
- CI gates on `kyverno apply` that fail when no policy loaded or nothing was evaluated, with `kyverno oci validate` as a strict preflight;
- policy reports (`openreports.io` `ClusterReport`) as evidence, joined to control IDs;
- handing results to c2pcli `result2oscal` for OSCAL assessment results, a chain tested end to end;
- migrating `ClusterPolicy` to `ValidatingPolicy`.

It also flags the cases, found in testing, where Kyverno passes without checking anything:
- `kyverno apply` loads **0 policies and exits 0** when the path doesn't exist, is `.` or `./` or dot-named, or when any non-policy object (a ConfigMap, a CRD, a test resource) sits in the same file, directory or a subdirectory;
- a misspelled CEL field with `?.`/`orValue()` passes everything, and a singular `resources: [pod]` matches nothing;
- `Audit` and `Warn` policies still fail the CLI run, and `--audit-warn` has no effect;
- `kyverno create test` writes a file `kyverno test` rejects, and `fix test` can't repair it. A misspelled resource name in a test applies the expectation to every resource;
- exceptions in the policy directory are ignored without `--exceptions-within-policies`, and an exception's namespace doesn't scope it in the CLI;
- the 1.19 CLI prints deprecation warnings on stdout, which corrupts JSON output;
- `-p` hides the `Applying N policy rule(s)` line.

The skill folder contains:
- `skills/kyverno/SKILL.md`: the core rules and workflows.
- `skills/kyverno/references/*.md`: guides to policies, exceptions and tests, to evidence, CI and the c2pcli handoff, and a command reference. They're loaded only when needed.
- `skills/kyverno/scripts/kyverno-env.sh`: a read-only probe. It reports:
  - both CLIs and their versions;
  - every policy, exception and test file, and which CLI can run it;
  - the loader traps above, per file and per directory;
  - singular resource names, `Audit`/`Warn` actions and missing control annotations;
  - exceptions without a reason, or scoped only by namespace;
  - old-format tests and expected resource names that don't exist;
  - whether a kubeconfig exists.

## Requirements

`kyverno` must be on `PATH` or named in `KYVERNO_BIN`. This plugin doesn't install it:

```bash
brew install kyverno     # or a release archive from github.com/kyverno/kyverno/releases
```

For legacy `ClusterPolicy` files you also need a 1.19 CLI. Get `kyverno-cli_v1.19.2_<os>_<arch>.tar.gz` from the v1.19.2 release, verify it against `checksums.txt`, and install it under its own name (e.g. `kyverno-1.19`), or set `KYVERNO_LEGACY_BIN`. The probe's deeper checks use `python3` with PyYAML; set `KYVERNO_ENV_PYTHON` to choose one.

Not tested for this skill: `apply --cluster`, `migrate`, `oci push`/`pull`, and `ImageValidatingPolicy` signature checks against a registry. Each needs a cluster or a registry.

## Install

```bash
npx grc-engineering-tools install kyverno
# or, in Claude Code:
/plugin marketplace add richardlzluo/grc-engineering-tools
/plugin install kyverno@grc-engineering-tools
```
