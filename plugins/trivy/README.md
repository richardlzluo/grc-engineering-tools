# trivy plugin

Teaches Claude Code to use [Trivy](https://trivy.dev/) for compliance work. Trivy is an open-source scanner for misconfigurations in infrastructure as code, vulnerabilities and secrets in projects, container images and SBOMs. It can also build compliance reports that map its checks to framework controls. This plugin was written against **Trivy 0.77.0**.

## What it adds

One skill, `trivy`. Claude uses it automatically for Trivy, SBOM, image-scanning and IaC-scanning work, or you can invoke it directly:

```
/trivy:trivy map our terraform and k8s findings to NIST 800-53 controls and gate CI on them
```

The skill covers:
- choosing the command (`config`, `fs`, `repo`, `image`, `sbom`, `k8s`) and its scanners;
- CI gates that tell findings apart from errors, with `--exit-code 2`, `--exit-on-eol` and `--severity`;
- compliance reports from the built-in specs (CIS Docker/Kubernetes/EKS/RKE2, NSA, Pod Security Standards) and from custom specs that map Trivy check IDs to your controls, on `config` and `fs` as well as `image` and `k8s`;
- scanning once to JSON, then deriving SARIF, JUnit, compliance views and gates with `trivy convert`;
- SBOMs (CycloneDX 1.7, SPDX 2.3) and vulnerability scans of them;
- suppressions with reasons and expiry: `.trivyignore.yaml`, inline `trivy:ignore` comments and VEX, plus `--show-suppressed` for evidence;
- custom Rego checks that carry control IDs, including `terraform-raw` checks for tags;
- reproducible evidence: recording the vulnerability DB and checks-bundle versions, and re-running offline.

It also flags the cases, found in testing, where Trivy passes without checking what you expect:
- a compliance spec that uses the documented `AVD-` check IDs or lowercase IDs matches nothing in 0.77, so every control shows PASS. Manual controls and controls whose checks can't run on the target show PASS too (`aws-cis-1.4` on Terraform: 0 of 38 fail);
- `--report all` with table output prints nothing;
- a custom check without `--check-namespaces`, or one that fails schema type-checking, is dropped silently;
- a `trivy.yaml` or `.trivyignore` in the working directory is applied silently, and the scanned directory's copies are ignored;
- inline ignores don't work in plain Kubernetes YAML, and never appear in `--show-suppressed`;
- an end-of-life base image reports 0 vulnerabilities;
- check titles can be broader than the check: `AWS-0107` covers SSH and RDP only;
- the DB and checks bundle update themselves, so results drift between runs.

The skill folder contains:
- `skills/trivy/SKILL.md`: the core rules and workflows.
- `skills/trivy/references/*.md`: a command reference, a guide to compliance specs and custom checks, and CI, output and evidence recipes. They're loaded only when needed.
- `skills/trivy/scripts/trivy-env.sh`: a read-only probe. It reports:
  - the binary, version, DB date and checks-bundle digest;
  - `TRIVY_*` variables (credentials masked);
  - which `trivy.yaml` and ignore files will actually apply, and expired ignore entries;
  - the IaC, lockfiles and SBOMs present;
  - compliance specs with bad check IDs or manual controls;
  - custom checks and the flags they need;
  - inline ignores;
  - whether `trivy k8s` would reach a cluster.

## Requirements

`trivy` must be on `PATH` or named in `TRIVY_BIN`. This plugin doesn't install it:

```bash
brew install trivy          # or: the aquasec/trivy image, or a release binary from github.com/aquasecurity/trivy/releases
```

The first vulnerability scan downloads the vulnerability DB (about 150 MiB) from `mirror.gcr.io`. Misconfiguration scans fetch the checks bundle. See the skill's notes on offline and air-gapped runs. Helm charts are rendered by Trivy itself, so no `helm` binary is needed.

Not tested for this skill: `trivy k8s` against a live cluster (it starts a node-collector Job), and scanning images through a local Docker daemon. Remote registry images were tested.

## Install

```bash
npx grc-engineering-tools install trivy
# or, in Claude Code:
/plugin marketplace add richardlzluo/grc-engineering-tools
/plugin install trivy@grc-engineering-tools
```
