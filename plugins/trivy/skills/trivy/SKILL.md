---
name: trivy
description: Use Trivy (Aqua Security, the `trivy` CLI) for compliance and security scanning. Covers misconfigurations in IaC (Terraform, CloudFormation, Kubernetes, Helm, Dockerfiles, ARM, Ansible) with `trivy config`; vulnerabilities, secrets and licences in filesystems, repos, container images and SBOMs (`trivy fs`, `image`, `sbom`); and compliance reports with `--compliance`, either built-in specs (CIS Docker/Kubernetes/EKS/RKE2, NSA, Pod Security Standards) or custom YAML specs that map Trivy check IDs to framework controls such as NIST 800-53. Also covers CI gates with correct exit codes (`--exit-code`, `--exit-on-eol`), JSON/SARIF/JUnit/CycloneDX/SPDX output, suppressions with reasons (`.trivyignore(.yaml)`, `trivy:ignore` comments, VEX), custom Rego checks, and pinning the vulnerability DB and checks bundle for reproducible evidence. Use whenever a task mentions trivy, AVD/KSV/DS check IDs, scanning images or SBOMs for CVEs, generating an SBOM, a CIS/NSA/PSS compliance report, or mapping scan results to controls.
argument-hint: "[what to do, e.g. 'map our terraform and k8s findings to NIST 800-53 controls and gate CI on them']"
allowed-tools: Bash(bash ${CLAUDE_SKILL_DIR}/scripts/trivy-env.sh*), Bash(trivy --version*), Bash(trivy -v*), Bash(trivy version*), Bash(trivy --help*), Bash(trivy * --help*)
---

# trivy

Written against **Trivy 0.77.0** (checks bundle `trivy-checks:2`, vulnerability DB schema 2). Unmarked rules were observed with 0.77.0; *docs* marks behaviour taken from the docs only.

If the user typed `/trivy:trivy <request>`, treat `$ARGUMENTS` as the task.

## 1. Check the environment first

```bash
bash ${CLAUDE_SKILL_DIR}/scripts/trivy-env.sh [dir]
```

It reports the binary, its version, and the DB and checks-bundle versions and dates. It flags a `trivy.yaml`, `.trivyignore` or `TRIVY_*` variable that silently changes a run, and lists the IaC, lockfiles, SBOMs, compliance specs and custom checks in the tree. It also checks specs and checks for the ID and namespace mistakes in rules 4 and 5. It never scans and never touches the network.

If `trivy` is missing, don't install it yourself. Point the user to `brew install trivy`, the `aquasec/trivy` image, or the release binaries at github.com/aquasecurity/trivy/releases.

## 2. Pick the command

| Target | Command | Default scanners |
|---|---|---|
| IaC directory or file | `trivy config DIR` | misconfig only |
| project dir / lockfiles / source | `trivy fs DIR` | vuln, secret (add `--scanners vuln,secret,misconfig`) |
| git repo (local path or URL) | `trivy repo` | as fs |
| container image (registry, tar, daemon) | `trivy image REF` | vuln, secret |
| SBOM (CycloneDX/SPDX) | `trivy sbom FILE` | vuln |
| live cluster | `trivy k8s` | **touches the current kube context: confirm it with the user first** |

```bash
trivy config -f json -o out/iac.json --exit-code 2 infra/
trivy fs --scanners vuln,secret -f json -o out/fs.json --exit-code 2 --severity HIGH,CRITICAL .
trivy image -f json -o out/img.json --exit-code 2 --exit-on-eol 3 registry/app:1.4.2
trivy fs -f cyclonedx --scanners vuln -o out/sbom.cdx.json .      # SBOM with vulns embedded
trivy config --compliance @compliance/nist-iac.yaml --report summary infra/
trivy config -f json --compliance @compliance/nist-iac.yaml --report all -o out/nist.json infra/
trivy convert --compliance @compliance/nist-iac.yaml --report summary out/iac.json   # map a saved scan, no rescan
trivy convert -f sarif -o out/iac.sarif --exit-code 2 --severity HIGH,CRITICAL out/iac.json
```

Scan once to JSON, then derive tables, SARIF, compliance views and gates from that file with `trivy convert`. The evidence and the gate then come from the same run.

Read `references/compliance-and-checks.md` before writing a compliance spec or a custom check. Read `references/ci-and-evidence.md` before wiring CI or collecting audit evidence. `references/commands.md` has every flag.

## 3. Rules that prevent most failures

1. **The exit code is 0 by default, even with findings.** Pass `--exit-code N`. Errors exit 1: a missing directory, a bad flag, lowercase `--severity high`, or an unknown `--compliance` id. So use **`--exit-code 2`** (or higher) to tell "findings" apart from "Trivy failed". `--severity` limits both what is shown and what trips the exit code. An empty directory gives `Results: []` and exit 0, so check that `Results` is non-empty. **With `--compliance`, `--exit-code` still counts every finding in the scan**, including checks the spec doesn't list: a run where every control passed exited 2. To gate on controls, use `jq -e '[.SummaryControls[]|select(.TotalFail>0)]|length==0' summary.json`.
2. **IDs changed.** Results carry `AWS-0080`, `KSV-0017`, `DS-0002`, with **no `AVD-` prefix**. `.trivyignore` and inline `trivy:ignore` still accept `AVD-AWS-0080`, long IDs (`aws-rds-enable-performance-insights`) and any case. **Compliance specs don't**: they match the result ID exactly and case-sensitively. A spec listing `AVD-AWS-0080` or `ksv-0017`, as the docs' own examples do, matches nothing and the control shows **PASS**.
3. **A compliance PASS means "no matching failure", not "assessed".** A control shows PASS, with exit 0, when its checks are `null` (manual), when a check ID is mistyped or uses the old prefix, or when its checks can't run on the target. Examples: `aws-cis-1.4` on Terraform (0 of 38 controls fail, because those checks need a live account), or the cluster-only checks of `k8s-cis-1.23` on static YAML. When reporting, list the manual controls and the check IDs that produced no result at all. Use `--include-non-failures` to see which checks really ran.
4. **`--compliance @file.yaml` works with `config` and `fs` too**, though the docs list only `image` and `k8s`. Built-in IDs are `docker-cis-1.6.0`, `k8s-cis-1.23`, `k8s-nsa-1.0`, `k8s-pss-baseline-0.1`, `k8s-pss-restricted-0.1`, `eks-cis-1.4` and `rke2-cis-1.24`. **`--report all` with table output prints nothing** (exit 0). Use `--report summary` for a table, or `-f json --report all` for the full result. Special spec IDs `VULN-CRITICAL`, `VULN-HIGH`, `SECRET-CRITICAL` and `SECRET-HIGH` map vulnerability and secret severities to controls.
5. **Custom Rego checks fail silently.** They need `--config-check DIR` **and** `--check-namespaces <package prefix>` (e.g. `user`). Without the namespace they never run. A check that fails schema type-checking is dropped with an `ERROR` log line, which `-q` hides, and the scan passes. One example is `bucket.tags`: tags aren't in the `cloud` schema, so write a `terraform-raw` check with `--raw-config-scanners terraform`. A custom ID used in a compliance spec must start with `AVD-` or a built-in prefix (`AWS-`, `KSV-`, `DS-`…). Otherwise the run fails with `unsupported check ID`. Use `AVD-<ORG>-0001`.
6. **Config and ignore files load from the working directory only, and silently.** `trivy.yaml` in the CWD is applied: a stray `severity: [CRITICAL]` turned 46 findings into 0. Disable it with `--config ""` or pin it with `--config path`. The scanned directory's `trivy.yaml` and `.trivyignore` are **not** read. `.trivyignore.yaml` (with `statement`, `paths`, `expired_at`) is only read when passed as `--ignorefile`. Expired entries come back as findings. `TRIVY_CONFIG=""` does not disable loading (*docs*).
7. **Inline ignores:** `#trivy:ignore:<id>[:exp:YYYY-MM-DD]` directly above the resource, in Terraform, CloudFormation, Helm and Dockerfiles. They **don't work in plain Kubernetes YAML**: use `.trivyignore.yaml` with `paths`. Inline ignores leave **no audit trail**: `--show-suppressed` lists ignore-file and VEX suppressions (with their `statement`) but not inline ones. `--show-suppressed` exists on `fs`/`image`/`repo`/`sbom`, not on `config`, so use `trivy fs --scanners misconfig` when the suppressions must be shown.
8. **Results drift between runs.** The checks bundle (`mirror.gcr.io/aquasec/trivy-checks:2`) and the vulnerability DB update themselves, so the same Trivy version can give different results tomorrow. Record `trivy version -f json` (DB `UpdatedAt`, `CheckBundle.Digest`) with every evidence file. Re-run with `--skip-db-update --skip-check-update` to reproduce a result. Fully offline runs also need `--offline-scan`. Trivy calls `check.trivy.dev` unless you pass `--disable-telemetry --skip-version-check`.
9. **Check titles overstate scope.** `AWS-0107` ("unrestricted ingress") only covers SSH/RDP: MySQL open to `0.0.0.0/0` passes it. Base coverage claims on the checks that ran (`--include-non-failures` shows PASS entries), never on the absence of failures.
10. **Vulnerability results can be empty for the wrong reason.** An end-of-life OS gives 0 vulnerabilities (`alpine:3.18`: 0, with `Metadata.OS.EOSL: true`) and `-q` hides the warning. Gate with `--exit-on-eol 3` and read `Metadata.OS.EOSL`. `--ignore-unfixed` hides every unpatched CVE. `-f cyclonedx` includes vulnerabilities only with `--scanners vuln` (or when converted from a saved vuln scan), and it writes **CycloneDX 1.7**, which older consumers may reject. Manifests without a lockfile (`requirements.txt`) give direct dependencies only.
11. **Secrets are rule-based.** AWS keys and GitHub tokens are caught. AWS's documented example keys (`AKIAIOSFODNN7EXAMPLE`) and generic `password = "..."` assignments are **not**. Treat a clean secrets result as weak evidence.
12. **Templates need `@`.** `-f template -t "@path/junit.tpl"`. Without the `@`, `-t junit.tpl` is used as the template text itself and prints `junit.tpl`, with exit 0. The bundled templates (junit, html, asff, gitlab, gitlab-codequality) are in `$(brew --prefix trivy)/share/trivy/templates` or `contrib/` in the release archive.

## 4. Reference files

- `${CLAUDE_SKILL_DIR}/references/commands.md`: every command and flag in 0.77.0, env vars, config file, exit codes, network endpoints.
- `${CLAUDE_SKILL_DIR}/references/compliance-and-checks.md`: compliance spec format, mapping checks to NIST/SOC 2/ISO controls, built-in specs, custom Rego checks (metadata, selectors, schemas, `terraform-raw`, tests), check IDs.
- `${CLAUDE_SKILL_DIR}/references/ci-and-evidence.md`: JSON shape and jq recipes, SARIF/JUnit/SBOM output, ignore files, inline ignores, VEX, `--show-suppressed`, CI gates, reproducible and offline runs, what to keep as audit evidence.

## 5. Reporting back

Report:
- the exact commands and exit codes;
- `trivy version -f json`: the DB `UpdatedAt` and the `CheckBundle.Digest`;
- for each target (`Results[].Target`, `Type`), the failure and success counts and the failed IDs by severity, with file and line;
- for compliance runs: each control's status and failure count, plus the controls that are manual or whose check IDs produced no result;
- every suppression with its reason and source (ignore file, VEX, inline);
- anything that made the result weaker: an EOL OS, a dropped custom check, skipped updates, `trivy.yaml` from the CWD, `--severity` filtering.

Map findings to controls only through a spec or mapping the user supplies or approves. Never invent control IDs.
