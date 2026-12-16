# CI gates, output and audit evidence (Trivy 0.77.0)

Observed with 0.77.0 unless marked *docs*.

## JSON shape

```text
{ SchemaVersion: 2, CreatedAt, ArtifactName, ArtifactType: "filesystem"|"container_image"|…,
  Metadata: { OS: {Family, Name, EOSL}, ImageID, RepoDigests, … },          # image/rootfs
  Results: [ { Target, Class: "config"|"os-pkgs"|"lang-pkgs"|"secret"|"license",
               Type: "terraform"|"kubernetes"|"dockerfile"|"cloudformation"|"helm"|"pip"|"alpine"|…,
               MisconfSummary: {Successes, Failures},
               Misconfigurations: [ {ID, Title, Description, Message, Namespace, Resolution, Severity,
                                     PrimaryURL, References, Status: "FAIL"|"PASS",
                                     CauseMetadata: {Resource, Provider, Service, StartLine, EndLine, Code}} ],
               Vulnerabilities: [ {VulnerabilityID, PkgName, PkgIdentifier.PURL, InstalledVersion,
                                   FixedVersion, Status, Severity, Title, PrimaryURL, CVSS, …} ],
               Secrets: [ {RuleID, Category, Severity, Title, StartLine, EndLine, Match} ],
               ExperimentalModifiedFindings: [ {Type, Status, Statement, Source, Finding} ] } ] }
```

- `Results` is **empty** (not missing) when nothing was found to scan. A directory with no recognised files gives `Results: []` and exit 0. Treat that as "nothing scanned", never as a pass.
- Terraform gives one result per directory (`tf`, module-level checks) **and** one per file (`tf/main.tf`).
- `Secrets[].Match` is the matched line with the secret value replaced by `*` (observed), but the line and its variable names are still there. Review it before publishing.

```bash
# counts per target
jq -r '.Results[] | [.Target, .Type, (.MisconfSummary.Failures // 0), (.Vulnerabilities|length), (.Secrets|length)] | @tsv' r.json
# failed misconfigurations by severity
jq -r '[.Results[].Misconfigurations[]? | select(.Status=="FAIL") | .Severity] | group_by(.) | map("\(.[0])=\(length)") | join(" ")' r.json
# one line per failure
jq -r '.Results[] | .Target as $t | .Misconfigurations[]? | select(.Status=="FAIL") | [.Severity,.ID,$t,(.CauseMetadata.StartLine//""),.Message] | @tsv' r.json
# vulnerabilities with a fix
jq -r '.Results[] | .Target as $t | .Vulnerabilities[]? | select(.FixedVersion!=null and .FixedVersion!="") | [.Severity,.VulnerabilityID,.PkgName,.InstalledVersion,.FixedVersion,$t] | @tsv' r.json
# EOL check
jq -r '.Metadata.OS | "\(.Family) \(.Name) EOSL=\(.EOSL // false)"' img.json
```

## Other formats

| Want | Command | Notes (observed) |
|---|---|---|
| SARIF (GitHub code scanning) | `-f sarif -o r.sarif` | SARIF 2.1.0. Severity maps to level: CRITICAL/HIGH → `error`, MEDIUM → `warning`, LOW/UNKNOWN → `note`. `--severity` filters the results. |
| JUnit | `-f template -t "@$(brew --prefix trivy)/share/trivy/templates/junit.tpl" -o r.xml` | One `<testsuite>` per target and one `<testcase>` per **failure**: passes are not listed. The `@` is required. |
| HTML, ASFF (Security Hub), GitLab | `html.tpl`, `asff.tpl`, `gitlab.tpl`, `gitlab-codequality.tpl` | The same template directory. In the release tarball and Docker image they're under `contrib/` (*docs*). |
| CycloneDX SBOM | `trivy fs|image -f cyclonedx -o sbom.cdx.json`, or `trivy convert -f cyclonedx r.json` | CycloneDX **1.7**. A direct scan without `--scanners vuln` gives components only, with no `vulnerabilities`. Converting a saved JSON scan keeps its vulnerabilities (observed: 3 components, 7 vulnerabilities), so there's no need to rescan. |
| SPDX | `-f spdx-json` (SPDX 2.3) or `-f spdx` (tag-value) | Components only. |
| GitHub dependency snapshot | `-f github` | For the dependency submission API. |
| Table from saved JSON | `trivy convert -f table r.json` | Also SARIF, templates, `--compliance`, `--exit-code`. No rescan. |

Scan once to JSON, then derive everything else with `trivy convert`. The gate, the SARIF and the evidence then come from the same run and the same DB state.

## Suppressing findings with a recorded reason

Use one mechanism per repo, and record a reason and an expiry for every suppression.

**`.trivyignore.yaml`** (recommended: reasons, paths, expiry; pass it explicitly):

```yaml
misconfigurations:
  - id: DS-0002
    paths: ["docker/Dockerfile"]
    statement: "Base image needs root at build time. Exception EXC-12, approved by J. Doe, 2026-11-02"
    expired_at: 2027-03-31
vulnerabilities:
  - id: CVE-2023-32681
    purls: ["pkg:pypi/requests@2.19.0"]
    statement: "Not reachable: proxy auth unused. Risk acceptance RA-7"
    expired_at: 2027-01-31
secrets:
  - id: aws-access-key-id
    paths: ["tests/fixtures/**"]
    statement: "Fake keys in test fixtures"
```

```bash
trivy fs --scanners vuln,secret,misconfig --ignorefile .trivyignore.yaml --show-suppressed -f json -o r.json .
jq -r '.Results[].ExperimentalModifiedFindings[]? | [.Type,.Status,(.Finding.ID // .Finding.VulnerabilityID // .Finding.RuleID),.Statement,.Source] | @tsv' r.json
```

- It is **not** loaded automatically. Only `--ignorefile .trivyignore.yaml` reads it (*docs* say this changes once the feature is stable).
- `expired_at` in the past: the finding comes back (observed).
- `statement` is not used for matching. It shows up as `Statement` under `--show-suppressed`.

**`.trivyignore`** (plain list, from the working directory only):

```text
# Accept the risk until 2027-01-31 (RA-7)
CVE-2023-32681 exp:2027-01-31
AVD-DS-0002
```

Comments are allowed, but they don't reach the report. **Observed**: running from a different working directory ignored the file. CI jobs must `cd` to the repo root or pass `--ignorefile`.

**Inline comments** (Terraform, CloudFormation, Helm, Dockerfile; not plain Kubernetes YAML):

```hcl
#trivy:ignore:AWS-0080:exp:2027-01-31   exception EXC-9, encryption added in Q1
resource "aws_db_instance" "main" { … }
```

```dockerfile
# trivy:ignore:DS-0002
USER root
```

- Place the comment on the line directly above the resource or instruction (for Helm, above the YAML object). Text after the rule, separated by spaces, is allowed: the example above with its reason still suppressed `AWS-0080` (observed). Several rules can share one line: `#trivy:ignore:AWS-0080 trivy:ignore:AWS-0133`.
- Attribute filters work for `for_each` resources: `#trivy:ignore:aws-ec2-no-public-ingress-sgr[from_port=3306]` (*docs*).
- **Observed**: inline ignores are **missing from `--show-suppressed`**, so the report carries no trace of them. For audit evidence, prefer `.trivyignore.yaml`, or grep the code for `trivy:ignore` and attach the list.
- Absence checks (no `USER` instruction at all) have no line to annotate. Use the ignore file (*docs*).

**VEX** for vulnerabilities, with the standard status and justification:

```bash
trivy image --vex vex.openvex.json --show-suppressed -f json -o r.json app:1.4.2
```

**Observed** with OpenVEX: `products[].@id` must be the package PURL (`pkg:pypi/pyyaml@5.3`). The suppressed CVE shows `Status: not_affected` and `Statement: vulnerable_code_not_in_execute_path`. CycloneDX VEX and CSAF are also accepted (*docs*). `--vex repo` downloads VEX Hub (network).

## CI recipes

```bash
set -u
mkdir -p out
trivy version -f json > out/trivy-version.json            # DB date + checks bundle digest
trivy config -q --config "" --ignorefile .trivyignore.yaml -f json -o out/iac.json infra/
test "$(jq '.Results|length' out/iac.json)" -gt 0 || { echo "nothing scanned"; exit 1; }
trivy convert -q -f sarif -o out/iac.sarif out/iac.json
trivy convert -q --compliance @compliance/nist-iac.yaml --report summary -f json -o out/nist-summary.json out/iac.json
# gate A: any HIGH/CRITICAL finding
trivy convert -q --exit-code 2 --severity HIGH,CRITICAL out/iac.json
rc=$?; [ $rc -eq 0 ] && echo pass || { [ $rc -eq 2 ] && echo "findings" || echo "trivy error $rc"; exit $rc; }
# gate B: only the mapped controls (--exit-code with --compliance counts unmapped findings too)
jq -e '[.SummaryControls[] | select(.TotalFail > 0)] | length == 0' out/nist-summary.json >/dev/null || { echo "control failed"; exit 2; }
```

- `--config ""` stops a stray `trivy.yaml` in the working directory from changing the run.
- Exit 1 means Trivy itself failed. Keep `--exit-code` at 2 or higher so a gate failure is distinguishable.
- Images: add `--exit-on-eol 3` and gate on it separately.
- Cache the DB between jobs (`--cache-dir`, or a `--download-db-only` step) to avoid rate limits on `mirror.gcr.io`/`ghcr.io`.
- GitHub Actions: `aquasecurity/trivy-action` wraps the same flags. Upload SARIF with `github/codeql-action/upload-sarif` (*docs*).

## Reproducible and offline runs

- The vulnerability DB updates every few hours, and the checks bundle is pulled at scan time. The same inputs can give different results on different days.
- For evidence, keep `trivy version -f json` next to each report: `VulnerabilityDB.UpdatedAt` and `CheckBundle.Digest`.
- To reproduce a run later, use the same cache with `--skip-db-update --skip-check-update` (add `--skip-java-db-update` and `--skip-vex-repo-update` if used). **Observed**: `trivy fs --skip-db-update --skip-check-update --offline-scan --disable-telemetry --skip-version-check` ran with no network and gave the same 7 vulnerabilities.
- Air-gapped: mirror `trivy-db`, `trivy-java-db` and `trivy-checks` into an internal OCI registry, and point `--db-repository`, `--java-db-repository` and `--checks-bundle-repository` at it (*docs*). Without the checks bundle, Trivy falls back to the checks embedded in the binary, which can be older.

## What to keep as audit evidence

1. The JSON report(s), with `--include-non-failures` for misconfiguration scans, so passed checks are on record.
2. `trivy version -f json` from the same run.
3. The compliance spec file and its `--report all -f json` output, plus the list of manual (`checks: null`) controls.
4. The suppression list: `--show-suppressed` output, plus a grep of inline `trivy:ignore` comments, each with its reason and expiry.
5. SBOMs (CycloneDX or SPDX) for each released artefact, if the control asks for an inventory.
6. The command lines and exit codes.

State the limits in the report:
- the inventory's depth: a bare `requirements.txt` lists only direct dependencies (2 packages, none of their transitive ones). Lockfiles (`poetry.lock`, `uv.lock`, `Pipfile.lock`, `package-lock.json`) or an image or rootfs scan give the full tree;
- the checks that ran (not the titles);
- that secrets detection is rule-based;
- EOL OS results;
- any skipped DB or check updates;
- that static scans say nothing about the deployed environment (use Prowler, or `trivy k8s` with approval, for that).
