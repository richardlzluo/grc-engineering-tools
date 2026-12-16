# Compliance specs and custom checks (Trivy 0.77.0)

Everything here was run with 0.77.0 unless marked *docs*.

## Check IDs

| Kind | ID in results (0.77.0) | Older form still seen in docs | Where to look |
|---|---|---|---|
| AWS / Azure / GCP / … IaC | `AWS-0080`, `AZU-0013`, `GCP-0051` | `AVD-AWS-0080` | `PrimaryURL` → avd.aquasec.com/misconfig/aws-0080 |
| Kubernetes | `KSV-0017` | `AVD-KSV-0017`, `KSV017` | |
| Kubernetes node (CIS) | `KCV-0073` | `AVD-KCV-0073` | cluster scans only |
| Dockerfile | `DS-0002` | `AVD-DS-0002`, `DS002` | |
| Vulnerability | `CVE-…`, `GHSA-…`, `DLA-…` | | |
| Secret | rule ID: `aws-access-key-id`, `github-pat` | | |

Each check's metadata lists its old forms as `aliases` (for `DS-0002`: `AVD-DS-0002`, `DS002`, `least-privilege-user`, `docker-least-privilege-user`), plus a long ID such as `aws-s3-enable-logging`. Ignore files and inline comments accept any alias, in any case. Compliance specs accept **only the exact `ID` as it appears in results**.

List what a scan evaluated, with pass and fail status:

```bash
trivy config -q -f json --include-non-failures infra/ \
  | jq -r '.Results[].Misconfigurations[]? | [.ID,.Status,.Severity,.Title] | @tsv' | sort -u
```

The checks themselves are in the cache at `<cache-dir>/policy/content/policies/{cloud,docker,kubernetes}/` (Rego with `# METADATA` headers: `id`, `aliases`, `severity`, input selector). Read a built-in check as a template before writing your own. The built-in specs are at `<cache-dir>/policy/content/specs/compliance/*.yaml`.

## Compliance specs

### Built-in specs (bundle shipped with 0.77.0)

| ID | Target that can actually evaluate it |
|---|---|
| `docker-cis-1.6.0` | `trivy image` (image config and Dockerfile checks). **Observed** on `trivy config` with a Dockerfile: 2 of 12 controls failing. |
| `k8s-cis-1.23`, `eks-cis-1.4`, `rke2-cis-1.24` | `trivy k8s` with the node collector. Most controls are node or control-plane checks (`KCV-…`) that static YAML can't produce. |
| `k8s-nsa-1.0` | `trivy k8s`. **Observed** on static manifests: 6 of 27 controls failing; the rest have nothing to evaluate. |
| `k8s-pss-baseline-0.1`, `k8s-pss-restricted-0.1` | Workload manifests, statically or in-cluster. **Observed**: 2 of 11 baseline controls failing on one Deployment. |
| `aws-cis-1.2`, `aws-cis-1.4` | Present in the bundle, but they need live AWS data, which Trivy no longer scans (use Prowler). **Observed** on Terraform: **0 of 38 failing**, a meaningless all-PASS. |

`trivy <cmd> --help` lists only some of these (`image` shows `docker-cis-1.6.0`, `k8s` shows the Kubernetes ones). The list above comes from the bundle on disk.

### Spec format

```yaml
spec:
  id: acme-nist-iac              # no spaces; shown as the report ID
  title: ACME NIST 800-53 IaC subset
  description: IaC checks mapped to NIST 800-53 Rev. 5 controls
  version: "1.0"                 # string
  relatedResources:
    - https://csrc.nist.gov/projects/risk-management/sp800-53-controls
  controls:
    - id: SC-28                  # your control ID, shown as is
      name: Protection of information at rest
      description: Databases and buckets encrypted at rest
      checks:
        - id: AWS-0080           # exact result ID: no AVD- prefix, upper case
        - id: AWS-0132
      severity: HIGH             # the control's severity; check severities are ignored
    - id: RA-5
      name: Vulnerability monitoring and scanning
      checks:
        - id: VULN-CRITICAL      # any CRITICAL vulnerability fails the control
      severity: CRITICAL
    - id: IA-5
      name: Authenticator management
      checks:
        - id: SECRET-HIGH        # any HIGH secret
      severity: HIGH
    - id: AU-2
      name: Event logging
      checks: null               # manual control: always shows PASS
      severity: MEDIUM
```

Run it with `--compliance @path/to/spec.yaml` (the `@` is required) on `config`, `fs`, `repo`, `image`, `sbom`, `k8s` or `convert`.

**How matching works** (`pkg/compliance/spec`, observed):
- The spec decides which scanners run, from the ID prefixes. `CVE-`/`DLA-`/`VULN-` mean vuln, `SECRET-` means secret, and `AVD-` or a known misconfig prefix (`aws azu gcp dig nif oci cldstk git ksv kcv ds kube opnstk`) means misconfig. Any other prefix makes the run fail: `unsupported check ID: ACME-0002`, exit 1.
- A finding counts for a control only when its `ID` **equals** a listed check ID, case-sensitively. So `AVD-AWS-0080` (accepted as a prefix, then never matched) and `ksv-0017` silently match nothing, and the control shows **PASS**.
- `VULN-CRITICAL`, `VULN-HIGH`, `SECRET-CRITICAL` and `SECRET-HIGH` are special IDs that select findings by severity.
- A control fails when at least one matching finding has status FAIL. Everything else is PASS. There is no "not assessed" state.
- `--exit-code` doesn't follow the controls. It trips on any finding in the scan, mapped or not (observed). Gate on `SummaryControls[].TotalFail` instead (see ci-and-evidence.md).

### Mapping to a framework

1. Run the scan once with `--include-non-failures` and list the IDs that were actually evaluated (above). Map only those.
2. Take the mapping from a published source: CIS benchmark sections (the built-in specs), NIST's own mappings, or the user's control matrix. Never invent mappings. Put the source in `relatedResources`.
3. Give manual controls `checks: null`, and list them as manual in the report. Don't present their PASS as evidence.
4. Check the spec before trusting it. Every listed ID should appear in `--include-non-failures` output for the target (needs `yq`):

```bash
ids=$(yq -r '.spec.controls[].checks[]?.id' spec.yaml | grep -vE '^(VULN|SECRET)-')
seen=$(jq -r '.Results[].Misconfigurations[]?.ID' scan-with-passes.json | sort -u)
for i in $ids; do printf '%s\n' "$seen" | grep -qx "$i" || echo "never evaluated: $i"; done
```

(The skill's probe does the static part: it flags `AVD-` prefixes, lowercase IDs and unknown prefixes in any spec it finds.)

### Reading the report

`--report summary -f json` gives `{ID, Title, SummaryControls: [{ID, Name, Severity, TotalFail}]}`. `--report all -f json` gives `{ID, Title, Description, Version, RelatedResources, Results: [{ID, Name, Description, Severity, Results: [<normal Trivy results filtered to that control>]}]}`.

```bash
jq -r '.SummaryControls[] | [.ID, .Severity, (if .TotalFail>0 then "FAIL" else "PASS" end), .TotalFail] | @tsv' summary.json
jq -r '.Results[] | .ID as $c | .Results[]? | .Target as $t | .Misconfigurations[]? | [$c,.ID,$t,.CauseMetadata.StartLine,.Message] | @tsv' all.json
```

`--report all` with table output prints nothing on `config` (observed). Use JSON.

Trivy doesn't write OSCAL. If the user needs OSCAL assessment results, convert the JSON with Lula, trestle or c2pcli tooling, or hand the mapping to whoever builds the assessment.

## Custom Rego checks

### Minimal check (Kubernetes)

```rego
# METADATA
# title: Workloads must set an owner label (NIST 800-53 CM-8)
# description: Every Deployment needs an owner label for the inventory.
# scope: package
# schemas:
#   - input: schema["kubernetes"]
# custom:
#   id: AVD-ACME-0002
#   avd_id: AVD-ACME-0002
#   severity: MEDIUM
#   recommended_actions: Add metadata.labels.owner.
#   input:
#     selector:
#       - type: kubernetes
package user.acme.owner_label

import rego.v1

deny contains res if {
	input.kind == "Deployment"
	not input.metadata.labels.owner
	res := result.new(sprintf("Deployment %s has no owner label", [input.metadata.name]), {})
}
```

```bash
trivy config --config-check checks/ --check-namespaces user infra/
```

Rules (observed):
- **The package must not be `builtin.*`, and `--check-namespaces` must list its prefix.** Without `--check-namespaces user`, the check above never ran, and the scan reported nothing about it.
- **Use an `AVD-` ID** (`AVD-ACME-0002`) if a compliance spec will reference the check. `ACME-0002` works in scans but makes a spec fail (`unsupported check ID`). Don't reuse a built-in prefix and number.
- Put control IDs in `title` too. The title appears in table, JSON (`Title`) and SARIF output, so the mapping survives without a spec.
- `custom.severity` is honoured: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, defaulting to `UNKNOWN`.
- `schemas` turns on type-checking. A wrong path drops the check with only an `ERROR [rego] Error occurred while parsing … undefined ref` log. **`-q` hides it, and the scan passes.** Run new checks once with `-d` and grep for `rego`.
- Rego v1 syntax (`import rego.v1`, `contains`, `if`) works.

### Input types (`custom.input.selector[].type`)

| type | Input shape | Use for |
|---|---|---|
| `kubernetes`, `rbac` | the manifest object | workload and RBAC rules |
| `dockerfile` | the parsed instructions; built-ins use the `data.lib.docker` helpers (`docker.user`, `docker.from`) | Dockerfile rules |
| `cloud` | Trivy's unified model, `input.aws.s3.buckets[]`, … | cross-format rules (Terraform, CloudFormation, ARM). **Observed**: S3 buckets have no `tags` in this model. Fields are `{value, …metadata}` objects. |
| `terraform-raw` | `input.modules[].blocks[]` with `kind`, `type`, `name`, `attributes.<k>.value` | anything the unified model drops: tags, unusual arguments. Needs `--raw-config-scanners terraform`. |
| `yaml`, `json`, `toml` | the parsed file | arbitrary config, with `--file-patterns` if needed |

Tag check using `terraform-raw` (observed working; it reported `aws_s3_bucket.logs`):

```rego
# METADATA
# title: S3 buckets must carry a data-class tag (NIST 800-53 RA-2)
# scope: package
# schemas:
#   - input: schema["terraform-raw"]
# custom:
#   id: AVD-ACME-0001
#   severity: HIGH
#   input:
#     selector:
#       - type: terraform-raw
package user.acme.s3_data_class

import rego.v1

deny contains res if {
	some module in input.modules
	some block in module.blocks
	block.kind == "resource"
	block.type == "aws_s3_bucket"
	not block.attributes.tags.value["data-class"]
	res := result.new("Bucket has no data-class tag", block)
}
```

```bash
trivy config --config-check checks/ --check-namespaces user --raw-config-scanners terraform infra/
```

### Data, testing, distribution

- `--config-data dir/` loads JSON or YAML as `data.<path>` (allow-lists, approved registries).
- Test with OPA (*docs*): write `test_*` rules in the same package and run `opa test checks/`. Also keep a passing and a failing fixture, and run `trivy config --config-check checks --check-namespaces user -f json fixtures/` in CI, asserting on the IDs found.
- Share checks as an OCI bundle with `--checks-bundle-repository` (*docs*). The checks are code that runs in the scanner, so only load trusted sources.
