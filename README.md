# grc-engineering-tools

A Claude Code plugin marketplace that teaches the coding agent to use GRC engineering command-line tools correctly. Each tool is its own plugin, so you install only what you need.

## Plugins

| Plugin | Tool | What it covers |
|---|---|---|
| `grc-router` | — | Helps the agent pick the right tool for a GRC task |
| `trestle` | [compliance-trestle](https://github.com/oscal-compass/compliance-trestle) | OSCAL catalogs, profiles, component definitions, SSPs; markdown authoring |
| `c2pcli` | [c2pcli / compliance-to-policy-go](https://github.com/oscal-compass/compliance-to-policy-go) | OSCAL component definitions → Kyverno/OCM policies; results → OSCAL assessment results and compliance posture |
| `opa` | [Open Policy Agent](https://www.openpolicyagent.org/) | Evaluate, test, format and check Rego |
| `conftest` | [conftest](https://www.conftest.dev/) | Rego checks on structured config (Terraform, Kubernetes, JSON/YAML) |
| `oscal-cli` | [oscal-cli](https://github.com/metaschema-framework/oscal-cli) | Validate, convert and resolve OSCAL documents; custom constraints and SARIF |
| `lula` | [Lula 1](https://github.com/defenseunicorns-labs/lula1) | Prove controls with automated evidence (Kubernetes, APIs, config files); OSCAL assessment results and CI threshold gates |
| `checkov` | [Checkov](https://www.checkov.io/) | Infrastructure-as-code and secrets scanning; CI gates, SARIF/JSON evidence, custom policies mapped to controls |
| `prowler` | [Prowler](https://prowler.com/) | Cloud posture checks with compliance-framework mappings |
| `trivy` | [Trivy](https://trivy.dev/) | Vulnerabilities, SBOMs and IaC misconfigurations; CIS/NSA/PSS and custom control-mapped compliance reports |
| `kyverno` | [Kyverno CLI](https://kyverno.io/docs/subprojects/kyverno-cli/) | Kubernetes policies (CEL) and Terraform-plan JSON checks offline; tests, CI gates, exceptions with compensating controls, reports to OSCAL via c2pcli |
| `lynis` | [Lynis](https://cisofy.com/lynis/) | Hardening audits of Linux/macOS/Unix hosts; read-only profiles, exit-code and hardening-index gates, report summaries as host evidence |

Status: all twelve plugins are available: `grc-router` and the eleven tool plugins.

## Install

With npx:

```bash
npx grc-engineering-tools list
npx grc-engineering-tools install trestle opa          # pick plugins
npx grc-engineering-tools install --all --scope project
```

Or inside Claude Code:

```
/plugin marketplace add richardlzluo/grc-engineering-tools
/plugin install trestle@grc-engineering-tools
```

The plugins teach the agent how to use the tools; they don't install the tools themselves.

## Use

The agent picks a tool on its own from the task you describe. To choose one yourself, type its command, e.g. `/trestle:trestle` or `/c2pcli:c2pcli`, optionally followed by the request.

## Tutorials

Each tutorial gives a prompt to paste into Claude Code and the commands the agent should run in response. They mirror runs used to test the plugins. Exact output depends on your tool versions. The skills were written against trestle 5.2.1, c2pcli 2.0.0-rc.1, OPA 1.21.4, conftest 0.71.1, oscal-cli 3.2.0, Lula v0.16.0, Checkov 3.4.14, Prowler 5.54.0, Trivy 0.77.0, Kyverno CLI 1.20.0 and Lynis 3.1.7. `<skill-dir>` is the folder of the skill that ran the command.

### 1. Start an OSCAL workspace with NIST SP 800-53 (trestle)

**You need:** the `trestle` plugin, `trestle` on `PATH`, and an empty directory.

> Set up a trestle workspace here with the NIST SP 800-53 rev5 catalog and the LOW baseline profile from usnistgov/oscal-content, and make sure everything validates.

What the agent does:

```bash
bash <skill-dir>/scripts/trestle-env.sh          # checks the trestle install and finds the workspace
trestle init
trestle import -f <…/NIST_SP-800-53_rev5_catalog.json> -o nist80053
trestle import -f <…/NIST_SP-800-53_rev5_LOW-baseline_profile.json> -o nist-low
trestle href -n nist-low                          # lists imports: "0: #84cbf061-…" (a back-matter reference)
trestle href -n nist-low -hr trestle://catalogs/nist80053/catalog.json
trestle validate -a
```

Check: `catalogs/nist80053/catalog.json` and `profiles/nist-low/profile.json` exist, and `trestle validate -a` exits 0. The `href` step matters. The NIST profile points at its catalog through a back-matter reference, and later commands (`ssp-generate`, `profile-resolve`) fail until it points at the workspace copy.

### 2. Turn a spreadsheet of controls into a component definition (trestle)

**You need:** the workspace from tutorial 1.

> Create a component definition for Okta from this CSV. Okta enforces MFA (IA-2, IA-2(1)) and disables accounts on termination (AC-2). Then give me markdown I can edit for each control.

The agent first runs `trestle task csv-to-oscal-cd -i`, which lists the columns the task actually accepts; the older tutorials name different ones. It then writes a CSV like this one. Row 1 holds the column names, row 2 descriptions, and data starts at row 3:

```csv
$$Component_Title,$$Component_Description,$$Component_Type,$$Rule_Id,$$Rule_Description,$$Profile_Source,$$Profile_Description,$$Control_Id_List,$$Namespace
A human readable name,Description,Type,Rule id,Rule description,Profile href,Profile description,Controls,Namespace
Okta,Identity provider,Service,okta_mfa_required,MFA is enforced for all users,trestle://profiles/nist-low/profile.json,NIST LOW,ia-2 ia-2.1,https://example.com/ns
Okta,Identity provider,Service,okta_deprovision,Accounts disabled on termination,trestle://profiles/nist-low/profile.json,NIST LOW,ac-2,https://example.com/ns
```

It writes an INI config with a `[task.csv-to-oscal-cd]` section (`title`, `version`, `csv-file`, `output-dir = component-definitions/okta`), then runs:

```bash
trestle task csv-to-oscal-cd -c data/cd.ini
trestle validate -f component-definitions/okta/component-definition.json
trestle author component-generate -n okta -o cd_md     # -> cd_md/Okta/nist-low/ac/ac-2.md, …
```

Check: each control file lists its rules under `### Rules:` and has an `### Implementation Status:` line you can edit. When you're done editing, the agent runs `trestle author component-assemble -m cd_md -o okta`.

### 3. Write a system security plan (trestle)

**You need:** tutorials 1 and 2.

> We need an SSP based on the NIST low baseline in this workspace, including the Okta component. Write that Okta handles account management (AC-2) through automated joiner/mover/leaver from our HR system, mark it implemented, and produce the final SSP JSON.

What the agent does:

```bash
trestle author ssp-generate -p nist-low -cd okta -o ssp_md
#   edits ssp_md/ac/ac-2.md: prose under "### Okta", "#### Implementation Status: implemented"
trestle author ssp-assemble -m ssp_md -cd okta -o my_ssp
trestle validate -t system-security-plan -n my_ssp
trestle assemble system-security-plan -n my_ssp       # -> dist/system-security-plans/my_ssp.json
```

Check:
- The agent should pass `-cd okta` to both `ssp-generate` and `ssp-assemble`. Without it, assembly fails with "references component Okta not defined in a component-definition".
- It should also tell you what's left to fill in. The first assemble leaves `REPLACE_ME` placeholders in the SSP metadata and system characteristics, and the agent should ask you for those details rather than make them up.

For a follow-up, try: *"Fill in the system name 'Acme Payments' and the SSP title."* The agent splits out `metadata` and `system-characteristics`, edits them, and merges them back before the next `ssp-assemble`, so the edits are kept.

### 4. From OSCAL controls to Kyverno policies and an assessment report (c2pcli)

**You need:**
- the `c2pcli` plugin
- `c2pcli` on `PATH`, plus a plugin directory containing `kyverno-plugin` and its manifest
- a project folder like this one (the test data in compliance-to-policy-go's `internal/testdata/kyverno` has this shape):

```
oscal/component-definition.json    # target component + a "Kyverno" validation component
oscal/catalog.json
policies/<Rule_Id>/*.yaml          # Kyverno policy folders
results/                           # exported with kubectl get … -o yaml:
  policies.kyverno.io.yaml  clusterpolicies.kyverno.io.yaml
  policyreports.wgpolicyk8s.io.yaml  clusterpolicyreports.wgpolicyk8s.io.yaml
```

> This folder has our OSCAL component definition for Kubernetes (NIST 800-53), our Kyverno policies, and the policy reports we exported from the cluster. Generate the Kyverno policies we should deploy into ./out, then turn the reports into an OSCAL assessment results file for auditors, and give me a per-control compliance summary.

What the agent does:

```bash
bash <skill-dir>/scripts/c2pcli-env.sh           # finds c2pcli and the plugin dir, checks manifest checksums
#   writes c2p-config.yaml: component-definition, catalog, plugins.kyverno.{policy-dir, policy-results-dir, temp-dir, output-dir}
c2pcli oscal2policy  -c c2p-config.yaml -d oscal/component-definition.json -n nist_800_53 -p <plugin-dir>
c2pcli result2oscal  -c c2p-config.yaml -d oscal/component-definition.json -n nist_800_53 -p <plugin-dir> -o assessment-results.json
python3 <skill-dir>/scripts/ar-fixup.py assessment-results.json -o assessment-results.json
c2pcli oscal2posture -c c2p-config.yaml -d oscal/component-definition.json -n nist_800_53 -r assessment-results.json --table
```

Check:
- `out/<Rule_Id>/` holds the policies to deploy. The agent doesn't touch your cluster.
- The summary table looks like `| cm-8.3 | 🔴 Failed | allowed-base-images | - | - |`.
- `ar-fixup.py` fills the empty finding titles that c2pcli writes, which trestle and oscal-cli would otherwise reject.

If the probe reports `SHA256 MISMATCH`, the plugin manifests from the v2.0.0-rc.1 release have the wrong checksum. The agent explains the fix and asks before changing anything.

### 5. End to end: author rules in trestle, enforce and report with c2pcli

**You need:** both plugins, plus the workspace from tutorial 1.

> Create a component definition that maps our Kubernetes rule allowed-base-images to CM-8(3) for the nist-low profile, checked by Kyverno, and make sure c2pcli can use it. Then create an assessment plan from it.

A component definition that c2pcli can read needs three things that trestle doesn't require. The agent builds the CSV accordingly:
- Every row uses the namespace `https://oscal-compass.github.io/compliance-trestle/schemas/oscal/cd`. c2p ignores rules in any other namespace.
- A second row with `Component_Type` = `validation`, titled `Kyverno`, maps `Rule_Id` → `Check_Id`. The title selects the c2p plugin.
- `Profile_Source` is `profiles/nist-low/profile.json`, not `trestle://…`. c2p derives the `-n` name from that plain path; a `trestle://` source fails with "framework … is not in control implementations".

```bash
trestle task csv-to-oscal-cd -c data/c2p.ini
c2pcli tools cd2ap -d component-definitions/k8s-c2p/component-definition.json -n nist-low -o assessment-plan.json
```

From here, `c2pcli oscal2policy -a assessment-plan.json …` works as in tutorial 4. When run from a plan, the assessment results' `import-ap` points at that plan, not at a `REPLACE_ME` placeholder.

### 6. Plan compliance checks when you don't know which tool fits (grc-router)

**You need:** the `grc-router` plugin plus the tool plugins it routes to (`npx grc-engineering-tools install --all`), and a repo with Terraform in `infra/`.

> We're preparing for a SOC 2 audit. Our infrastructure is Terraform in this repo and it's deployed to AWS. What should we use to check compliance and to gate pull requests? Don't run any scans against AWS yet, just plan it.

What the agent does:

```bash
bash <skill-dir>/scripts/grc-env.sh .     # tools on PATH, IaC/OSCAL/Rego in the tree, which credentials exist (names only)
#   reads references/chains.md (exit codes of each tool in a combined CI gate)
#   hands off to the checkov skill for the PR gate
```

Check:
- The agent names the tools and explains each one. Here that was Checkov for the PR gate, conftest for org-specific rules, and Prowler `--compliance soc2_aws` against the live account later. Prowler is left out of the PR gate.
- It hands off to the chosen tool's skill (`checkov:checkov`) instead of guessing flags.
- It doesn't scan AWS. Prowler is planned for later, with a read-only role and your confirmation of the account.

The router also catches problems between tools. Asked to *"prove the controls in compliance/ against config/app.ini and fail CI if compliance gets worse"* when `compliance/` holds a trestle 5 component definition, it picks Lula and finds the version problem: `lula tools lint` rejects OSCAL 1.2.1 with `version 1.2.1 is not supported`, while `oscal-cli validate` accepts the file.

### 7. Rego checks on exported evidence, with tests and a CI gate (opa)

**You need:** the `opa` plugin, `opa` on `PATH`, and a JSON export such as `evidence/buckets.json` (a list of S3 buckets with their `encryption`, `public_access_block` and `tags`).

> evidence/buckets.json is an export of our S3 buckets. Write a policy that flags buckets without encryption (SC-28) or with public access allowed (AC-3), with unit tests, run it against the export, and give me the command CI should use so the build fails when there is any violation.

What the agent does:

```bash
bash <skill-dir>/scripts/opa-env.sh .
#   writes policy/aws/s3.rego (Rego v1, control IDs in # METADATA) and policy/aws/s3_test.rego
opa fmt -l policy/
opa check --strict policy/
opa test policy/ -v
opa test policy/ --coverage --threshold 100 --format json > /dev/null
opa eval -d policy/ -i evidence/buckets.json -f pretty 'data.compliance.aws.s3.violation'
opa eval -d policy/ -i evidence/buckets.json -f pretty --fail-defined 'data.compliance.aws.s3.violation[_]'   # the CI gate
```

Check:
- Each violation names the bucket and its control: here `acme-logs` (SC-28, no encryption) and `acme-website` (AC-3, twice).
- The gate exits 1 on the real export, and the agent shows it exits 0 on a compliant sample.
- The gate query ends in `[_]`. `--fail-defined 'data…violation'` would fail every build, because an empty set still counts as defined.
- The evidence stays outside `policy/`. `-d policy/` loads every JSON file under it as data.

### 8. Fail pull requests on your own config rules (conftest)

**You need:** the `conftest` plugin, `conftest` on `PATH`, Terraform in `infra/` and Kubernetes manifests in `k8s/`.

> Add policy checks to this repo so pull requests fail if any S3 bucket in infra/ is missing a data-class tag, or any Kubernetes Deployment in k8s/ doesn't force containers to run as non-root. Map them to NIST controls, add tests, and run them against the current files.

What the agent does:

```bash
bash <skill-dir>/scripts/conftest-env.sh .
conftest parse infra/main.tf                                   # see the HCL input shape before writing rules
#   writes policy/terraform/s3_tags.rego (package terraform.aws), policy/k8s/workloads.rego (package k8s), *_test.rego,
#   and .github/workflows/policy.yml
conftest fmt --check policy
conftest verify -p policy --show-builtin-errors                # 18 tests, 18 passed
conftest test -p policy -n terraform.aws --show-builtin-errors infra/
conftest test -p policy -n k8s --show-builtin-errors k8s/
```

Check:
- Failures carry their controls: `aws_s3_bucket.logs is missing a non-empty "data-class" tag (NIST 800-53 RA-2, CM-8)` and `Deployment web: container "web" does not set runAsNonRoot: true … (NIST 800-53 AC-6, CM-6)`. Both runs exit 1.
- Every `conftest test` passes `-n`. conftest checks only package `main` by default, and a wrong namespace reports `0 tests` with exit 0.
- Rules are `deny contains …` sets. A boolean `deny if` is reported as passed.
- In the test run, the unit tests caught a first draft that passed containers with no `runAsNonRoot` set at all. Ask the agent to show you the test that covers that case.

### 9. Validate OSCAL in CI and resolve a baseline (oscal-cli)

**You need:** the `oscal-cli` plugin, `oscal-cli` (and Java) on `PATH`, and NIST's rev5 catalog and LOW baseline profile JSON copied into `oscal/` from usnistgov/oscal-content.

> Validate the OSCAL profile and catalog in oscal/ the way CI would, with SARIF output, then resolve the low baseline profile into a catalog at oscal/resolved-low-catalog.json and tell me how many controls it has.

What the agent does:

```bash
bash <skill-dir>/scripts/oscal-cli-env.sh oscal      # lists documents and flags import hrefs that are MISSING
oscal-cli validate oscal/NIST_SP-800-53_rev5_catalog.json -o oscal/catalog.sarif --sarif-include-pass               # exit 0
oscal-cli validate oscal/NIST_SP-800-53_rev5_LOW-baseline_profile.json -o oscal/profile.sarif --sarif-include-pass  # exit 5
#   makes a copy of the profile whose import href points at the local catalog
oscal-cli validate .scratch/low-profile.json -o oscal/profile.sarif --sarif-include-pass                            # exit 0
oscal-cli resolve-profile --to=json --pretty-print .scratch/low-profile.json oscal/resolved-low-catalog.json
```

Check:
- The agent reports exit 5 as "couldn't validate", not as "invalid". NIST's profile imports its catalog through a back-matter resource, and oscal-cli tries only the first link, `../../../../nist.gov/…/xml/…catalog.xml`. That path exists only inside the oscal-content repository.
- It validates the profile before resolving it, because `resolve-profile` silently drops control IDs that aren't in the catalog.
- The resolved LOW catalog has 149 controls: 131 base controls and 18 enhancements.
- It leaves your files alone and offers to fix the href. For CI, set `profile.imports[0].href` to the catalog file.

### 10. Prove a control from a config file and gate CI on regressions (lula)

**You need:**
- the `lula` plugin and `lula` (Lula 1, v0.16.0) on `PATH`;
- `config/app.ini`;
- the 800-53 rev5 catalog from oscal-content **v1.4.0** in `oscal/`. Lula 1 reads OSCAL up to 1.1.3, and newer oscal-content releases are 1.2.x.

> Prove that our app server meets NIST 800-53 SC-8 (transmission confidentiality) using config/app.ini as the evidence, record the result as OSCAL assessment results, and set up the command CI should run so it fails if compliance gets worse. The 800-53 catalog is in oscal/.

What the agent does:

```bash
bash <skill-dir>/scripts/lula-env.sh .
lula tools uuidgen
#   writes compliance/validations/server-tls.yaml and database-tls.yaml (file domain, ini parser, OPA with import rego.v1, tests)
#   and compliance/component.yaml linking both to sc-8 with rel: lula
cd compliance
lula dev get-resources -o res.json < validations/server-tls.yaml
lula dev validate --run-tests < validations/server-tls.yaml
lula dev validate -e=false --run-tests < validations/database-tls.yaml
lula tools lint -f component.yaml
lula validate -f component.yaml -o assessment-results.yaml -t nist-800-53-rev5 --non-interactive --save-resources --run-tests
lula evaluate -f assessment-results.yaml -t nist-800-53-rev5                 # first run sets the threshold
```

Check:
- The agent reports sc-8 as **not-satisfied** even though `lula validate` exited 0. In this run the server listener passed (TLS on, minimum 1.2), but `database.sslmode=disable` failed. It quotes the observation for each.
- Validation paths are relative to `compliance/` (`../config/app.ini`), because `lula validate` resolves them from the component's directory.
- The CI gate is `lula evaluate`, which exits 1 when a control goes from satisfied to not-satisfied. The agent tells you to commit `assessment-results.yaml` so the threshold carries over between runs.

### 11. Scan IaC and gate CI on specific checks without an API key (checkov)

**You need:** the `checkov` plugin, `checkov` on `PATH`, and Terraform in `infra/`.

> Scan the infrastructure code in infra/ for security misconfigurations, save a SARIF report under reports/ for GitHub code scanning, and give me the CI command that fails only on unencrypted-storage findings. We don't have a Prisma Cloud API key.

What the agent does:

```bash
bash <skill-dir>/scripts/checkov-env.sh infra
checkov -d infra --framework terraform --skip-download -o cli -o json -o sarif \
  --output-file-path console,reports/checkov.json,reports/checkov.sarif --compact
checkov --list --framework terraform        # finds the encryption-at-rest check IDs
checkov -d infra --framework terraform --skip-download \
  --hard-fail-on CKV_AWS_3,CKV_AWS_8,CKV_AWS_16,CKV_AWS_19,… -o cli -o sarif --output-file-path console,reports/checkov.sarif
```

Check:
- The agent confirms the scan read something (here 3 resources and 0 parsing errors) before reporting 12 passed and 17 failed. Checkov exits 0 when it finds nothing to scan.
- The gate lists check IDs, not `--hard-fail-on HIGH`. Without an API key every check has no severity, so a severity gate never fires. The agent tests the gate both ways: exit 0 on the current code, and exit 1 with an unencrypted EBS volume added.
- It flags the decision left to you: the buckets pass `CKV_AWS_19` (default encryption) but fail `CKV_AWS_145` (KMS).

### 12. Scan Terraform with Prowler, without a cloud account (prowler)

**You need:** the `prowler` plugin, `prowler` and `trivy` on `PATH`, and Terraform in `infra/`.

> Use Prowler on the Terraform in infra/ (there's no cloud account to scan, just the code), save the outputs under reports/, and list the failed findings with their severity.

What the agent does:

```bash
bash <skill-dir>/scripts/prowler-env.sh infra       # checks for trivy; reports credential names only
mkdir -p reports
prowler iac --scan-path infra -o reports -F iac --log-level ERROR --log-file reports/iac.log.json
jq -r '.[] | select(.status_code=="FAIL") | [.severity, .metadata.event_code, …] | @tsv' reports/iac.ocsf.json
```

Check:
- Exit code 3 is reported as "ran, found failures" (here 19 failed and 70 passed), not as an error. Codes 1 and 2 mean the scan didn't run.
- The agent reads the error log (`iac.log.json`, empty here), because Prowler hides errors at its default log level.
- It explains that the check IDs are Trivy's (`AWS-0086` …) and that `reports/compliance/` is empty, because `prowler iac` doesn't map to compliance frameworks. For framework reports, scan the live account (`prowler aws --compliance …`) after confirming the account and scope, or use Checkov on the code.

### 13. Group IaC findings by NIST 800-53 control and gate CI on them (trivy)

**You need:** the `trivy` plugin, `trivy` on `PATH`, and IaC in `infra/` (Terraform, CloudFormation, Kubernetes, Dockerfiles).

> Our auditor wants the findings for the IaC in infra/ grouped by NIST 800-53 Rev. 5 controls. Use this mapping: SC-28 = databases and buckets encrypted at rest, AC-3 = no publicly accessible databases or buckets, CM-7 = no privileged containers and no root user in images, AU-2 = audit logging (we check this manually). Build a reusable compliance report from that, save the outputs under out/, and set it up so CI fails when any mapped control fails.

What the agent does:

```bash
bash <skill-dir>/scripts/trivy-env.sh infra       # DB and checks-bundle versions; trivy.yaml / ignore files that would apply
trivy version -f json > out/trivy-version.json
trivy config -q --config "" --include-non-failures -f json -o out/iac.json infra/   # scan once, passes included
# writes compliance/nist-800-53-iac.yaml: controls → exact check IDs (AWS-0080, KSV-0017, DS-0002 …), AU-2 with checks: null
trivy convert -q --config "" --compliance @compliance/nist-800-53-iac.yaml --report summary -f json out/iac.json
jq -e '[.SummaryControls[] | select(.TotalFail > 0)] | length == 0' out/nist-800-53-summary.json   # the gate
```

Check:
- The spec uses check IDs exactly as they appear in the results, with no `AVD-` prefix. In Trivy 0.77 an `AVD-AWS-0080` entry matches nothing, so the control shows PASS. The agent proves it: with a mistyped ID planted, its script exits 3 ("mapped check never ran") instead of reporting the unencrypted database as passing.
- AU-2 is reported as **MANUAL**, not PASS. Trivy's own table prints PASS for a control with no checks.
- The gate reads `SummaryControls`, not `--exit-code`. With `--compliance`, `--exit-code` also trips on findings outside the spec, so a compliant copy of the code still failed.
- It records `trivy version -f json` (DB date and checks-bundle digest), because the same Trivy version can give different results on another day.
- It flags the decisions left to you: Trivy's bucket encryption check requires a customer-managed key, and no check catches MySQL open to `0.0.0.0/0` (`AWS-0107` covers only SSH and RDP).

### 14. Write and test a Kubernetes admission policy with a ticketed exception (kyverno)

**You need:** the `kyverno` plugin, the Kyverno CLI 1.20 (`kyverno`) on `PATH`, and manifests in `k8s/`. For legacy `kyverno.io/v1` ClusterPolicy files, also a 1.19 CLI installed as `kyverno-1.19`.

> Our cluster runs Kyverno 1.20. We need an admission guardrail, mapped to NIST 800-53 CM-7 and AC-6, that no container runs privileged or as root. The monitoring node-agent DaemonSet is an approved exception (ticket SEC-311) but only while it keeps its approved-exception annotation. Write the policy and the exception, test them, check the manifests in k8s/, and set up a CI check; put evidence under out/.

What the agent does:

```bash
bash <skill-dir>/scripts/kyverno-env.sh "$PWD"     # which CLI runs which file; files that would make apply load nothing
# writes policies/disallow-privileged-or-root.yaml (ValidatingPolicy, annotated NIST-800-53:CM-7,AC-6)
# and policies/exceptions/sec-311-node-agent.yaml (PolicyException with compensating controls)
# and tests/<case>/kyverno-test.yaml, written by hand (apiVersion: cli.kyverno.io/v1alpha1, kind: Test)
KYVERNO_EXPERIMENTAL=1 kyverno oci validate policies/ --strict   # strict preflight: stray files and legacy kinds fail
kyverno test tests/ --require-tests
kyverno apply policies/ --resource k8s/ --exceptions-within-policies --warn-no-pass --warn-exit-code 3   # the gate
kyverno apply policies/ --resource k8s/ --exceptions-within-policies -p --output-format json > out/report.json
```

Check:
- The gate checks that policies actually loaded (`Applying 1 policy rule(s)`). `kyverno apply` loads **0 policies and exits 0** for a missing path, for `.` or `./`, and when any non-policy object (a ConfigMap, a test resource) sits in the same file or directory tree. That's why the policies and the manifests live in separate folders.
- The exception is granted only while its compensating controls hold. Remove the `security.example.com/approved-exception: "SEC-311"` annotation and the DaemonSet fails again. The namespace is checked in `matchConditions`, because an exception's own namespace doesn't limit it in the CLI.
- The test files are written by hand. `kyverno create test` writes a format `kyverno test` rejects. The agent checks that each expected resource appears as its own row, because a mistyped resource name would apply the expectation to every resource.
- Against the sample manifests, the gate fails on the `node-agent` DaemonSet until it carries the SEC-311 annotation, and the web Deployment passes.
- With a legacy `ClusterPolicy` in `policies/`, the agent uses `kyverno-1.19` instead (1.20 exits 1 on it) and warns that a 1.20 cluster wouldn't enforce that policy.

### 15. Audit a host's OS hardening and keep the evidence (lynis)

**You need:** the `lynis` plugin and `lynis` on `PATH`. Lynis audits the machine it runs on, so run Claude Code on the host to audit.

> Check how well this machine is hardened at the OS level, without sudo. Our auditor wants the raw evidence plus a short summary, so put everything under out/ and tell me what the main gaps are and what wasn't checked.

What the agent does:

```bash
bash <skill-dir>/scripts/lynis-env.sh .            # install type, where profiles load from, files a run would overwrite
# writes out/audit.prf: refresh-repositories=no, skip-upgrade-test=yes (read-only, offline)
lynis audit system --no-colors --profile out/audit.prf \
  --log-file out/lynis.log --report-file out/lynis-report.dat > out/lynis-screen.txt 2>&1
bash <skill-dir>/scripts/lynis-report.sh out/lynis-report.dat out/lynis.log   # warnings, suggestions, skip reasons
```

Check:
- The log and report go under `out/`, never `~/lynis.log` or `~/lynis-report.dat`. Lookups like `lynis show …` get `--log-file /dev/null --report-file /dev/null` **before** `show`, because a normal user's `lynis show` otherwise rewrites `~/lynis-report.dat`.
- The summary gives the hardening index with the conditions it's comparable under: same Lynis version, profile, privilege and full scope. On the test Mac it was 63 from 166 tests, with 0 warnings and 15 suggestions.
- It lists what didn't run: 5 root-only tests, 128 for other operating systems, and about 175 for software that isn't installed. It also lists the platform controls Lynis doesn't cover at all (on macOS: SIP, Gatekeeper, XProtect, MDM enrolment).
- On macOS, Linux-oriented suggestions (Apache modules, symlinked `/tmp`, `/etc/hosts` FQDN) are marked as false positives, not reported as gaps.
- No framework mapping is invented. Open-source Lynis has none, so the agent asks for a test-ID → control mapping first.

### 16. Pick the tool yourself

Typing the skill command makes sure the right tool is used:

```
/trestle:trestle resolve profile nist-low into a catalog with parameter values shown in brackets
/c2pcli:c2pcli create an assessment plan for nist_800_53 from oscal/component-definition.json
```

To get a recommendation without committing to a tool, use the router: `/grc-router:grc-router check our terraform against SOC 2 and produce evidence for the auditor`.

## License

MIT
