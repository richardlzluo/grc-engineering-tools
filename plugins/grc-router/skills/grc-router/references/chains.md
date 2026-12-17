# Chaining the tools

Read this before passing one tool's output to another, or putting several tools in one CI job. Versions are the ones the tool plugins were written against. Facts marked *tested* were checked by running both tools on the same file.

## 1. OSCAL versions between tools

| Tool | Reads | Writes |
|---|---|---|
| trestle 5.2.1 | OSCAL 1.2.1 (one OSCAL version per trestle release) | `oscal-version: 1.2.1` |
| oscal-cli 3.2.0 | validated trestle's 1.2.1 output with exit 0 (*tested*) | `resolve-profile` stamps `oscal-version` 1.2.3, whatever the profile says |
| c2pcli 2.0.0-rc.1 | validates internally against 1.1.3, but accepted 1.2.1 input in testing | assessment results, assessment plans |
| Lula 1 v0.16.0 | **1.0.x–1.1.3 only** | assessment results, components, profiles, SSPs |

**Lula can't read trestle 5 or oscal-cli 3.2 output.** `lula tools lint` on a trestle 5.2.1 component definition fails with `failed to create validator: version 1.2.1 is not supported` (*tested*). Current NIST oscal-content (v1.5.0+) is 1.2.x as well. Options:
- Use NIST oscal-content **v1.4.0** (OSCAL 1.1.3) as the catalog for Lula: `https://raw.githubusercontent.com/usnistgov/oscal-content/v1.4.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json`.
- Generate the component with Lula itself (`lula generate component`), into a new file.
- Change a document's `oscal-version` to `1.1.3`, then run `lula tools lint -f <file>`. A trestle skeleton relabelled this way linted clean (*tested*). Lint validates against the 1.1.3 schema, so it catches any 1.2-only content that would make the relabel wrong. Tell the user you relabelled the file, and keep the original.

## 2. Rego dialects

| Tool | Engine | Syntax |
|---|---|---|
| opa 1.21.4 | OPA 1.21.4 | Rego v1 by default; `--v0-compatible` for v0 |
| conftest 0.71.1 | bundled OPA 1.21.1 | Rego v1 by default; `--rego-version v0` for v0 |
| lula v0.16.0 | bundled OPA 0.70 | **Rego v0**. v1 keywords (`if`, `contains`, `in`) need `import rego.v1`, and the `rego` block needs at least one blank line |
| checkov | no Rego | custom checks in YAML or Python |
| prowler | no Rego | custom checks in Python |
| kyverno 1.20.0 / 1.19.2 | no Rego | CEL (`policies.kyverno.io/v1`); 1.20 refuses legacy `kyverno.io` ClusterPolicy (pattern/JMESPath), which needs the 1.19 CLI |
| trivy 0.77.0 | bundled OPA 1.22.4 | Rego v1 works (`import rego.v1` is harmless); custom checks need `# METADATA` with `custom.id`, a non-`builtin` package and `--check-namespaces`, and read Trivy's own input shapes (`cloud`, `terraform-raw`, `kubernetes`, `dockerfile`) |

A policy written for opa or conftest can move into a Lula validation only with `import rego.v1` added, and its input shape changes to what `lula dev get-resources` shows. conftest and opa also see different input for the same file: conftest parses HCL into lists (`input.resource.aws_s3_bucket.<name>[0]`), while plan JSON from `terraform show -json` has another shape. Run `conftest parse` or look at the evidence JSON before reusing rules. To migrate v0 policies, use `opa fmt --v0-v1 -w`.

## 3. Exit codes for a combined CI gate

Each tool means something different by "non-zero". Treat setup errors as failed runs, not as findings, and treat a run that scanned nothing as a misconfiguration.

| Tool | Findings | Error / didn't run | Silent "ran nothing" traps |
|---|---|---|---|
| trestle `validate` | non-zero (4 in testing) | 5: not in a workspace | — |
| oscal-cli `validate` | **1 only** | 2–7 (I/O, bad args, unreachable import = 5 with no findings) | WARNING findings still exit 0 |
| c2pcli | — | 1 on any error | — |
| lula `validate` | **exits 0 even when controls are not-satisfied** | 1: bad input | gate with `lula evaluate` (1 on regression) |
| opa `eval` | 1 with `--fail`/`--fail-defined` | 2: eval/load error | `--fail-defined data.pkg.deny` always fails; use `deny[_]` |
| opa `test` | 2: failing test or missed `--threshold` | 2 | — |
| conftest `test` | 1 (2 for failures with `--fail-on-warn`) | **also 1** | wrong `-n` gives `0 tests`, exit 0 |
| checkov | 1 | 2: crash or bad args | missing dir, unparseable HCL, case-wrong `--check`, `--hard-fail-on HIGH` without API key: all exit 0 |
| prowler | **3** | 1: credentials/setup, 2: args | framework from another provider runs nothing, exit 0 |
| kyverno `apply` | 1 (any fail/error; also `Audit`/`Warn` policies) | **also 1** (missing resource file, CEL compile error, legacy kind on 1.20) | a missing, `.`-named or stray-object policy path loads 0 policies, exit 0; no resource matched, exit 0 (use `--warn-no-pass --warn-exit-code 3`) |
| kyverno `test` | 1 | 1 | no test file, exit 0 without `--require-tests`; a misspelled resource name applies the expectation to all resources |
| trivy | **0 unless `--exit-code N`** (use 2+); with `--compliance` it still counts unmapped findings, so gate on `SummaryControls[].TotalFail` | 1: missing path, bad flag, unknown spec, unsupported check ID | empty `Results`, a `trivy.yaml` in the CWD filtering severities, compliance check IDs with the old `AVD-` prefix (control shows PASS), custom checks without `--check-namespaces` |
| lynis `audit system` | **0 even with warnings**; 78 only when the profile sets `error-on-warnings=yes` (suggestions never count) | 1: fatal (missing profile, missing file); 64: bad option | a scoped run's hardening index (two tests gave 1); a non-root run skips root-only tests; with Homebrew, `sudo lynis` waits at an ownership prompt (use `</dev/null`); gate on `lynis-report.dat`, not the screen |

Shell pattern for prowler: `rc=$?; [ $rc -eq 0 ] || [ $rc -eq 3 ]` means it ran. For the others, keep each tool's JSON output and check that it covered what you expected (runner and resource counts, test counts, the check IDs you asked for).

## 4. Common chains

**SSP from a NIST baseline, validated for an auditor**: trestle → oscal-cli.
trestle: `init`, import catalog and profile, `href` fix, `author ssp-generate` → edit → `ssp-assemble`, `assemble` to `dist/`. Then `oscal-cli validate dist/system-security-plans/<ssp>.json -o ssp.sarif`. oscal-cli follows imports: SSP → profile → catalog. An href it can't load gives exit 5 with no findings, so point hrefs at files that exist outside the trestle workspace (`trestle://` is trestle-only).

**Controls enforced on Kubernetes, results back as OSCAL**: trestle → c2pcli → (cluster) → c2pcli → oscal-cli.
trestle `task csv-to-oscal-cd` builds the component definition. Its `Rule_Id`/`Check_Id` props must be in the trestle namespace for c2p to see them. Then `c2pcli oscal2policy`; the user deploys the policies (c2pcli never touches the cluster); export the PolicyReports; then `c2pcli result2oscal` → `oscal2posture`. Assessment plans from `c2pcli tools cd2ap` carry `import-ssp.href: REPLACE_ME`, so oscal-cli constraint validation of that chain fails until a real SSP is linked.

**Kyverno policies checked offline, results as OSCAL (no cluster)**: kyverno → c2pcli (tested).
Write `ValidatingPolicy`s named after the `Check_Id`s, test them with `kyverno test`, then `kyverno apply policies/ --resource manifests/ -p --output-format json`. c2pcli's `result2oscal` reads results only from `policyreports.wgpolicyk8s.io.yaml` and needs a `uid` on every resource, which the CLI report lacks. The kyverno skill's `evidence-and-ci.md` has the conversion. Say that the result covers manifests, not a cluster.

**Per-control evidence with a CI threshold**: lula (+ oscal-cli).
Catalog from oscal-content v1.4.0 → `lula generate component` (into a new file) → write validations and link them with `rel: lula` → `lula validate -t <target> -o assessment-results.yaml` → `lula evaluate -t <target>`. Commit the results file if the threshold must persist. Lula's generators don't validate: check generated profiles with oscal-cli (or trestle, which then means converting the version as in section 1).

**IaC gate in a pull request**: checkov + conftest (+ opa for JSON evidence).
checkov for built-in checks. Without an API key there are no severities, so gate on check IDs. conftest for org rules, with an explicit `-n` or `--all-namespaces`. Both emit SARIF. checkov writes `results.sarif` to disk even when printing to the console, and conftest SARIF collapses rules to one `ruleId` per kind, so use `-o json` from conftest when rule identity matters.

**Images and dependencies for a release**: trivy.
`trivy image -f json -o out/img.json --exit-code 2 --exit-on-eol 3 <ref>`, then `trivy convert` to SARIF, plus `trivy image -f cyclonedx --scanners vuln -o out/sbom.cdx.json <ref>` for the inventory. Keep `trivy version -f json`, because the DB changes daily. Suppress with `.trivyignore.yaml` (statement + expiry) or VEX, so `--show-suppressed` records the reasons.

**IaC findings grouped by control, without OSCAL**: trivy.
Write a spec that maps check IDs to the user's controls (exact IDs as they appear in results, no `AVD-` prefix), scan once to JSON with `--include-non-failures`, then `trivy convert --compliance @spec.yaml`. Report manual controls and never-evaluated check IDs separately, because both show PASS.

**Cloud audit evidence**: prowler.
Confirm the account and scope, then `prowler <provider> --compliance <framework from --list-compliance> -o out/ --log-level ERROR --log-file out/<name>.log.json`. Read the log, because access-denied and a malformed mutelist are otherwise silent. Prowler, Checkov, Trivy and Lynis don't write OSCAL. If the user needs OSCAL assessment results, those come from Lula or c2pcli.

**Host hardening evidence for servers**: lynis (+ prowler for the cloud account around them).
Confirm the host and whether the run is root, then on each host run `lynis audit system --no-colors --profile audit.prf --log-file out/<host>.log --report-file out/<host>.dat`. The profile should set `refresh-repositories=no`, `skip-upgrade-test=yes` and `error-on-warnings=yes`, and the same profile and Lynis version should be used everywhere. Collect the `.dat` files, summarise each with the lynis skill's `lynis-report.sh --json`, and gate on warnings and a hardening-index floor, comparable only within the same version, profile and privilege. Per-control results need a mapping the user supplies; report tests that were skipped as not assessed.
