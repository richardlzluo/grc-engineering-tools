---
name: prowler
description: Use Prowler (the open-source `prowler` CLI, Prowler 5) to assess cloud and SaaS security posture and compliance. It covers AWS, Azure, GCP, Kubernetes, Microsoft 365, GitHub, Google Workspace, Okta and other providers, plus IaC and container-image scans through Trivy. Covers authenticating each provider, scoping a run by check, service, severity, category or compliance framework (CIS, NIST 800-53, SOC 2, ISO 27001, PCI, HIPAA, FedRAMP, ENS and more), reading exit code 3 correctly, OCSF/CSV/HTML/ASFF/SARIF outputs and per-framework compliance reports, muting accepted risks with a mutelist, overriding check metadata and config thresholds, and writing custom checks. Use whenever a task mentions prowler, cloud security posture (CSPM), CIS benchmark scans of a cloud account or GitHub organization, compliance evidence from a live cloud environment, or Security Hub findings from Prowler.
argument-hint: "[what to do, e.g. 'run CIS 3.0 on the audit profile and give me the failed controls']"
allowed-tools: Bash(bash ${CLAUDE_SKILL_DIR}/scripts/prowler-env.sh*), Bash(prowler --help*), Bash(prowler -h*), Bash(prowler * --help*), Bash(prowler * -h), Bash(prowler * --list-*), Bash(prowler * -l)
---

# prowler

Written against **Prowler 5.54.0** (Python, `pip install prowler`) with Trivy 0.77.0 for `iac`. Tested live with the `github`, `iac` and `aws` providers. The AWS run was one account, one region, and the iam, s3 and cloudtrail services, with a read-only SSO auditor role. Other providers come from `--help`, the docs and the source; they are marked *docs* where that matters.

If the user typed `/prowler:prowler <request>`, treat `$ARGUMENTS` as the task.

## 1. Check the environment first

```bash
bash ${CLAUDE_SKILL_DIR}/scripts/prowler-env.sh [dir]
```

It reports:
- the binary, version and package directory (custom checks are copied into the package);
- whether Trivy is present (needed by `iac` and `image`);
- `LOG_LEVEL`, which overrides `--log-level`;
- which providers have credentials, by name only;
- mutelist, config, metadata and checks files in the tree, with the mistakes that make prowler ignore them silently;
- custom-check folders that won't load;
- `.trivyignore` placement and earlier output in the tree.

If `prowler` is missing, don't install it yourself. Point the user to `pipx install prowler` (Python 3.10–3.13), `brew install prowler` or the `prowlercloud/prowler` image.

**A scan calls the provider's APIs with the user's credentials, and those calls show up in the audit logs (CloudTrail and the like).** Before the first live scan, confirm the account, profile or organization and the scope. Use read-only credentials (AWS: `SecurityAudit` + `ViewOnlyAccess`, *docs*). Never pass `--fixer`, `--security-hub`, `--push-to-cloud`, `--slack`, `-B`, `--scan-secrets-validate` or `--shodan` unless the user asked for that specific action. They change resources, upload findings or exercise found secrets.

## 2. Core loop

```bash
prowler <provider> --list-checks [--compliance F | --service S | --severity high]   # offline, no credentials
prowler <provider> --list-compliance                                  # frameworks for this provider
prowler <provider> --list-compliance-requirements cis_3.0_aws          # requirement -> checks
prowler aws -p audit --region eu-west-1 --compliance cis_3.0_aws -o out/ -F acct-cis --log-level ERROR --log-file out/acct-cis.log.json
prowler github --repository owner/repo -o out/ -F gh                  # token in GITHUB_PERSONAL_ACCESS_TOKEN
prowler iac --scan-path infra -o out/ -F iac                           # Trivy misconfig+secret, no credentials
prowler <provider> ... -w mutelist.yaml                               # mute accepted risks (not for iac)
```

Read `${CLAUDE_SKILL_DIR}/references/providers.md` before authenticating any provider other than `iac`.

## 3. Rules that prevent most failures (observed with 5.54.0 unless marked *docs*)

1. **Exit codes.** 0 means no unmuted FAIL. 3 means at least one unmuted FAIL; if every FAIL is muted, the run exits 0. 1 means a setup failure: bad or expired credentials (`TokenRetrievalError` for an expired SSO session), a missing profile, an unknown `--check`/`--service`/`--category`, a scan-path that doesn't exist (`iac`). 2 means an argparse error or a disallowed output format. `-z` turns 3 into 0. CI must treat **1 and 2 as errors, and 3 as findings**: `rc=$?; [ $rc -eq 0 ] || [ $rc -eq 3 ]`.
2. **"Ran nothing" exits 0.** `--compliance` with a framework for **another provider** (`prowler github --compliance cis_3.0_aws`) runs zero checks and prints "There are no findings". The same happens with a GitHub `--repository` that doesn't exist or that the token can't see, a `--severity` level that no check of the provider has, and an empty `iac` directory. After every scoped run, confirm the OCSF file exists and has findings for the expected check IDs. Take framework names from `--list-compliance` for the same provider; the suffix is the provider (`_aws`, `_github`) except for cross-provider frameworks such as `cis_controls_8.1` and `csa_ccm_4.0`.
3. **Errors are hidden by default.** The default `--log-level` is CRITICAL, so these are all silent: access-denied on a service (its checks simply produce no findings, *docs*), a malformed or missing mutelist (**nothing gets muted**), and a config file that doesn't parse (**all defaults are used**). For evidence runs, add `--log-level ERROR --log-file out/<name>.log.json`, then read the log. Run `mkdir -p out` first: `-o` creates its directory, but a `--log-file` in a missing directory crashes with a traceback (exit 1). `LOG_LEVEL` in the environment overrides the flag.
4. **`iac` ignores most selection flags.** `--check`, `--severity`, `--excluded-check`, `--compliance` and `-w` are accepted but **have no effect** (same 180 findings each time). What does work:
   - `--status`, `--scanners {misconfig,secret,vuln,license}` and `--exclude-path` (passed to Trivy as `--skip-dirs`);
   - Trivy's own environment variables, such as `TRIVY_SEVERITY=CRITICAL,HIGH`;
   - a `.trivyignore` **in the working directory**. One next to `--scan-path` is not read, and ignored findings vanish instead of showing as muted.
   Check IDs are Trivy's (`KSV-0001`, `AWS-0086`, `aws-access-key-id`), not prowler's. For deep IaC policy work, the checkov or conftest skill fits better.
5. **Outputs.** The default formats are `csv`, `json-ocsf` and `html`, written to **`./output` under the working directory** (`--help` wrongly says "the folder where Prowler is stored"), as `prowler-output-<account>-<timestamp>.<ext>`. Always pass `-o DIR -F NAME` to get predictable paths, and keep DIR outside a tree you will scan.
   - `-M` replaces the default set.
   - `json-asff` is AWS only, and `sarif` is `iac` only (failed, unmuted findings only). Any other provider exits 2 on them.
   - CSV is **semicolon**-delimited.
   - Compliance CSVs go to `DIR/compliance/NAME_<framework>.csv`. An unfiltered run writes one per framework, and `--compliance F` writes only F's. **A run filtered with `--service`, `--check`, `--severity` or `--category` writes none** (the folder is left empty).
   Read `references/outputs-and-evidence.md` before parsing results.
6. **OCSF facts.** The file is a JSON array.
   - Check ID: `.metadata.event_code`. Pass or fail: `.status_code` (PASS/FAIL/MANUAL).
   - Mute state: `.status` (`"New"`, or `"Suppressed"` when muted). A muted FAIL keeps `status_code: "FAIL"`.
   - Severity: `.severity`. Resource: `.resources[0].uid`. Framework mapping: `.unmapped.compliance` (`{"CIS-1.2.0": ["1.1.8"]}`).
   Count unmuted failures with `select(.status_code=="FAIL" and .status!="Suppressed")`.
7. **`--compliance` narrows the checks** to the ones mapped to that framework: 17 of 20 on GitHub for `cis_1.2.0_github`. It writes only that framework's compliance CSV. Requirements without checks show as `MANUAL`. Requirements whose checks found nothing to evaluate are **missing from the CSV**: for example, org-level checks on a personal GitHub account, or a service not in use. Diff against `--list-compliance-requirements`, and report both groups as not assessed, never as passed.
8. **Mutelist** (`-w`, every provider except `iac`). On AWS, a run without `-w` loads the packaged Control Tower mutelist (`config/aws_mutelist.yaml`, named in the run header). A custom `-w` **replaces** it, so copy its entries into yours if those resources should stay muted. It needs `Mutelist: Accounts: <account|*>: Checks: <check|regex|*>:` with **both `Regions` and `Resources` lists** under each check. A missing key or a misspelled `Accounts` makes the whole file invalid: nothing is muted, and the only signal is an ERROR log line. "Account" is the AWS account ID, Azure subscription, GCP project, Kubernetes cluster, or GitHub user/org name. "Resources" are regexes on the resource name or ID. Use `Exceptions` to exclude resources from a mute. Always add `Description:` with the exception ID and approver. A muted finding stays in every output with `MUTED=True`; **keep muted findings in audit evidence**.
9. **Config thresholds** (`--config-file`). The file needs a provider-namespaced YAML (`github: {inactive_not_archived_days_threshold: 90}`), and keys missing from it use built-in defaults. Prowler drops these to the default without telling you (visible only at `--log-level WARNING`): **out-of-range values** (`0` for a threshold whose minimum is 30), a file that doesn't parse, and a file that doesn't exist. **Unknown keys are ignored.** Confirm the new value appears in `status_detail`.
10. **Custom checks** (`-x DIR`). Each check is `DIR/<service>_<name>/{<service>_<name>.py, <service>_<name>.metadata.json}`, with the check class named like the folder. The name must start with an existing service (`repository_`, `s3_`), or the run exits 1 with "Invalid check(s)". `-x` **adds** the checks to the normal run; use `-x DIR -c <id>` to run only them. They honour `--severity`, and `__init__.py` isn't required. Prowler copies them into its installed package for the run, so the package must be writable. They are executed Python: load only trusted folders. To change a built-in check's severity or title (for example to a control ID), use `--custom-checks-metadata-file` instead.
11. **Selection.** An unknown `--check`, `--service` or `--category` name exits 1, which is good; a valid filter that matches nothing exits 0 (rule 2). `--severity` works on prowler's own severities (critical/high/medium/low/informational), unlike checkov without a key. `--status FAIL` drops PASS from **all outputs**, so don't use it for evidence; filter afterwards instead. `--checks-file` takes `{"<provider>": ["check", ...]}`. Get one from `--list-checks-json`. **Pick only one of `--check`, `--checks-file`, `--service`, `--compliance`, `--category` and `--resource-group`**: they're mutually exclusive, and combining them exits 2 (`argument --compliance: not allowed with argument --service`). `--severity` and the `--excluded-*` flags combine with any of them.
12. **AWS specifics** (*docs* unless marked observed):
   - Observed: an SSO read-only auditor role ran 87 iam/s3/cloudtrail checks in one region in about 30 s with no ERROR log lines. Global services (IAM, the S3 account-level block) are reported under the scanned region.
   - The scan covers all enabled regions unless you pass `--region`/`-f`.
   - Unused services are skipped unless `--scan-unused-services`.
   - `-R ROLE_ARN` assumes a role, with `-I` for an external ID.
   - `-O` adds Organizations metadata.
   - `--resource-tag`/`--resource-arn` limit resources.
   A full account scan takes a long time; scope it with `--service` or `--compliance` when iterating.
13. **Network and side effects.** `prowler -v` contacts GitHub to check for updates. The closing banner advertises Prowler Cloud, but **nothing is uploaded** without `--push-to-cloud`. `iac --scan-repository-url` clones a repository (token via `--personal-access-token` or `GITHUB_PERSONAL_ACCESS_TOKEN`).

## 4. Reference files

- `${CLAUDE_SKILL_DIR}/references/commands.md`: every common flag in 5.54.0 by task, plus per-provider flag groups, exit codes and logging.
- `${CLAUDE_SKILL_DIR}/references/providers.md`: authentication and scoping for AWS, Azure, GCP, Kubernetes, M365, GitHub, Google Workspace, Okta, IaC and image, with the errors seen when credentials are wrong.
- `${CLAUDE_SKILL_DIR}/references/outputs-and-evidence.md`: output files and fields, OCSF/CSV/compliance-CSV parsing with jq, CI gating, evidence packages, mutelist syntax with examples, config file, custom metadata, custom checks.

## 5. Reporting back

Report:
- the exact command, provider identity (account, org or path), regions and scope, and the exit code;
- totals of PASS, FAIL (unmuted), muted and MANUAL, and FAILs by severity;
- failed checks grouped by check ID with their resources;
- per-framework compliance status when a framework was requested, naming the requirements that have no automated checks;
- every mute with its reason;
- anything that makes the result incomplete: ERROR lines in the log (access denied, failed services), filters that `iac` ignores, a framework for another provider, config values dropped to defaults, regions not scanned.

Map findings to controls only through prowler's compliance mappings (`.unmapped.compliance`, compliance CSVs) or a mapping the user supplies; never invent control IDs.
