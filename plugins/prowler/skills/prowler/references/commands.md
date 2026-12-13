# Prowler 5.54.0 command reference

Taken from `prowler --help` and `prowler <provider> --help` for Prowler 5.54.0. Notes marked **observed** come from runs against 5.54.0 (`github` and `iac` providers); *docs* means docs.prowler.com or the source, not re-tested.

Shape: `prowler <provider> [options]`. Every option is per provider, with no global flags except `-v` and `-h`. Providers: `aws azure gcp kubernetes m365 github googleworkspace okta iac image llm nhn mongodbatlas oraclecloud alibabacloud cloudflare openstack scaleway stackit vercel linode huaweicloud e2enetworks`, plus the `dashboard` component (a local web UI over earlier output). Run `prowler <provider> -h` for the exact flags of a provider you're using; the `--compliance` choices in it list every framework of every provider.

## Exit codes (observed, from `__main__.py`)

| Code | Meaning |
|---|---|
| 0 | Run finished and no FAIL is left unmuted. Also returned when **nothing was scanned**: a framework for another provider, a GitHub repository that doesn't exist, a severity no check has, an empty IaC folder, or every FAIL muted. Also returned by `--list-*`, `--quick-inventory` and `--fixer`. |
| 1 | Setup error, logged at CRITICAL: invalid or expired credentials, a missing profile, an unknown check/service/category, a missing iac scan path (`IacScanError`), Trivy failing, `--slack` without its variables, a broken custom-checks folder. |
| 2 | argparse error: a bad choice or a format the provider doesn't support (`json-asff output format is only available for the aws provider`, `sarif output format is only available for the iac provider`). |
| 3 | At least one FAIL that isn't muted. `-z/--ignore-exit-code-3` turns it into 0. |

CI pattern:

```bash
prowler aws -p audit --compliance cis_3.0_aws -o out -F cis --log-level ERROR --log-file out/cis.log.json
rc=$?
case $rc in
  0) echo "no unmuted failures" ;;
  3) echo "unmuted failures; see out/cis.ocsf.json" ;;   # gate here if findings should fail the build
  *) echo "prowler did not run correctly (rc=$rc)"; exit $rc ;;
esac
test -s out/cis.ocsf.json && [ "$(jq length out/cis.ocsf.json)" -gt 0 ] || { echo "no findings: check scope"; exit 1; }
```

## Choosing checks (all check-based providers; `iac` ignores these, see the end)

| Flag | Meaning |
|---|---|
| `-c, --check, --checks ID …` | Run only these checks (space-separated). **Observed**: an unknown name exits 1 with `Invalid check(s) specified`. |
| `-C, --checks-file FILE` | JSON `{"<provider>": ["check_id", …]}`. Generate one with `--list-checks-json`. |
| `-s, --service, --services S …` | Run only these services (`s3 iam`, `repository`). An unknown service exits 1. |
| `--severity, --severities L …` | `critical high medium low informational`. Uses each check's metadata severity, which can be overridden with `--custom-checks-metadata-file`. A level with no checks exits 0 with "no findings". |
| `--compliance F …` | Run only the checks mapped to these frameworks, and write their compliance CSVs. Names are `<framework>_<version>_<provider>` (`cis_3.0_aws`, `cis_1.2.0_github`), except cross-provider ones (`cis_controls_8.1`, `csa_ccm_4.0`, `cmmc_2.0`, `dora_2022_2554`, `cyber_essentials_3.3`, `fedramp_20x_ksi_2026`, `fedramp_20x_frr_class_c_2026`). **Observed**: another provider's framework is accepted and **runs nothing** (exit 0). |
| `--category, --categories C …` | For example `encryption logging internet-exposed identity-access secrets software-supply-chain threat-detection`. An unknown category exits 1. |
| `--resource-group G …` | Check resource groups (see `--list-resource-groups`). |
| `-x, --checks-folder DIR` | Load custom checks (see outputs-and-evidence.md). They are added to the run unless another selector is given; with `-c` only the named checks run. AWS also accepts `s3://bucket/prefix/`. |
| `-e, --excluded-check, --excluded-checks ID …` | Remove checks. |
| `--excluded-checks-file FILE` | Same JSON shape as `--checks-file`. |
| `--excluded-service S …` | Remove services. |

**Observed**: `--check`, `--checks-file`, `--service`, `--compliance`, `--category` and `--resource-group` are one argparse mutually exclusive group, so only one can be given; combining two exits 2. `--severity` (and the exclusions) narrow any of them (`--service s3 --severity high`).

## Listing (offline, no credentials needed)

| Flag | Output |
|---|---|
| `-l, --list-checks` | `[check_id] title - service [severity]`, with a count. Accepts the selectors above (for example `--list-checks --compliance cis_3.0_aws` gives 69). |
| `--list-checks-json` | `{"aws": [ … ]}`, ready for `--checks-file`. |
| `--list-services` / `--list-categories` / `--list-resource-groups` | Names only. |
| `--list-compliance` | Frameworks for this provider (50 for AWS in 5.54.0). |
| `--list-compliance-requirements F …` | Each requirement ID, its description and its mapped checks. **Observed**: many requirements list no checks (manual controls). |
| `--list-fixer, --list-fixers, --list-remediations` | Checks that `--fixer` can remediate (55 for AWS). |

## Outputs

| Flag | Meaning |
|---|---|
| `-M, --output-formats, --output-modes F …` | `csv json-ocsf html` (the default set; giving `-M` replaces it), `json-asff` (AWS only), `sarif` (`iac` only). |
| `-o, --output-directory DIR` | **Observed**: the default is `./output` under the working directory, despite what `--help` says. Created if missing. |
| `-F, --output-filename NAME` | Base name without extension. The default is `prowler-output-<account>-<YYYYMMDDHHMMSS>`. Compliance files become `DIR/compliance/NAME_<framework>.csv`. |
| `--status S …` | `PASS FAIL MANUAL MUTED`. Filters **what is written** to every output and the summary. |
| `--verbose` | Print each finding as it runs. |
| `--unix-timestamp` | Epoch timestamps instead of ISO 8601. |
| `-b, --no-banner`, `--no-color` | Quieter console output. |
| `--push-to-cloud` | **Uploads** OCSF findings to Prowler Cloud (`PROWLER_CLOUD_API_KEY`; `iac` also needs `--provider-uid`). |

## Logging

| Flag | Meaning |
|---|---|
| `--log-level L` | `DEBUG INFO WARNING ERROR CRITICAL`; the default is **CRITICAL**. ERROR shows service and API errors, a broken mutelist or config, and "There are no checks to execute". WARNING also shows config values that were dropped, and muted resources (*docs*). The `LOG_LEVEL` environment variable overrides the flag. |
| `--log-file FILE` | JSON lines (`timestamp, filename, level, module, message`). **Observed**: the parent directory must already exist, or prowler exits 1 with a `FileNotFoundError` traceback before scanning. |
| `--only-logs` | Print only logs (implies `--no-banner`); no summary tables. |

## Mutelist, config, metadata

| Flag | Meaning |
|---|---|
| `-w, --mutelist-file FILE` | YAML mutelist. AWS also accepts an S3 URI, a DynamoDB table ARN or a Lambda ARN (*docs*). Not applied by `iac`. |
| `--config-file FILE` | Provider-namespaced YAML with check thresholds. The default is the packaged `prowler/config/config.yaml`. |
| `--fixer-config FILE` | Settings for `--fixer`. |
| `--custom-checks-metadata-file FILE` | Override `Severity`, `CheckTitle`, `Risk`, `RelatedUrl` and `Remediation` of built-in checks; the docs' example also sets `Description`. **Observed** with `Severity` and `CheckTitle`: both appear in OCSF, and the new severity drives `--severity` and the summary. |
| `--scan-secrets-validate` | Tries discovered secrets against the provider APIs. **Off by default; leave it off** unless the user asks. |

## Integrations (all send data out; use only on request)

`--slack` (`SLACK_API_TOKEN` plus `SLACK_CHANNEL_NAME` or `SLACK_CHANNEL_ID`), `-N/--shodan KEY` (AWS public IPs), `-S/--security-hub` (AWS; also writes ASFF; `--skip-sh-update`, `--send-sh-only-fails`), `-B/--output-bucket` and `-D/--output-bucket-no-assume` (AWS S3 upload; needs `-M`), `--fixer` (**changes resources**).

## Provider-specific flag groups

**aws**
- Auth: `-p/--profile`, `-R/--role ARN`, `--role-session-name` (default `ProwlerAssessmentSession`), `-T/--session-duration 900–43200`, `-I/--external-id`, `--mfa`.
- Regions: `-f/--region/--filter-region R …`, `--excluded-region R …` (overrides `PROWLER_AWS_DISALLOWED_REGIONS`).
- Organizations: `-O/--organizations-role ARN`.
- Scope: `--resource-tag K=V …`, `--resource-arn ARN …`, `--scan-unused-services`.
- Retries and timeouts: `--aws-retries-max-attempts` (3), `--aws-connect-timeout` (10), `--aws-read-timeout` (60).
- Other: `-i/--quick-inventory`, `-S`, `-B`, `-D`, `--fixer`.

**azure**
- Auth (one is required, else `Azure provider requires at least one authentication method set`): `--az-cli-auth`, `--sp-env-auth`, `--browser-auth` (needs `--tenant-id`), `--managed-identity-auth`.
- Scope: `--subscription-id S …`, `--azure-resource-group RG …`.
- Clouds: `--azure-region`, plus authority, ARM, graph and logs endpoint overrides for sovereign clouds.

**gcp**
- Auth: `--credentials-file FILE` (otherwise ADC or `GOOGLE_APPLICATION_CREDENTIALS`), `--impersonate-service-account SA`.
- Scope: `--organization-id`, `--project-id P …`, `--excluded-project-id P …`, `--list-project-id`.
- Other: `--skip-api-check` (assume every API is enabled), `--gcp-retries-max-attempts`.

**kubernetes**
- `--kubeconfig-file`, `--context`, `--namespace N …`, `--cluster-name`. Default kubeconfig `~/.kube/config`; in-cluster runs use the Job manifests in the prowler repo (*docs*). `K8S_SKIP_TLS_VERIFY` and `HTTPS_PROXY` are honoured.

**m365**
- Auth: `--az-cli-auth`, `--sp-env-auth`, `--browser-auth`, `--certificate-auth` (`--certificate-path`), `--tenant-id`.
- Other: `--init-modules` (installs the PowerShell modules some checks need), `--region {M365Global,M365China,M365USGovernment,M365Custom}`.

**github**
- Auth: `--personal-access-token`, `--oauth-app-token`, `--github-app-id` plus `--github-app-key(-path)`, or the variables `GITHUB_PERSONAL_ACCESS_TOKEN`, `GITHUB_OAUTH_APP_TOKEN`, `GITHUB_APP_ID`, `GITHUB_APP_KEY`.
- Scope: `--repository owner/name …`, `--repo-list-file FILE`, `--organization ORG …`.
- Actions scanning: `--no-github-actions`, `--exclude-workflows GLOB …`.

**googleworkspace**: `GOOGLEWORKSPACE_CREDENTIALS_FILE` or `GOOGLEWORKSPACE_CREDENTIALS_CONTENT`, plus `GOOGLEWORKSPACE_DELEGATED_USER` (*source*).

**okta**: `--okta-org-domain`, `--okta-client-id`, `--okta-scopes …`, with the key in `OKTA_PRIVATE_KEY_FILE` or `OKTA_PRIVATE_KEY`. Rate limits: `--okta-retries-max-attempts`, `--okta-requests-per-second`.

**iac** (wraps `trivy fs --format json --scanners … --include-non-failures`)
- Source: `-P/--scan-path DIR` (default `.`) or `-R/--scan-repository-url URL` (cloned; auth with `--github-username` plus `--personal-access-token`, or `--oauth-app-token`).
- Scan: `--scanners {vuln,misconfig,secret,license} …` (default `misconfig secret`), `--exclude-path P …` (Trivy `--skip-dirs`).
- Other: `--provider-uid` (for `--push-to-cloud`).
- **Observed**: `--check`, `--excluded-check`, `--severity`, `--compliance`, `-w` and `--custom-checks-metadata-file` change nothing. `--status` works.
- Trivy settings come through the `TRIVY_*` environment variables (`TRIVY_SEVERITY=HIGH,CRITICAL` **observed**) and through `.trivyignore` in the **working directory** (**observed**; one in the scan path is ignored).
- Prowler passes Trivy only an allow-listed environment plus `TRIVY_*`, so cloud credentials don't reach it.

**image** (wraps Trivy image scanning; *help only*)
- Images: `-I/--image IMG` (repeatable), `--image-list FILE`.
- Scan: `--scanners {vuln,secret,misconfig,license}` (default `vuln secret misconfig`), `--image-config-scanners`, `--trivy-severity {CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN}`, `--ignore-unfixed`, `--timeout 5m`.
- Registry mode: `--registry URL`, `--image-filter REGEX`, `--tag-filter REGEX`, `--max-images N`, `--registry-insecure`, `--registry-list`. Registry auth goes in `REGISTRY_TOKEN`.

**llm** (beta) runs promptfoo red-team probes against a model; out of scope for GRC posture work.
