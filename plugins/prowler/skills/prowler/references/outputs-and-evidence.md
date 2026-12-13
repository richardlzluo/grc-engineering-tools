# Outputs, evidence, mutelist, config and custom checks (Prowler 5.54.0)

Everything here was **observed** with the `github` and `iac` providers unless marked *docs*.

## Files a run writes

With `-o out -F NAME` and the default formats:

```
out/NAME.ocsf.json                       # JSON array of OCSF 1.5.0 "Detection Finding" objects
out/NAME.csv                             # semicolon-delimited, one row per finding
out/NAME.html                            # human report
out/compliance/NAME_<framework>.csv      # unfiltered run: every framework; --compliance F: only F; --service/--check/--severity/--category: NONE
out/compliance/NAME_<framework>.ocsf.json  # only for cross-provider frameworks such as cis_controls_8.1 (class "ComplianceFinding")
```

Notes:
- `-M json-asff` (AWS) writes `NAME.asff.json`, a JSON array of Security Hub findings that is not sent anywhere unless you pass `-S` (**observed**). `-M sarif` (`iac`) writes `NAME.sarif` with only failed, unmuted results, one SARIF rule per check.
- **Without `-o`, output goes to `./output`** in the working directory, named `prowler-output-<account>-<timestamp>`. Pass `-o` and `-F` every time.
- `--status FAIL` removes PASS from **every** file, compliance CSVs included. Don't use it for evidence.
- `iac` writes an empty `compliance/` folder, because Trivy findings carry no framework mappings.

## OCSF fields worth knowing

| Path | Meaning |
|---|---|
| `.metadata.event_code` | Check ID (`repository_has_codeowners_file`, `KSV-0001`) |
| `.status_code` | `PASS`, `FAIL` or `MANUAL`. A muted finding keeps its real value. |
| `.status` | `New`, or `Suppressed` when muted |
| `.severity` / `.severity_id` | `Critical/High/Medium/Low/Informational` / 5…1 |
| `.status_detail` (= `.message`) | Human-readable result naming the resource |
| `.finding_info.uid` | Stable finding ID; use it to diff runs |
| `.finding_info.title`, `.finding_info.desc`, `.risk_details`, `.remediation.desc` | Check text |
| `.resources[0].uid`, `.resources[0].name`, `.resources[0].region`, `.resources[0].group.name` | Resource and service |
| `.cloud.account.uid`, `.cloud.account.name`, `.cloud.provider` | What was scanned |
| `.unmapped.compliance` | `{"CIS-1.2.0": ["1.1.8"], "CIS-1.0": ["1.1.8"]}`: framework → requirement IDs |
| `.unmapped.categories`, `.unmapped.notes`, `.unmapped.scan_id` | Extra metadata |
| `.time_dt` | Finding time |

## jq recipes (run against real output)

```bash
O=out/NAME.ocsf.json
# Headline numbers
jq '{total: length,
     pass: map(select(.status_code=="PASS")) | length,
     fail_unmuted: map(select(.status_code=="FAIL" and .status!="Suppressed")) | length,
     muted: map(select(.status=="Suppressed")) | length,
     manual: map(select(.status_code=="MANUAL")) | length,
     fail_by_severity: (map(select(.status_code=="FAIL" and .status!="Suppressed")) | group_by(.severity) | map({(.[0].severity): length}) | add)}' "$O"
# Unmuted failures grouped by check, with resources
jq -r 'map(select(.status_code=="FAIL" and .status!="Suppressed")) | group_by(.metadata.event_code)[]
       | "\(.[0].severity)\t\(.[0].metadata.event_code)\t\(map(.resources[0].name)|join(","))"' "$O"
# Muted findings (keep these in the evidence pack)
jq -r '.[]|select(.status=="Suppressed")|"\(.metadata.event_code)\t\(.resources[0].name)\t\(.status_detail)"' "$O"
# Failed checks mapped to one framework's requirements (the key is the framework label, e.g. "CIS-1.2.0", "CIS-3.0")
jq -r '.[]|select(.status_code=="FAIL")|"\(.metadata.event_code)\t\(.unmapped.compliance["CIS-1.2.0"] // [] | join(","))"' "$O"
# A gate that fails only on unmuted critical/high
jq -e 'map(select(.status_code=="FAIL" and .status!="Suppressed" and (.severity=="Critical" or .severity=="High"))) | length == 0' "$O"
```

The keys in `.unmapped.compliance` are framework labels (`CIS-1.2.0`), not the `--compliance` names (`cis_1.2.0_github`). List them with `jq '[.[].unmapped.compliance|keys[]]|unique' "$O"`.

## Compliance CSV (per framework)

- Semicolon-delimited.
- Columns include `PROVIDER, DESCRIPTION, ACCOUNT_ID, ASSESSMENTDATE, REQUIREMENTS_ID, REQUIREMENTS_DESCRIPTION, REQUIREMENTS_ATTRIBUTES_SECTION, REQUIREMENTS_ATTRIBUTES_PROFILE, REQUIREMENTS_ATTRIBUTES_ASSESSMENTSTATUS (Automated/Manual), STATUS, STATUSEXTENDED, RESOURCEID, RESOURCENAME, CHECKID, MUTED, FRAMEWORK, NAME`. The attribute columns differ per framework.
- **Requirements that no check covers appear with `STATUS=MANUAL`**: 98 rows in the test run.
- **Requirements whose checks produced no findings are left out**. In the test, the 6 organization-level CIS GitHub requirements had no findings because the target was a personal account, so the CSV had 114 of the framework's 120 requirements. Compare against `--list-compliance-requirements F` to find them, and report them as not assessed.
- One row per requirement × check × resource.

Roll up per requirement (FAIL wins, then MANUAL, then PASS; muted shown separately):

```bash
python3 - out/compliance/NAME_cis_1.2.0_github.csv <<'EOF'
import csv, sys, collections
rows = list(csv.DictReader(open(sys.argv[1], newline=""), delimiter=";"))
req = collections.defaultdict(set)
for r in rows:
    req[r["REQUIREMENTS_ID"]].add("MUTED" if r["MUTED"] == "True" else r["STATUS"])
for k, v in req.items():
    print(k, "FAIL" if "FAIL" in v else "MANUAL" if "MANUAL" in v else "PASS" if v == {"PASS"} else "/".join(sorted(v)))
EOF
```

Report MANUAL requirements as "not assessed by prowler", never as compliant.

## Findings CSV

- Semicolon-delimited, header row included.
- Key columns: `ACCOUNT_UID, FINDING_UID, PROVIDER, CHECK_ID, CHECK_TITLE, STATUS, STATUS_EXTENDED, MUTED, SERVICE_NAME, SEVERITY (lowercase), RESOURCE_UID, RESOURCE_NAME, REGION, DESCRIPTION, RISK, REMEDIATION_*, COMPLIANCE, CATEGORIES, PROWLER_VERSION`.
- Read it with a real CSV parser (`delimiter=";"`): fields contain newlines and code blocks.

## Evidence package for an audit

1. The command line, the prowler version (`prowler -v` contacts GitHub; the package version from the env probe works offline), the identity printed at the start, the regions, scope and date.
2. The OCSF file (complete and machine-readable), the HTML (for people), and the compliance CSVs for each requested framework.
3. The JSON log from `--log-level ERROR --log-file …`. An empty log is part of the proof that nothing failed silently.
4. The mutelist used, with a `Description` (exception ID, approver, expiry) for each entry.
5. Any `--config-file` and `--custom-checks-metadata-file` used.

Don't filter with `--status`, and don't narrow the scope unless the scope is stated. Keep muted findings.

## Mutelist

```yaml
Mutelist:
  Accounts:
    "123456789012":                    # AWS account ID | Azure subscription | GCP project | k8s cluster | GitHub user/org | "*"
      Checks:
        "s3_bucket_public_access":      # exact check ID, regex, "service_*", or "*"
          Regions:
            - "eu-west-1"               # region | Azure location | GCP zone | k8s namespace | "*"
          Resources:
            - "public-website-.*"       # regexes / keywords on resource name or ID
          Tags:                         # optional; entries are ANDed, "a=1|a=2" ORs within an entry (*docs*)
            - "Exposure=public"
          Exceptions:                   # optional; carve resources back out of the mute
            Resources:
              - "public-website-admin"
          Description: "EXC-042 static marketing site; approved J. Doe 2026-11-02; expires 2027-05-01"
    "*":
      Checks:
        "iam_*":
          Regions: ["*"]
          Resources: ["break-glass-.*"]
          Description: "EXC-007 break-glass users"
```

Observed behaviour:
- **Every check entry needs both `Regions` and `Resources`.** If one is missing, or the top-level key is misspelled (`Account:`), the whole file fails schema validation. The run then **mutes nothing** and logs only `ERROR … Mutelist YAML is malformed - 'Resources' is a required property`, which is hidden at the default log level. A missing mutelist file is handled the same way.
- `Resources: ["grc-engineering-tools"]` matched a GitHub repository by name; `Exceptions.Resources` un-muted it again.
- A muted FAIL still appears in every output: OCSF `status: "Suppressed"`, CSV `MUTED=True`, and the summary "Muted" column.
- If every FAIL is muted, the exit code is 0. One unmuted FAIL gives exit 3.
- `iac` ignores `-w`; use `.trivyignore` instead. It must be in the working directory, and matching findings are dropped rather than muted.

Limitations (*docs*): separate blocks can't be ORed (a repeated YAML key overwrites the earlier one), and regions can't be negated. AWS also accepts `-w s3://bucket/key.yaml`, a DynamoDB table ARN or a Lambda ARN. **Observed**: without `-w`, AWS runs load the packaged Control Tower mutelist (`<package>/config/aws_mutelist.yaml`), and the run header names it. Giving `-w` **replaces** it.

AWS run with a custom mutelist (**observed**):
- `"s3_bucket_*"` (a pattern in the check name) with `Resources: [".*"]` muted every S3 bucket check.
- `Exceptions.Resources` that matched nothing changed nothing.
- The result was 44 muted and 19 unmuted failures, and the run still exited 3.

## Config file (`--config-file`)

```yaml
aws:
  max_unused_access_keys_days: 45
  max_console_access_days: 45
  max_security_group_rules: 50
github:
  inactive_not_archived_days_threshold: 90
```

- Top-level keys are provider names. A flat file with no provider keys is still accepted for AWS only. The packaged defaults live in `<package>/config/config.yaml`; copy the sections you need from there.
- Keys missing from your file use the built-in default in each check, so a partial file is fine.
- Values are validated. An out-of-range value is **dropped to the default**: `inactive_not_archived_days_threshold: 0` was rejected because the minimum is 30, and the check reported "180 days". **Unknown keys are kept but used by nothing.** A file that doesn't parse, or doesn't exist, gives all defaults. These problems show only at `--log-level WARNING` (out of range) or `ERROR` (parse, missing).
- Confirm the value took effect: thresholds are echoed in `status_detail`.

## Custom check metadata (`--custom-checks-metadata-file`)

```yaml
CustomChecksMetadata:
  github:
    Checks:
      repository_branch_delete_on_merge_enabled:
        Severity: critical
        CheckTitle: "ACME-CC-7 Delete branches on merge"
```

**Observed**: the new severity and title appear in OCSF and CSV, and `--severity critical` selects the check. Overridable fields: `Severity`, `CheckTitle`, `Risk`, `RelatedUrl`, `Remediation.{Code.{CLI,NativeIaC,Other,Terraform},Recommendation.{Text,Url}}`; the docs' example also sets `Description`. Use this to align severities with the organization's risk rating, or to put an internal control ID in the title.

## Custom checks (`-x DIR`)

Layout (observed working; `__init__.py` is optional but conventional):

```
DIR/
  repository_acme_is_private/
    __init__.py
    repository_acme_is_private.py            # class repository_acme_is_private(Check)
    repository_acme_is_private.metadata.json # Provider, CheckID (= folder name), ServiceName, Severity, ...
```

```python
from typing import List
from prowler.lib.check.models import Check, CheckReportGithub
from prowler.providers.github.services.repository.repository_client import repository_client

class repository_acme_is_private(Check):
    """ACME-SC-4: repositories must be private."""
    def execute(self) -> List[CheckReportGithub]:
        findings = []
        for repo in repository_client.repositories.values():
            report = CheckReportGithub(metadata=self.metadata(), resource=repo)
            report.status = "PASS" if repo.private else "FAIL"
            report.status_extended = f"Repository {repo.name} is {'private' if repo.private else 'public'}."
            findings.append(report)
        return findings
```

- Start the metadata from a built-in check of the same service: `<package>/providers/<provider>/services/<service>/<check>/<check>.metadata.json`. Keep every key, and set `CheckID`, `CheckTitle`, `Severity`, `Description`, `Risk`, `Remediation` and `Notes` (for example "Maps to ACME-SC-4").
- The folder name's first `_` segment must be an existing service of that provider. A wrong one fails with `Invalid check(s) specified` (exit 1).
- Each provider has its own report class (`CheckReportAWS`, `CheckReportAzure`, `CheckReportGCP`, `CheckReportKubernetes`, `CheckReportGithub`, `CheckReportM365`, …), and each service has its own client (`<service>_client`). Read a built-in check of the same service for the right imports and resource attributes.
- `-x DIR` runs all the normal checks plus the custom ones. `-x DIR -c <id>` runs only that one. The custom check also honours `--severity`.
- Prowler copies the folders into its installed package and deletes them at the end of the run. A read-only install can't load them, and an interrupted run may leave them behind: look under `<package>/providers/<provider>/services/<service>/`.
- Custom checks don't appear in any compliance framework. To report them against controls, put the control in `CheckTitle` or `Notes` and map them yourself.
