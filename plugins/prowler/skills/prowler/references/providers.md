# Providers: authentication and scoping (Prowler 5.54.0)

**Observed** means it was run against 5.54.0; *docs* means docs.prowler.com or the source. Every live provider calls real APIs with the credentials you give it. Confirm the target and scope with the user, use read-only identities, and expect the calls to appear in the target's audit log.

Each scan prints the identity it resolved (account, user, tenant) before it starts. Check it against what the user asked for; with `--only-logs` or `-b`, it is still recorded in the OCSF `cloud.account` fields.

## AWS

Credentials come from the standard boto3 chain: environment variables, `AWS_PROFILE` or `-p`, SSO, instance or container roles.

```bash
aws sso login --sso-session <session>               # SSO profiles: refresh first
prowler aws -p <profile> --region eu-west-1 us-east-1 -o out -F aws-<acct> --log-level ERROR --log-file out/aws.log.json
prowler aws -R arn:aws:iam::<acct>:role/ProwlerScan -I <external-id> -T 3600     # assume a role from the current identity
prowler aws -O arn:aws:iam::<mgmt>:role/OrgRead                                  # add AWS Organizations metadata to findings
```

- **Permissions** (*docs*): the managed policies `SecurityAudit` and `job-function/ViewOnlyAccess`, plus `prowler-additions-policy.json` from the prowler repository for the checks those two miss. Without the extras, the affected checks fail with access errors that appear only at `--log-level ERROR`. A partial result looks complete.
- **Regions.** By default prowler scans every enabled region. Use `--region` to limit the scan and `--excluded-region` to skip regions. The default `aws.mute_non_default_regions: False` config option can mute AccessAnalyzer/GuardDuty/SecurityHub/DRS/Config failures outside the default regions.
- **Unused services** (ACM certificates not in use, idle Athena workgroups, VPCs without ENIs, unattached customer-managed policies) are skipped unless you pass `--scan-unused-services` (*docs*).
- **Scoping a big account**: `--service iam s3 cloudtrail`, `--compliance cis_3.0_aws`, `--resource-tag Env=prod`, `--resource-arn …`.
- **Role chaining** is limited to a one-hour session (*docs*). `-T` only helps when the first hop isn't itself an assumed role.
- **Observed run** (5.54.0): `prowler aws -p <auditor-sso-profile> --region us-east-1 --service iam s3 cloudtrail` with an `AWSReservedSSO_…ReadOnly` role.
  - It ran 87 checks in about 30 s: 146 findings, of which 39 were FAIL. The ERROR log was empty, so the role was enough for these services.
  - The run header names the config file, the mutelist and "Scanning unused services: False". With no `-w`, the mutelist is the packaged Control Tower one.
  - Findings for global services (IAM, the account-level S3 block) carry the scanned region.
- **Errors (observed)**:
  - expired SSO: `TokenRetrievalError … Token has expired and refresh failed`, exit 1;
  - unknown profile: `AWSSetUpSessionError … The config profile (x) could not be found`, exit 1.
- **Security Hub** (`-S`) and **S3 upload** (`-B`) write to the account. Use them only when asked. ASFF output (`-M json-asff`) is written locally without sending anything (**observed**). It is a JSON array of Security Hub findings. `Compliance.RelatedRequirements` lists the framework requirements, for example `"NIST-800-53-Revision-5 au_2_b au_12_a au_12_c"`, and `Compliance.Status` is PASSED or FAILED.

## Azure

```bash
az login && prowler azure --az-cli-auth --subscription-id <sub-id> -o out -F azure
AZURE_CLIENT_ID=… AZURE_CLIENT_SECRET=… AZURE_TENANT_ID=… prowler azure --sp-env-auth
prowler azure --browser-auth --tenant-id <tenant>
prowler azure --managed-identity-auth
```

- Exactly one auth flag is required; otherwise prowler exits with `Azure provider requires at least one authentication method set` (*source*).
- Permissions (*docs*): `Reader` on each subscription, plus the Graph application permissions `AuditLog.Read.All`, `Directory.Read.All` and `Policy.Read.All`. The Graph permissions are optional, but the Entra ID checks need them. Four `app_function_*` checks also need a custom role with `Microsoft.Web/sites/host/listkeys/action` and `Microsoft.Web/sites/config/list/Action`.
- `--azure-resource-group` narrows the scan. Sovereign clouds use `--azure-region` and the endpoint overrides.
- In a mutelist, "Account" is the subscription and "Region" is the location (*docs*).

## GCP

```bash
gcloud auth application-default login && prowler gcp --project-id <p1> <p2>
prowler gcp --credentials-file sa.json --organization-id <org>
prowler gcp --impersonate-service-account scanner@<p>.iam.gserviceaccount.com
```

- Credentials: ADC, `GOOGLE_APPLICATION_CREDENTIALS`, or `--credentials-file`. Set a quota project with `gcloud auth application-default set-quota-project` or `GOOGLE_CLOUD_QUOTA_PROJECT` (*docs*).
- Permissions (*docs*): `roles/viewer` and `roles/serviceusage.serviceUsageConsumer` at the project, folder or org level, plus a custom role with `storage.buckets.getIamPolicy`. `iam.googleapis.com` must be enabled in at least one project. Impersonation needs `roles/iam.serviceAccountTokenCreator`.
- `--skip-api-check` (help: "assume all APIs are active and skip the active API check").
- In a mutelist, "Account" is the project ID and "Region" is the zone (*docs*).

## Kubernetes

```bash
prowler kubernetes --kubeconfig-file ~/.kube/config --context <ctx> --namespace prod payments
```

- The default kubeconfig is `~/.kube/config`. To run inside the cluster, deploy prowler as a Job with the service account, role and binding YAMLs from the prowler repository's `kubernetes/` folder (*docs*).
- Not tested here (no cluster). When control-plane components aren't visible (managed EKS, GKE or AKS), report which CIS sections produced no findings; don't count them as passed.
- In a mutelist, "Account" is the cluster name and "Region" is the namespace (*docs*).

## Microsoft 365

```bash
prowler m365 --az-cli-auth
prowler m365 --sp-env-auth                   # AZURE_CLIENT_ID / AZURE_CLIENT_SECRET / AZURE_TENANT_ID
prowler m365 --certificate-auth --certificate-path cert.pfx --tenant-id <t>
prowler m365 --init-modules ...              # installs the PowerShell modules (Exchange/Teams checks need pwsh)
```

Requirements (*docs*):
- PowerShell 7.4+ with the modules MSAL.PS, ExchangeOnlineManagement ≥ 3.6.0 (Exchange, Defender and Purview checks) and MicrosoftTeams ≥ 6.6.0. `--init-modules` installs them for the current user.
- Browser and Azure CLI auth **skip the PowerShell checks**; certificate auth is recommended.
- App permissions: Graph application permissions (`Directory.Read.All`, `Policy.Read.All`, `AuditLog.Read.All` and more; see the M365 authentication page), `Exchange.ManageAsApp`, and the `Global Reader` role.

Missing pieces make the affected checks error at `--log-level ERROR`, and their findings are absent.

## GitHub (observed)

```bash
GITHUB_PERSONAL_ACCESS_TOKEN="$(gh auth token)" prowler github --repository owner/repo -o out -F gh
prowler github --organization my-org                          # every repo in the org, plus org-level checks
prowler github --repo-list-file repos.txt                     # one owner/repo per line, # comments
prowler github --github-app-id 123 --github-app-key-path app.pem --organization my-org
```

- The token can come from `--personal-access-token`, `--oauth-app-token`, a GitHub App, or the variables `GITHUB_PERSONAL_ACCESS_TOKEN` / `GITHUB_OAUTH_APP_TOKEN` / `GITHUB_APP_ID` / `GITHUB_APP_KEY`. Fine-grained token permissions (*docs*):
  - repository: read access to Administration, Contents, Metadata and Dependabot alerts;
  - organization: read access to Administration and Members.
  - An OAuth app needs the `repo`, `read:org`, `admin:org` and `read:user` scopes.
  - A token missing these yields fewer findings or MANUAL results.
- **Errors (observed)**:
  - no token: `GithubEnvironmentVariableError … No authentication method selected`, exit 1;
  - bad token: `GithubInvalidTokenError … 401 Bad credentials`, exit 1;
  - **a repository that doesn't exist or isn't visible: "There are no findings", exit 0.** Check that the OCSF file has the expected resources.
- Results: a scan of one public personal repository ran 20 checks, all on the `repository` service (branch protection, CODEOWNERS, secret scanning, Dependabot, signed commits, immutable releases, SECURITY.md, inactivity).
  - Compliance frameworks: `cis_1.0_github`, `cis_1.2.0_github` and `cis_controls_8.1`.
  - The resource UID is the numeric repository ID, and the resource name is the repository name.
  - The account is the user or org login, which is also what a mutelist's "Account" matches.
- Actions workflow scanning is on by default; `--no-github-actions` turns it off.
- `--repository` on a **personal** account runs the `organization_*` checks but produces no findings for them. The CIS requirements they cover (1.2.2, 1.2.3, 1.3.4, 1.3.5, 1.3.8, 1.3.9 in 1.2.0) are then missing from the compliance CSV. Scan with `--organization` to assess them.

## Google Workspace, Okta and others (source/help only)

- **googleworkspace** (*docs*): a service account with domain-wide delegation. Pass the credentials in `GOOGLEWORKSPACE_CREDENTIALS_FILE` or `_CONTENT`, and set `GOOGLEWORKSPACE_DELEGATED_USER` to a super admin. The Admin SDK and Cloud Identity APIs must be enabled.
- **okta** (*docs*): an API Services app using private-key JWT; SSWS API tokens are not supported. Needs read-only `okta.*` scopes and the Read-Only Administrator role. Use `--okta-org-domain`, `--okta-client-id` and `--okta-scopes`, with the key in `OKTA_PRIVATE_KEY_FILE` or `OKTA_PRIVATE_KEY`.
- **oraclecloud, alibabacloud, cloudflare, openstack, scaleway, stackit, vercel, linode, huaweicloud, mongodbatlas, nhn, e2enetworks**: read `prowler <provider> -h`. Each has its own auth group, and the common flags in commands.md apply.

## IaC (observed; no credentials)

```bash
prowler iac --scan-path infra -o out -F iac
prowler iac --scan-path . --exclude-path vendor test/fixtures --scanners misconfig secret
TRIVY_SEVERITY=HIGH,CRITICAL prowler iac --scan-path infra -o out -F iac-high
prowler iac --scan-repository-url https://github.com/org/repo --personal-access-token "$TOKEN" --github-username me
```

- Trivy must be on PATH; without it, the provider has 0 checks. The scan covers Terraform, CloudFormation, Kubernetes YAML, Dockerfiles, Helm and more (Trivy's misconfig scanner), plus secrets.
  - The fixture produced 180 findings: 30 FAIL and 150 PASS, because prowler passes `--include-non-failures`.
  - IDs were `KSV-0001…`, `AWS-0086…` and `aws-access-key-id`.
  - The OCSF resource is the file path. The finding UID encodes the line range (`…-k8s/pod.yaml-7:10`).
  - The "region" is always `branch`. The account is `iac`.
- **Observed**: an absolute scan path inside a hidden directory works; unlike checkov, there is no hidden-path trap.
- A missing path exits 1 (`IacScanError … Expecting value`). An empty directory exits 0 with no findings.
- The prowler selectors and `-w` are ignored (SKILL.md rule 4). Only `--status`, `--scanners` and `--exclude-path` take effect, along with Trivy's own configuration (`TRIVY_*` variables, `.trivyignore` in the working directory).
- Secrets: an `AKIA…` access key ID was reported as Critical, while the AWS secret key on the next line (AWS's documented example value) was not. Treat a clean secrets result as weak evidence.

## Image (help only)

```bash
prowler image -I nginx:1.27 -I registry.example.com/app:1.4 --trivy-severity CRITICAL HIGH --ignore-unfixed
prowler image --registry 123456789012.dkr.ecr.eu-west-1.amazonaws.com --image-filter '^prod/' --max-images 50
prowler image --registry myregistry.io --registry-list          # list repositories/tags, scan nothing
```

Trivy pulls the images, so network access is needed. Registry auth goes in `REGISTRY_TOKEN`.
