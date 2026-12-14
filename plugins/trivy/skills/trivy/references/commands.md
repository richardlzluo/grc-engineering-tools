# Trivy 0.77.0 command reference

Taken from `trivy <command> --help` for Trivy 0.77.0. Notes marked **observed** come from runs against 0.77.0. Every flag can also be set as an env var (`--severity` → `TRIVY_SEVERITY`, `--cache-dir` → `TRIVY_CACHE_DIR`) or in `trivy.yaml`. Precedence: flag > env var > config file > default.

## Commands

| Command | Target | Notes |
|---|---|---|
| `config` (`conf`) | IaC directory or file | Misconfigurations only. No `--scanners`, `--show-suppressed`, vulnerability or secret flags. |
| `filesystem` (`fs`) | local directory | Default scanners `vuln,secret`. Add `misconfig` and `license` with `--scanners`. Reads lockfiles and manifests, not installed packages. |
| `rootfs` | unpacked root filesystem | Like `fs`, but reads installed OS packages. Has `--exit-on-eol`. |
| `repository` (`repo`) | local path or remote git URL | `--branch`, `--commit`, `--tag`. A remote URL means a clone (network). |
| `image` | container image | Sources in order: `--image-src docker,containerd,podman,remote`. **Observed**: works without a Docker daemon, pulling from the registry. `--input img.tar` for `docker save` or OCI archives, `--platform os/arch`, `--image-config-scanners misconfig,secret` for the image config. Built-in compliance: `docker-cis-1.6.0`. |
| `sbom` | CycloneDX or SPDX file | Vulnerabilities (and licences) of the listed components. Has `--exit-on-eol`. |
| `kubernetes` (`k8s`) | the current kube context | **EXPERIMENTAL.** Reads cluster resources, pulls and scans their images, and runs a `node-collector` Job in namespace `trivy-temp` unless `--disable-node-collector`. Confirm the context with the user first. Not tested for this skill. |
| `vm` | VM image | **EXPERIMENTAL.** |
| `convert` | a Trivy JSON report | Re-renders it with `-f`, `--severity`, `--compliance`, `--exit-code`, `--exit-on-eol`, `--ignorefile`, `--show-suppressed`. No rescan and no network. **Observed**: `convert --compliance @spec.yaml` and `convert --exit-code 2 --severity HIGH` work on a saved `config` result. |
| `clean` | cache | `--vuln-db`, `--java-db`, `--checks-bundle`, `--scan-cache`, `--vex-repo`, `--all`. |
| `server` / `--server URL` | client/server mode | The server holds the DB. Clients use `--server`, `--token`, `--token-header`. |
| `plugin`, `module`, `vex repo`, `registry login/logout` | extensions and auth | `vex repo` manages VEX Hub repos. `registry login` stores credentials for `image`. |
| `version` | | `trivy version -f json` gives `Version`, `VulnerabilityDB` (`UpdatedAt`, `NextUpdate`, `DownloadedAt`) and `CheckBundle` (`Digest`, `DownloadedAt`). Record it with evidence. |

## Choosing what to scan

| Flag | Meaning |
|---|---|
| `--scanners vuln,misconfig,secret,license` | `fs`, `repo`, `image`, `rootfs`, `vm`. Defaults: `vuln,secret`. With `--compliance` the scanners the spec needs are switched on automatically (**observed**). |
| `--misconfig-scanners LIST` | Default `azure-arm,cloudformation,dockerfile,helm,kubernetes,terraform,terraformplan-json,terraformplan-snapshot,ansible`. Narrowing it drops the rest. |
| `--raw-config-scanners terraform` | Also pass raw (unconverted) Terraform to `terraform-raw` checks. **Observed**: it works without `--misconfig-scanners`, although the docs say both are needed. |
| `--skip-dirs`, `--skip-files` | Globs (`**/testdata/**`). Repeatable. **Observed**: hidden directories are scanned. Unlike checkov, there's no dot-path trap. |
| `--file-patterns type:regex` | Treat other file names as a type, e.g. `dockerfile:.*\.docker$`, `pip:requirements-.*\.txt`. |
| `--tf-vars`, `--tf-exclude-downloaded-modules` | Terraform variable files; ignore findings inside `.terraform/modules`. |
| `--helm-values`, `--helm-set`, `--helm-set-file`, `--helm-set-string`, `--helm-kube-version`, `--helm-api-versions` | Helm rendering. **Observed**: charts are rendered internally, with no `helm` binary. `--helm-set privileged=true` changed `KSV-0017` from pass to fail. |
| `--cf-params` | CloudFormation parameter files. |
| `--ansible-playbook`, `--ansible-inventory`, `--ansible-extra-vars` | Ansible. |
| `--k8s-version` | Check for removed or outdated API versions. |
| `--detection-priority precise|comprehensive` | `comprehensive` reports more vulnerabilities, with more false positives. |
| `--offline-scan` | No API calls for dependency resolution (Maven Central and similar). |
| `--parallel N` | Default 5; 0 means auto. |

## Choosing checks and filtering

| Flag | Meaning |
|---|---|
| `-s, --severity LIST` | Upper case only. **Observed**: `--severity high` exits 1 (`must be one of ["UNKNOWN" …]`). Filters both output and `--exit-code`. |
| `--ignore-unfixed` | Hides vulnerabilities without a fixed version. |
| `--ignore-status LIST` | `unknown, not_affected, affected, fixed, under_investigation, will_not_fix, fix_deferred, end_of_life`. |
| `--ignorefile PATH` | Default `.trivyignore` **in the working directory** (not the scan target). A `.yml`/`.yaml` extension switches to the YAML format. `--ignorefile ""` disables it. |
| `--ignore-policy FILE.rego` | Rego filter evaluated per finding (*docs*: the package must be `trivy`, with a rule named `ignore` that is true for findings to drop). |
| `--vex repo|oci|sbom-ref|FILE` | VEX sources, in priority order. **Observed** with an OpenVEX file: the CVE was removed and shown under `--show-suppressed` as `not_affected` with its justification. |
| `--show-suppressed` | `fs`, `image`, `repo`, `rootfs`, `sbom`, `vm`, `convert`. Not `config`. Lists ignore-file, VEX and Rego suppressions in `ExperimentalModifiedFindings`, **not** inline `trivy:ignore` ones (**observed**). |
| `--include-non-failures` | Also emits passed misconfiguration checks (`Status: PASS`). **Observed**: 46 FAIL and 203 PASS on the test tree. |
| `--config-check PATH` | Custom Rego check files or directories. Repeatable. |
| `--check-namespaces LIST` | Package prefixes to evaluate besides `builtin`. Required for custom checks. |
| `--config-data PATH` | Data documents for custom checks (`data.*`). |
| `--include-deprecated-checks` | Also run deprecated built-ins. |
| `--rego-error-limit N` | Compile errors allowed before the run fails (default 10). Below the limit, broken checks are dropped with an `ERROR` log. |
| `--trace-rego` | Rego trace output. |
| `--secret-config FILE` | Default `trivy-secret.yaml` in the CWD. Custom, allow, enable and disable rules. |
| `--ignored-licenses`, `--license-full`, `--license-confidence-level` | Licence scanning. |

## Output

| Flag | Meaning |
|---|---|
| `-f, --format` | `table` (default), `json`, `template`, `sarif`, `cyclonedx`, `spdx`, `spdx-json`, `github`, `cosign-vuln`. `k8s` allows only `table,json,cyclonedx`. |
| `-o, --output FILE` | File output. Logs still go to stderr. |
| `-t, --template` | Template text, or `@file.tpl`. **Observed**: `-t junit.tpl` without `@` prints the literal text `junit.tpl` with exit 0. |
| `--report all|summary` | Compliance output. **Observed**: `--report all` with `-f table` prints nothing on `config`. Use JSON for the full report. |
| `--compliance ID|@FILE` | Built-in spec ID or `@path`. An unknown ID exits 1. |
| `--table-mode summary,detailed` | Table sections. |
| `--list-all-pkgs` | JSON includes every package, not only the vulnerable ones (default true). |
| `--dependency-tree` | Show how a vulnerable dependency was pulled in. |
| `-q, --quiet` | Hides progress and logs, **including** EOL warnings and custom-check compile errors. |
| `-d, --debug` | Debug logs. Shows which checks loaded and why a custom check was dropped. |

## Gating

| Flag | Meaning |
|---|---|
| `--exit-code N` | Exit N when any finding remains after filtering (vulnerability, misconfig, secret, licence). Default 0. **Observed**: with `--compliance` it still counts every finding of the scan, not only the spec's checks. A spec whose only control passed exited 2 on `config`. |
| `--exit-on-eol N` | `image`, `rootfs`, `sbom`, `vm`, `convert`: exit N when the OS is end-of-life. **Observed**: `alpine:3.15` exit 1 with `--exit-on-eol 1`. |

**Exit codes observed:** 0 = clean, or findings without `--exit-code`. N = findings with `--exit-code N`. 1 = fatal error: missing path, bad flag value, unknown compliance ID, unsupported check ID in a spec. With `--exit-code 1` a finding and an error can't be told apart, so use 2 or higher.

## Databases, cache and network

| Flag | Meaning |
|---|---|
| `--cache-dir` | Default `~/Library/Caches/trivy` (macOS) or `~/.cache/trivy`. Holds `db/`, `java-db/`, `policy/` (checks bundle and compliance specs) and `fanal/`. |
| `--db-repository`, `--java-db-repository` | Defaults: `mirror.gcr.io/aquasec/trivy-db:2` then `ghcr.io/aquasecurity/trivy-db:2`; `trivy-java-db:1`. Point at an internal mirror for air-gapped use. |
| `--checks-bundle-repository` | Default `mirror.gcr.io/aquasec/trivy-checks:2`. |
| `--skip-db-update`, `--skip-java-db-update`, `--skip-check-update`, `--skip-vex-repo-update` | Use what is cached. Needed for reproducible re-runs. |
| `--download-db-only`, `--download-java-db-only` | Warm the cache in CI. |
| `--disable-telemetry`, `--skip-version-check` | Both are needed to stop the call to `check.trivy.dev` (*docs*). |
| `--cacert`, `--insecure` | TLS. |
| `--timeout` | Default 5m. Large images need more. |

**Observed**: the first vulnerability scan downloaded a 148 MiB DB from `mirror.gcr.io`. Misconfiguration scans fetch the checks bundle and fall back to the embedded checks when offline. `fs` scans of Python projects read the **host's** `$VIRTUAL_ENV` for licence detection: a stale `VIRTUAL_ENV` logs a `WARN [pip]` line, which is harmless.

## Config file

`trivy.yaml` (or `--config PATH`) uses the flag names as nested keys: `severity: [HIGH, CRITICAL]`, `exit-code: 2`, `scan: {skip-dirs: [...]}`, `misconfiguration: {scanners: [...]}`, `vulnerability: {ignore-unfixed: true}`. **Observed**: it is read from the **working directory only**, not the scan target, and applied without a log line at `-q`. `--config ""` disables it. `trivy --generate-default-config` writes every default to `trivy-default.yaml`.
