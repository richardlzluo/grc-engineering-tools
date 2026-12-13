# prowler plugin

Teaches Claude Code to use the [Prowler](https://prowler.com/) CLI correctly. Prowler is an open-source security posture and compliance scanner for AWS, Azure, GCP, Kubernetes, Microsoft 365, GitHub and other providers; it also scans IaC and container images through Trivy. This plugin was written against **Prowler 5.54.0**, with Trivy 0.77.0.

## What it adds

One skill, `prowler`. Claude uses it automatically for Prowler and cloud-posture work, or you can invoke it directly:

```
/prowler:prowler run CIS 1.2.0 on our GitHub org and list the failing requirements
```

The skill covers:
- authenticating each provider: AWS profiles, SSO and assumed roles; Azure, GCP and M365 auth modes; kubeconfig; GitHub tokens and apps
- confirming the target before a live scan, and keeping to read-only credentials
- scoping a run by check, service, severity, category, region or resource, or by a compliance framework
- the frameworks available for each provider (CIS, NIST 800-53, SOC 2, ISO 27001, PCI, HIPAA, FedRAMP, ENS and more)
- exit codes: 3 means unmuted failures, while 1 and 2 mean the run didn't happen
- where every output goes: OCSF, semicolon CSV, HTML, ASFF, SARIF, and per-framework compliance CSVs; jq recipes to summarise them
- audit evidence packs that keep muted findings and an error log
- mutelists with recorded reasons and exceptions, config thresholds, check-metadata overrides (severity, control IDs in titles), and custom Python checks

It also flags the cases where Prowler exits 0 or looks complete without scanning what you expect:
- a compliance framework that belongs to another provider;
- a GitHub repository that doesn't exist or that the token can't see;
- the IaC provider ignoring `--check`, `--severity`, `--compliance` and mutelists;
- a malformed mutelist or config file, which is ignored and reported only at `--log-level ERROR`;
- config values dropped to defaults when they're out of range;
- default output landing in `./output` inside the tree you're scanning.

The skill folder contains:
- `skills/prowler/SKILL.md`: the core rules and workflows
- `skills/prowler/references/*.md`: the flag reference, provider authentication, and outputs/evidence/mutelist/custom-check recipes, loaded only when needed
- `skills/prowler/scripts/prowler-env.sh`: a read-only probe. It reports the prowler binary, version and package directory; whether Trivy is present; which providers have credentials (names only); mutelist, config and custom-check files with their mistakes; and stray output. It never calls a cloud API

## Tested against

Live runs used three providers:
- `github`: one repository;
- `iac`: a local Terraform/Kubernetes fixture;
- `aws`: one account, one region, and the iam, s3 and cloudtrail services, with a read-only SSO auditor role. This covered mutelists, ASFF output and credential errors.

Azure, GCP, Kubernetes, M365 and the other providers are documented from `--help`, docs.prowler.com and the source, and are marked as such in the skill.

## Requirements

`prowler` must be on `PATH` or named in `PROWLER_BIN`. This plugin doesn't install it:

```bash
pipx install prowler        # Python 3.10–3.13; or: brew install prowler / docker run prowlercloud/prowler
brew install trivy          # only for `prowler iac` and `prowler image`
```

You also need credentials for the provider you scan. For AWS, use a read-only identity with `SecurityAudit` and `ViewOnlyAccess`.

## Install

```bash
npx grc-engineering-tools install prowler
# or, in Claude Code:
/plugin marketplace add richardlzluo/grc-engineering-tools
/plugin install prowler@grc-engineering-tools
```
