---
name: grc-router
description: Choose the right GRC engineering CLI for a compliance-as-code task, then hand off to that tool's skill. Use it when the task doesn't name a tool, or spans several tools. It chooses between compliance-trestle (OSCAL authoring, SSPs), oscal-cli (OSCAL validation, conversion, profile resolution), c2pcli (OSCAL to Kyverno/OCM policies and back), Lula (automated control evidence as OSCAL assessment results), OPA (Rego on JSON evidence), conftest (Rego on config files), Checkov (built-in IaC scanning), Prowler (live cloud, Kubernetes and GitHub posture against CIS, SOC 2, NIST and other frameworks), Trivy (vulnerabilities and SBOMs for images and dependencies, IaC misconfigurations, and CIS/NSA/PSS or custom control-mapped compliance reports), Kyverno (writing and testing Kubernetes admission policies offline, and JSON policies for Terraform plans) and Lynis (hardening audits of a Linux, macOS or Unix host from the inside). Use whenever a task asks which tool to use, or asks to check infrastructure, a server or host, a container image or a cloud account against a compliance framework, gate CI on compliance, produce audit evidence, or build a pipeline from controls to policies to assessment results.
argument-hint: "[the task, e.g. 'check our terraform against SOC 2 and produce evidence for the auditor']"
allowed-tools: Bash(bash ${CLAUDE_SKILL_DIR}/scripts/grc-env.sh*)
---

# GRC tool router

Written against the tool versions the eleven tool plugins target: trestle 5.2.1 (OSCAL 1.2.1), oscal-cli 3.2.0, c2pcli 2.0.0-rc.1, Lula 1 v0.16.0, OPA 1.21.4, conftest 0.71.1, Checkov 3.4.14, Prowler 5.54.0, Trivy 0.77.0, Kyverno CLI 1.20.0 (1.19.2 for legacy policies) and Lynis 3.1.7.

If the user typed `/grc-router:grc-router <request>`, treat `$ARGUMENTS` as the task.

This skill only chooses. It doesn't teach any tool's flags. **If the task already names a tool, or only one tool fits, skip the router and go straight to that tool.**

## 1. Look before choosing

```bash
bash ${CLAUDE_SKILL_DIR}/scripts/grc-env.sh [dir]
```

It lists which CLIs are on PATH and what's in the tree: OSCAL documents by model and `oscal-version`, a trestle workspace, Terraform (HCL and plan JSON), CloudFormation, Kubernetes, Helm, Kustomize, Dockerfiles, CI files, dependency lockfiles, SBOMs, Rego (and whether it looks like v0), each tool's config, Lula validations and links, and c2p inputs. It also reports whether kubeconfig, cloud or GitHub credentials exist, by name only. It never calls an API. Let what's there decide close calls: an existing `.checkov.yaml` or `policy/*.rego` usually means keep using that tool.

## 2. Route by what the task acts on

| The task works on… | and wants to… | Tool |
|---|---|---|
| OSCAL catalogs, profiles, component definitions, SSPs | author or edit them (markdown cycle), start a workspace, import NIST content, CSV/XLSX to component definition, sign | **trestle** |
| any OSCAL document | validate against schema and constraints, add org rules, get SARIF, convert JSON/XML/YAML, resolve a profile standalone, query with Metapath | **oscal-cli** |
| an OSCAL component definition and Kubernetes | generate Kyverno or OCM policies from controls, turn their reports back into OSCAL assessment results, render posture | **c2pcli** |
| controls that need proof from a cluster, config files or an API | write validations, produce OSCAL assessment results, gate CI on a compliance threshold | **lula** |
| JSON/YAML evidence or decisions | write and unit-test Rego, gate on `opa eval`/`opa exec`, build or sign bundles, run a policy server | **opa** |
| config files on disk (Terraform HCL, Kubernetes YAML, Dockerfiles, TOML, INI, SBOMs…) | apply **your own** deny/warn rules in Rego | **conftest** |
| IaC (Terraform/plan JSON, CloudFormation, Kubernetes, Helm, Kustomize, Dockerfiles, pipelines) and secrets | scan with **built-in** checks (`CKV_…`), add custom YAML/Python checks | **checkov** |
| a live AWS/Azure/GCP account, Kubernetes cluster, M365 tenant or GitHub org | assess posture against CIS, NIST 800-53, SOC 2, ISO 27001, PCI, HIPAA, FedRAMP… | **prowler** |
| container images, dependency lockfiles, SBOMs | find CVEs, generate or scan an SBOM (CycloneDX/SPDX), apply VEX, gate on severity or end-of-life OS | **trivy** |
| IaC or images, against CIS Docker/Kubernetes, NSA or Pod Security Standards, or a **custom spec mapping check IDs to your controls** | a compliance report per control | **trivy** |
| Kubernetes manifests (or JSON payloads such as Terraform plans) and **Kyverno policies** | write, unit-test or run Kyverno ValidatingPolicies/ClusterPolicies offline, exceptions with compensating controls, a CI gate that becomes cluster admission later | **kyverno** |
| a Linux, macOS or Unix **host** (server, VM, build agent, workstation) | audit its OS hardening from the inside (SSH, PAM, auth, file permissions, kernel/sysctl, logging, firewall), get a hardening index, record host evidence | **lynis** |

## 3. Close calls

- **checkov vs conftest.** Checkov ships the checks; conftest runs only the rules you write. Want "is this Terraform secure / CIS-like"? Use checkov. Want an org rule checkov doesn't have ("every bucket has a `data-class` tag")? Use conftest, or a checkov custom YAML check if checkov is already in the pipeline. Running both in one CI job is normal.
- **conftest vs opa.** Both run Rego v1. conftest parses files for you (HCL, Dockerfile, INI…) and has deny/warn/exception conventions. opa is for evidence that is already JSON (API exports, scan results), for coverage thresholds, bundles and a policy server.
- **prowler vs checkov.** Prowler checks what is deployed; checkov checks the code before it deploys. `prowler iac` (via Trivy) ignores `--check`, `--severity`, `--compliance` and mutelists, so use checkov for IaC unless the user wants Prowler output specifically.
- **checkov vs trivy (IaC).** Both ship built-in IaC checks. Choose checkov when the repo already uses it or needs its CI/pipeline frameworks. Choose trivy when the same job also scans images or dependencies, or when the user wants findings grouped by control: `trivy --compliance @spec.yaml` maps check IDs to controls without an API key, which checkov can't do. Trivy's IDs (`AWS-0080`, `KSV-0017`, `DS-0002`) are the same ones `prowler iac` reports.
- **trivy vs prowler.** Trivy's AWS CIS specs need live data it no longer collects, so they pass everything on Terraform. Use prowler for a live account, and trivy for code, images and SBOMs.
- **kyverno vs conftest.** Both run your own rules on manifests. Use kyverno when the same policy will be enforced in a cluster running Kyverno (or c2pcli generates for it), or when exceptions need compensating controls; use conftest for Rego and for non-Kubernetes formats. Kyverno 1.20 runs only CEL policies (`policies.kyverno.io`); legacy `ClusterPolicy` needs a 1.19 CLI.
- **lynis vs the rest.** Lynis is the only tool here that audits a running host's own OS configuration, and it must run *on* that host. Prowler checks the cloud control plane around the VM, not the OS inside it. Trivy and checkov check images and IaC before they run. `lynis audit dockerfile` is shallow, so route Dockerfiles to trivy, checkov or conftest. Open-source Lynis maps nothing to frameworks, so results per control need a test-ID → control mapping that the user supplies.
- **trestle vs oscal-cli.** Author and transform in trestle; validate with oscal-cli when you need constraint findings, org rules, SARIF or XML. Profile resolution exists in both. Inside a trestle workspace use `trestle author profile-resolve`. Outside one use `oscal-cli resolve-profile`, after validating the profile, because resolution silently drops unknown control IDs.
- **lula vs c2pcli.** c2pcli *generates enforcement* (Kyverno/OCM policies) and converts the engine's reports. It never touches a cluster. Lula *collects evidence itself* (cluster, files, APIs) and writes the assessment results. Use c2pcli when Kyverno or OCM is the enforcement point, and Lula when you need proof per control without deploying an engine.
- **Kubernetes has six routes.** Static manifests: checkov, trivy or conftest (trivy for a PSS/NSA report), or kyverno for your own admission policies. Live cluster posture against CIS: prowler, or `trivy k8s --compliance k8s-cis-1.23` (it runs a node-collector Job, so confirm first). Per-control evidence: lula. Admission policies from controls: c2pcli, with the policies themselves written and tested with kyverno. Workload images: trivy.
- **Any finished OSCAL output** (trestle, lula, c2pcli) can be checked with oscal-cli before it's handed to an auditor.

Tasks that span tools (controls → policies → evidence → assessment results, or a combined CI gate) need the handoffs in `${CLAUDE_SKILL_DIR}/references/chains.md`. Read it before you chain two tools. It covers OSCAL version compatibility, Rego dialects and each tool's exit codes.

## 4. Hand off

1. Name the tool, and say why in one line, before running anything.
2. If the skill `<tool>:<tool>` (e.g. `checkov:checkov`) is in your available skills, **invoke it with the Skill tool** and follow it. It carries the probe, flags and failure traps.
3. If that skill isn't available, tell the user to install the plugin, `npx grc-engineering-tools install <tool>` or `/plugin install <tool>@grc-engineering-tools`. Don't fill the gap from memory. If they want to go on without it, read `<tool> --help` first and say the run wasn't guided by the plugin.
4. If the CLI itself isn't on PATH, don't install it. The tool's skill names the install command.
5. Live scans (prowler, `trivy k8s`, `kyverno apply --cluster`, lynis on any host, especially as root, lula against a cluster or API, anything with `kubectl`) touch real systems. Confirm the target with the user first.

## 5. Reporting back

Say which tool (or tools, in order) you chose and why, and what you ruled out when it was a close call. Report each tool's results the way its own skill says to.
