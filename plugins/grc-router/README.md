# grc-router plugin

Helps Claude Code choose the right GRC engineering CLI for a task and hand off to that tool's plugin. It covers the eleven tools in this marketplace: compliance-trestle, oscal-cli, c2pcli, Lula, OPA, conftest, Checkov, Prowler, Trivy, Kyverno and Lynis.

## What it adds

One skill, `grc-router`. Claude uses it when a compliance-as-code task doesn't name a tool, or spans several. You can also invoke it directly:

```
/grc-router:grc-router check our terraform against SOC 2 and produce evidence for the auditor
```

The skill:
- runs a read-only probe of the project. It lists which CLIs are on PATH and what's in the tree (OSCAL documents by model and version, a trestle workspace, IaC types, lockfiles and SBOMs, Rego and whether it is v0, each tool's config, Lula validations, c2p inputs), and whether kubeconfig, cloud or GitHub credentials exist, by name only;
- routes by what the task acts on (OSCAL documents, IaC, config files, JSON evidence, a live account or cluster) and what it wants to do;
- settles the close calls: checkov vs conftest, conftest vs opa, prowler vs checkov, checkov vs trivy, trivy vs prowler, kyverno vs conftest, lynis vs the rest (host OS audits), trestle vs oscal-cli, lula vs c2pcli, and the six ways to check Kubernetes;
- hands off to the chosen tool's skill (`<tool>:<tool>`), or tells you which plugin to install when it's missing.

For tasks that chain tools, `references/chains.md` covers:
- **OSCAL versions.** trestle 5 writes OSCAL 1.2.1 and oscal-cli validates it, but Lula 1 reads only 1.0.x–1.1.3 and rejects it (tested). The file gives three workarounds.
- **Rego dialects.** opa and conftest use v1, while Lula bundles OPA 0.70 (v0).
- **Exit codes.** A table for a combined CI gate. Prowler signals findings with 3, Trivy exits 0 on findings unless given `--exit-code`, `lula validate` exits 0 on not-satisfied controls, and conftest uses 1 for both findings and errors.
- **Common chains,** from SSP authoring through Kyverno enforcement, Lula evidence, IaC pull-request gates and cloud audit evidence.

The router doesn't depend on the other plugins' files. It works alone, and it is most useful with the tool plugins it routes to installed.

## Written against

The tool versions of the eleven tool plugins: trestle 5.2.1, oscal-cli 3.2.0, c2pcli 2.0.0-rc.1, Lula v0.16.0, OPA 1.21.4, conftest 0.71.1, Checkov 3.4.14, Prowler 5.54.0, Trivy 0.77.0, Kyverno CLI 1.20.0 (1.19.2 for legacy policies) and Lynis 3.1.7. The OSCAL handoffs between trestle, oscal-cli and Lula were checked by running those tools on the same files.

## Install

```bash
npx grc-engineering-tools install grc-router          # usually with the tool plugins you use
npx grc-engineering-tools install --all
# or, in Claude Code:
/plugin marketplace add richardlzluo/grc-engineering-tools
/plugin install grc-router@grc-engineering-tools
```
