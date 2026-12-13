# grc-engineering-tools

A Claude Code plugin marketplace that teaches the coding agent to use GRC engineering command-line tools correctly. Each tool is its own plugin, so you install only what you need.

## Plugins (stage 1)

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

Status: `trestle`, `c2pcli`, `opa`, `conftest`, `oscal-cli`, `lula`, `checkov` and `prowler` are available. The other plugins are added to the marketplace as they are built.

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

Each tutorial gives a prompt to paste into Claude Code and the commands the agent should run in response. They mirror runs used to test the plugins. Exact output depends on your tool versions. The skills were written against trestle 5.2.1 and c2pcli 2.0.0-rc.1.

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

### 6. Pick the tool yourself

Typing the skill command makes sure the right tool is used:

```
/trestle:trestle resolve profile nist-low into a catalog with parameter values shown in brackets
/c2pcli:c2pcli create an assessment plan for nist_800_53 from oscal/component-definition.json
```

## License

MIT
