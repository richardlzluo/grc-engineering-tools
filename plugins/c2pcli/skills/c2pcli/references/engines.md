# Engine plugins (c2p-go 2.0.0-rc.1)

Plugins are gRPC executables, run through hashicorp go-plugin, that sit in the plugin directory next to a manifest named `c2p-<id>-manifest.json`:

```json
{
  "metadata": {"id": "kyverno", "description": "Kyverno PVP Plugin", "version": "0.0.1", "types": ["pvp"]},
  "executablePath": "kyverno-plugin",
  "sha256": "<sha256 of the executable>",
  "configuration": [
    {"name": "policy-dir", "description": "…", "required": true},
    {"name": "output-dir", "required": false, "default": "."}
  ]
}
```

c2pcli checks `sha256` before it starts the executable. Regenerate it whenever the binary changes:
- Linux: `sha256sum <exe> | cut -d' ' -f1`
- macOS: `shasum -a 256 <exe> | cut -d' ' -f1`

The `configuration` names are the keys expected under `plugins.<id>:` in `c2p-config.yaml`.

## Kyverno (`kyverno`)

Config keys: `policy-dir`, `policy-results-dir` and `temp-dir` (required); `output-dir` (default `.`).

**`oscal2policy`**: for each rule, copies `<policy-dir>/<Rule_Id>/` to `<output-dir>/<Rule_Id>/`. `Check_Id` is not used at this stage. Folder layout:
```
policy-resources/
  allowed-base-images/          # folder name = Rule_Id
    allowed-base-images.yaml    # ClusterPolicy (metadata.name should equal the Check_Id)
    02-setup-cm.yaml            # any supporting manifests
```
If a rule has no matching folder, the run fails (exit 1) with `plugin kyverno: rpc error: … lstat <policy-dir>/<Rule_Id>: no such file or directory`.

**`result2oscal`**: reads these four fixed file names from `policy-results-dir`. Each must be a Kubernetes List (`apiVersion: v1`, `items: [...]`), the shape `kubectl get … -o yaml` produces:
```
policies.kyverno.io.yaml
clusterpolicies.kyverno.io.yaml
policyreports.wgpolicyk8s.io.yaml
clusterpolicyreports.wgpolicyk8s.io.yaml
```
Report results are matched to checks by policy name = `Check_Id`. A check with no matching results shows as Missing Results in the posture.

One way to export from a cluster (only with the user's go-ahead, against the cluster they name):
```bash
for r in policies.kyverno.io clusterpolicies.kyverno.io policyreports.wgpolicyk8s.io clusterpolicyreports.wgpolicyk8s.io; do
  kubectl get "$r" -A -o yaml > "policy-results/$r.yaml"
done
```

Note: the `kyverno.io/v1` ClusterPolicy kind is deprecated upstream in Kyverno 1.19 and removed in 1.20. Tested with Kyverno CLI 1.20.0 and 1.19.2:
- `oscal2policy` only copies the policy folder, so it can hold `policies.kyverno.io/v1` `ValidatingPolicy` files for a 1.20 cluster.
- `result2oscal` matches results by policy name, so CEL policies work. A 1.20 ValidatingPolicy's results became OSCAL findings like a ClusterPolicy's.
- `result2oscal` reads results **only** from `policyreports.wgpolicyk8s.io.yaml`. The `clusterpolicyreports` file must parse, but its results are never used.
- Every report resource needs a `uid`, or the assessment results fail OSCAL schema validation (exit 1).

## OCM (`ocm`, Open Cluster Management policy framework)

Config keys: `policy-dir`, `policy-results-dir`, `temp-dir`, `policy-set-name` and `namespace` (required); `output-dir` (default `.`).

**`oscal2policy`**:
- For each check, copies `<policy-dir>/<Check_Id>/`. That folder must contain a `policy-generator.yaml` (PolicyGenerator manifest) plus its manifests.
- Sets the namespace and placement, collects rule parameters into a ConfigMap, and runs kustomize with the **PolicyGenerator plugin**. That plugin must be installed where kustomize finds plugins: `$KUSTOMIZE_PLUGIN_HOME`, `$XDG_CONFIG_HOME/kustomize/plugin`, or `~/.config/kustomize/plugin`. Otherwise the run fails with `loading generator plugins: … unable to find plugin root`.
- Output: `Policy.*`, `PolicySet.*`, `Placement.*`, `PlacementBinding.*` and `ConfigMap.*` YAML files in `output-dir`. The user applies them to the hub with `kubectl create -f <output-dir>`.

**`result2oscal`**: reads these files from `policy-results-dir` (Kubernetes Lists, exported from the hub):
```
policies.policy.open-cluster-management.io.yaml
policysets.policy.open-cluster-management.io.yaml
placementdecisions.cluster.open-cluster-management.io.yaml
```
Policies are found by `namespace` + policy name = `Check_Id`, inside the policy set named by `policy-set-name`. Per-cluster compliance becomes the subjects. This step does not need kustomize.

## Several engines at once

Put both plugins under `plugins:` and both validation components (`Kyverno`, `OCM`) in one component definition. `oscal2policy` runs each plugin. `result2oscal` merges all results into one assessment-results file. `oscal2posture` then shows one table per target component, covering every control.
