# Architecture overview

VSAT is written in PowerShell. It is developed as modules and **published as one generated file**, `vsat.ps1`, which contains the engine, built-in rules, advisory snapshot, local UI and report assets. For schemas, see [data-model.md](data-model.md).

## Source layout

```text
src/            PowerShell modules (*.ps1), concatenated in order by the build
rules/          rule pack (*.json): applicability, expectations per profile, framework refs, mitigation
data/           advisories.json (dated advisory/build snapshot), attack/ (ATT&CK catalog, mapping records),
                frameworks/ (crosswalk), import-schemas/ (JSON Schemas for imports and the evidence manifest)
assets/ui/      local guided UI (HTML/CSS/JS, no external resources)
assets/report/  standalone report template, topology renderer, views/ (one .js and .css per report page added in 3.0)
build/          Build-Vsat.ps1 (deterministic single-file build), New-OfflinePackage.ps1 (connected-side builder)
tests/          Pester 5 tests and synthetic fixtures
legacy/         preserved 1.x script and patch list
site/           GitHub Pages landing site
```

## Modules

| Module | Responsibility |
|---|---|
| Bootstrap / Doctor | Parameter handling, runtime and module checks, process-local module path, output folder and permissions, endpoint reachability and TLS trust |
| Scope & sessions | Endpoint registration, scope file parsing (credential-free), credential prompts, per-endpoint thumbprint pinning, connection lifecycle and disconnect |
| vSphere collectors | vCenter, ESXi, cluster, VM, virtual networking and storage evidence through PowerCLI read cmdlets and views |
| NSX collectors | Manager, fabric, segments, gateways, firewall, groups and realization evidence through the REST Policy/Manager API behind a method and path allowlist |
| Normalization | Stable IDs (`<endpointId>:<moref\|nsx-path>`), relationships, timestamps, provenance, per-fact collection status |
| Rule engine | Loads rules, checks applicability, applies profile expectations, evaluates evidence into the six result states, applies exceptions, computes coverage |
| Advisory evaluator | Matches product and build against the dated advisory ranges. Unknown builds stay `UNKNOWN`. |
| Graph & analysis | Topology graph, potential attack paths, privilege paths, chokepoints, failure impact, drift |
| Work packages | Groups findings by corrective action and team |
| Reporting | `results.json`, CSV (formula-neutralized), standalone `report.html` (CSP with hashes), manifest with hashes, evidence ZIP, redacted copies |
| Local UI server | Loopback listener, per-run token, Host/Origin/custom header validation, fixed typed routes |
| CLI | Terminal workflow and progress using the same findings model |
| Replay / import | Safe ZIP import (limits, path validation, duplicate entry names refused), schema validation (2.x and 3.x), re-evaluation |
| Facility import (`59-ImportFacility`) | Reads `-ImportEvidence` files (VSAT CSV/JSON, NetBox, Redfish) offline into namespaced assets and relationships; size, depth, row and secret checks reject a file whole |
| Dependency twin (`72-Twin`) | Builds the typed dependency layer from collected and imported evidence. It shares node IDs with the blast-radius graph but is a separate layer. |
| ATT&CK (`79-Attack`) | Enterprise and ICS 20.1 catalog, mapping records, per-technique coverage and one Navigator layer per domain |
| What-if scenarios (`81-Scenario`) | Reads `-Scenario` files and runs each scenario on a copy of the twin: dependency loss, power and cooling loss, identity loss and imported firewall rule loss, with `known`, `possible` or `unknown` impact, all labeled simulated |
| Plan overlay (`82-Plan`) | Builds the remediation plan from failing findings and the data-only templates in `data/plan-templates.json`, simulates before and after on copies of the patched assets, ranks the items, and checks closure of an earlier `-Plan` file |
| Evidence manifest and signature (`85-EvidenceSignature`) | Canonical evidence manifest, `-SignEvidence` and `-VerifyEvidence` through the local `ssh-keygen` (the only process call in modules 59, 72, 81, 82 and 85, guarded by an AST test) |

## Data flow

![VSAT 3.0 data flow: collectors, package replay and import files feed evidence.json; the rule engine and blast graph read it without import edges, the dependency twin reads every record; ATT&CK coverage, scenarios and the plan go into results.json, which feeds the report and output files; the evidence manifest is zipped and can be signed with ssh-keygen](overview.svg)

Read it left to right:

1. **Inputs.** Collectors read the platforms (read-only). `-Replay` and `-VerifyEvidence` load an earlier package; `-VerifyEvidence` checks every file and the signature first and stops with exit `3` on any failure. `-ImportEvidence` reads exported files and never calls their source systems.
2. **Evidence.** Everything lands in `evidence.json`. Imported records keep provenance `import:<source>`.
3. **Analysis.** The rule engine, attack paths and blast radius skip imported relationships, so an import file cannot change a finding or an attack path. The dependency twin reads collected and imported records. ATT&CK coverage reads findings and paths; every mapping is proposed. Scenarios and the plan run on copies and are labeled simulated.
4. **Package.** `results.json` feeds the evidence manifest (five digests and every file hash). `-SignEvidence` signs the manifest hash with your own key through `ssh-keygen -Y sign`.
5. **Outputs.** `report.html` embeds the results; the writers produce `twin.json`, `scenarios.json`, `plan.json`, `plan.csv`, the ATT&CK layers and the CSV files; the zip carries the evidence and the manifest; the signature sits beside it.

The image is generated with archify from [overview.archify.json](overview.archify.json); edit that file and regenerate rather than editing the SVG.

## Extension points

New analysis registers in `$script:VsatAnalyzers`, new CLI modes in `$script:VsatModeHandlers`, new output files in `$script:VsatOutputWriters` and new summary lines in `$script:VsatSummaryLines` (all in `src/20-Model.ps1`). Report pages register with `VsatViews.register(pageId, label, render)` from `assets/report/views/`.

## Key design rules

- **Evidence and conclusions are kept separate.** Collectors never decide PASS or FAIL. Rules never call endpoints. This is what makes replay and drift possible.
- **Missing evidence is never a pass.** Only facts with status `ok` or `absent` can produce `PASS` or `FAIL`.
- **NSX is mandatory.** Its coverage state takes part in the overall status like every other domain.
- **Read-only is enforced by what an operation does, not only by its HTTP method.** Session POSTs are explicitly allowlisted.
- **No runtime downloads.** All UI and report assets are embedded, and the report works from `file://`.

## Build

`build/Build-Vsat.ps1` concatenates `src/*.ps1` in a fixed order and embeds `rules/*.json`, the JSON under `data/` and `assets/` as data (report views are composed after `report.js` and `report.css`). It writes the root `vsat.ps1` **deterministically**: the same inputs produce byte-identical output. It also generates `docs/coverage.md` from the rule pack. See [../release.md](../release.md).
