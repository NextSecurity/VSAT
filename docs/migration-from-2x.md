# Migrating from VSAT 2.x to 3.0

VSAT 3.0 keeps every 2.x parameter, exit code and output file. `-CollectOnly` still writes only its three files (from 3.1.0 a fourth, `troubleshooting.txt`, appears when something failed or a read was refused; it is outside the package and not covered by the receipt); the new files below come from evaluated runs (live, `-Demo`, `-Replay`). This page lists what changed, what is new, and the few places where a 2.x habit gives a different answer now.

## Your 2.x packages

- **They replay with the same findings.** A 2.8 package replayed by 3.0 gives the same finding keys, the same results and the same exit code. The frozen 2.8.0 demo package in `tests/fixtures/compat-2.8/` is replayed on every CI run to check this.
- **They show as legacy.** A replayed 2.x package carries `provenance.state = legacy-unsigned` in `results.json`. `-VerifyEvidence` on a 2.x package checks its files against its own `manifest.json`, prints `Signature: absent (legacy package, no evidence manifest)` and exits `2`.
- **Missing v3 facts read as unknown.** A 2.x package has no imports, no evidence manifest and no signature. The new views and files say so; they never fill the gap with a pass.

## Packages made by 3.0

- **Schema 3.0 is used.** `results.json` and newly collected evidence are written as schema `3.0`. The reader accepts schema 2.x and 3.x and refuses anything else (exit `3`). Replayed and demo evidence keep the schema they were collected under.
- **2.8 cannot replay 3.0 packages.** VSAT 2.8 refuses any evidence schema that is not 2.x (`src/80-Results.ps1` line 381 at tag `v2.8.0`). Auditors need VSAT 3.0 to replay a package that VSAT 3.0 collected.
- **Duplicate zip entries are refused.** A package with two entries of the same name (for example two `evidence.json`) now stops `-Replay` and `-VerifyEvidence` with exit `3`. 2.x read the last one without a warning.

## New output files

| File | When | Contents |
|---|---|---|
| `evidence-manifest.json` | Every evaluated run, inside the zip and beside it | Format `vsat-evidence-manifest/1`: separate digests for raw evidence, normalized facts, results, the ATT&CK catalog and the rules, plus every file in the zip with its SHA-256, collection failures and sign-offs. Written once, before the zip, never rewritten. |
| `twin.json` | Every evaluated run (live, `-Demo`, `-Replay`) | The dependency twin: collected and imported assets as nodes, typed dependency edges, sites, redundancy groups, services, gaps and conflicts |
| `attack-coverage.json` | Every evaluated run | Per-technique ATT&CK state for Enterprise and ICS, with numerator and denominator for each summary measure |
| `attack-enterprise-layer.json` | Every evaluated run | ATT&CK Navigator layer (format 4.5), domain `enterprise-attack` |
| `attack-ics-layer.json` | Every evaluated run | ATT&CK Navigator layer (format 4.5), domain `ics-attack`. Empty technique list when no asset has an OT Purdue level. |
| `verify.json` | Every evaluated run, and a failed `-VerifyEvidence` (then the only file) | The `-VerifyEvidence` result. On any other evaluated run it is a stub: `{ "format": "vsat-verify/1", "status": "not-requested" }`. |
| `assessment.vsat.zip.sig`, `assessment.vsat.zip.sigstatement.json` | Only with `-SignEvidence` | The detached SSH signature and the small statement it signs. The same pair is written beside `assessment.redacted.vsat.zip` with `-Redact`. |

| `scenarios.json` | Every evaluated run | The `-Scenario` results, every one labeled `simulated`. Without `-Scenario` a stub: `{ "format": "vsat-scenarios/1", "label": "simulated", "status": "not-requested", "scenarios": [] }`. |
| `plan.json`, `plan.csv` | Every evaluated run | The remediation plan (`vsat-plan/1`): ranked items with a simulated before and after, never applied. The list may be empty. `closure` is `not-requested` without `-Plan`. |

`attack-layer.json` is kept. It is byte-equal to `attack-enterprise-layer.json`, so tools that read it keep working. Its `description` text changed: it now says the run is a configuration audit with no detection validation and that every mapping is proposed by VSAT until reviewed.

## Changed behavior

**SSH technique labels.** In 2.x a management-reach edge to port 22 was labeled T1021.004 (SSH) from the port alone. In 3.0 port 22 alone now gives generic T1021 plus an evidence gap. T1021.004 needs port 22 on the edge and a collected `services` fact that shows an SSH service running (`TSM-SSH`, `sshd` or `ssh`). The gap is listed in the edge's `attackNeedsEvidence` with the missing fact. Only the KVM collector records ports on management-reach edges, so ESXi and Hyper-V edges are labeled as they were in 2.8.

**Failure-impact redundancy.** Two uplinks or two NSX edge nodes no longer count as redundancy: failure-impact `redundancy` reads `unverified` unless a group is declared. A group is declared by an imported `redundancy-group` record with mode `any` that lists the component. The observed count is kept in `reason`. A single observed path still reads `none`, and HA-based host redundancy is read from cluster configuration as before.

**ATT&CK catalog.** The embedded catalog moved from Enterprise 19.2 to Enterprise 20.1 and adds ICS 20.1. Every technique and mitigation ID that VSAT rules and edge mappings used in 2.8 is still active in 20.1. The 706 Enterprise and 104 ICS techniques are catalog size, the number of active techniques in the upstream release, not coverage.

**Mapping file.** `data/attack/edge-techniques.json` is replaced by `data/attack/mappings.json`. Every mapping record has a mapping type, a rationale, a status and a test fixture. The records (18 edge records in `mappings.json` plus one per technique in each rule's `attack` block, 288 in all: 280 Enterprise, 3 ICS and 5 ATLAS) ship as `proposed`; 0 are reviewed.

**Crosswalk.** The audit pack adds Commission Implementing Regulation (EU) 2024/2690 (13 Annex points, 276 rows, all `proposed`), a CyFun entry with 0 controls (no license confirmed for redistributing its IDs) and NIST SP 800-82 Rev. 3 as guidance only. A mapping can now be `reviewed`, which needs a reviewer and a review date.

**One new rule.** `RW-IMPORT-FW-BACKUP` (ransomware readiness, high) checks that the imported firewall policy denies every blast-radius entry point access to each imported backup vault. It applies only to imported `backup-vault` records, so a run without `-ImportEvidence` gets no result from it and a 2.x package replays with the same findings. The rule pack now has 202 rules ([coverage.md](coverage.md)).

## `results.json` changes

If you parse `results.json` in CI, expect new keys and two changed values:

- New top-level keys: `attack` (ATT&CK coverage), `provenance` (replays only), `evidenceManifest` (replays of 3.0 packages only) and `verify` (`-VerifyEvidence` runs only). New `analysis.twin` (the report's projection of the twin), `analysis.plan` (every run) and `analysis.scenarios` (`-Scenario` runs only).
- Blast-radius edges gain `attackMappings` (every matching technique, with domain and status) and `attackNeedsEvidence` (the SSH gap above). The primary `attack` label stays.
- Changed value: failure-impact `redundancy` can now be `unverified`.
- Changed value: a port-22-only management-reach edge has primary `attack` T1021 instead of T1021.004.
- `schemaVersion` is `3.0`. Packages from VSAT 3.2.0 on carry `3.1`, which adds `certificateCheck` and `certificateSha256` to each endpoint.

## New parameters

| Parameter | What it does |
|---|---|
| `-ImportEvidence <folder>` | Reads offline inventory exports listed in `import.json` (format `vsat-import/1`): CSV or JSON in the VSAT format, or native NetBox and Redfish JSON. VSAT never calls those APIs. |
| `-SignEvidence <key>` | Signs the package with your own OpenSSH key through `ssh-keygen -Y sign` |
| `-VerifyEvidence <zip>` | Checks a package and its signature, then replays it |
| `-TrustedSigners <file>` | OpenSSH `allowed_signers` file for `-VerifyEvidence` and signed attestations |
| `-Scenario <file>` | Runs offline what-if scenarios over the dependency twin; results are simulated, never predicted |
| `-Plan <file>` | Checks an earlier run's `plan.json` against this run's evidence and marks each item closed or open; never changes the exit code |

These options need `-Cli`, `-Replay` or `-VerifyEvidence`; the browser UI does not take them. Details: [usage.md](usage.md).

## `-CollectOnly`

- `-CollectOnly` writes no evidence manifest: it still writes `assessment.vsat.zip`, `collection.log` and `manifest.json`, with no `evidence-manifest.json`. From 3.1.0 it also writes `troubleshooting.txt` when something failed or a read was refused, outside the package.
- `-SignEvidence` with `-CollectOnly` exits `3` before writing anything. Sign the package when you replay it: `.\vsat.ps1 -Replay .\assessment.vsat.zip -Cli -SignEvidence <key>`.
- **Import gap.** A `-CollectOnly` run with a rejected import file exits `0`. The package records the rejected file, and its replay exits `2` (`facility-import` coverage is `INCOMPLETE`). Check the replay's exit code, not the collect-only one.

## Exit codes

The 2.x codes are unchanged: `0` complete with no failing automated controls, `1` findings present, `2` incomplete, `3` fatal, `4` canceled. Additions:

- `-ImportEvidence`: an invalid `import.json` exits `3` before any output. A rejected data file makes `facility-import` coverage `INCOMPLETE`, so the run exits `2`, except under `-CollectOnly` (above).
- `-Scenario` and `-Plan`: an invalid file exits `3` before any output. Scenario results and plan closure never change the exit code.
- `-VerifyEvidence` never exits `1`:

| Exit | Meaning |
|---|---|
| `0` | Files match and the signer is listed in `-TrustedSigners` |
| `2` | Files match, but the package is unsigned, from VSAT 2.x (legacy), or signed without `-TrustedSigners` (self-asserted) |
| `3` | A file was changed, added or removed, the zip is unsafe, the manifest format is unknown, the key is wrong or outside its validity window, or OpenSSH is missing. Nothing is replayed. |
