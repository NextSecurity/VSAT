# Changelog

All notable changes to VSAT are documented in this file.

The format follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html). The tool, rule pack, advisory snapshot and evidence schema each have their own version (see [docs/release.md](docs/release.md)). The rule pack, advisory snapshot and schema versions for each release are recorded in that release's `manifest.json`.

## [Unreleased]

## [3.2.0] - 2026-12-22

### Added

- `-SkipCertificateCheck`: a last resort for a vCenter, ESXi or NSX endpoint whose TLS cert this machine does not trust and that has no `-TrustedThumbprint` pin. It applies to that run only and is never saved. A pin still wins, and a wrong pin still refuses. It cannot be combined with `-Guided`.
- A `Continue without checking the certificate (this run only)` checkbox on the browser sign-in form. It shows ticked and locked when VSAT was started with the switch.
- A red warning before VSAT sends a password to an endpoint it will not check, and a warn line for each such endpoint in `collection.log`. A run with only Hyper-V or KVM targets shows no warning.
- Evidence fields `certificateCheck` (`trust-store`, `pinned` or `off`) and `certificateSha256` on every vCenter, ESXi and NSX endpoint, recorded on a failed connect too. The `-Redact` copy drops the fingerprint.
- A red notice at the top of report.html that lists every endpoint VSAT did not check, with the fingerprint it saw, including failed connects.
- A last-resort step with `-SkipCertificateCheck` at the end of the fix steps for untrusted, misnamed and expired TLS certs, after the pin steps. Rerun commands keep the switch when you passed it.

### Changed

- Evidence and audit-pack manifest schema 3.1 (additive; any 3.x reader accepts it).
- The PowerCLI setting VSAT changes for a connect is restored with a checked call, and a failed restore is logged.

### Fixed

- report.html on a phone-width screen: the header wraps, and long addresses and fingerprints in the status banner and notices wrap instead of running off the right edge.
- In the browser, if you sign in to an endpoint again and it fails, the run no longer uses the earlier sign-in.

### Security

- With `-SkipCertificateCheck`, anyone who can answer at an endpoint address can read the password VSAT sends and feed it false data. VSAT never sets the process-wide .NET callback and never saves the change; see T8 in [docs/threat-model.md](https://github.com/NextSecurity/VSAT/blob/master/docs/threat-model.md).

## [3.1.0] - 2026-12-21

When a run fails, VSAT now says what failed and what to run next, and the log holds the detail of that exact failure.

### Added

- A failed run ends with a block titled `WHAT FAILED AND WHAT TO RUN NEXT`, before the receipt line when there is one. Each problem gets a title, one sentence on why, numbered fix steps with the exact command to run next, and the `VSAT-ERR-` code to search for in `collection.log`. The rerun command repeats only the parameters you passed, never a credential. Identical problems on several hosts are shown once.
- `troubleshooting.txt`: the same text, written next to `collection.log` only when something failed or a read was refused. It is not inside `assessment.vsat.zip` and the receipt code does not cover it.
- The block also covers startup. A bad scope file, a rejected parameter combination, a failed `-Doctor` check or a fatal error prints the error line, then the fix. If VSAT stops before it has an output folder, it saves `collection.log` and `troubleshooting.txt` in the output folder it would have used, or in a `vsat-<date-time>` folder in the temp folder, and prints the path.
- Fix steps for bad replay and verify packages, signing failures, KVM over SSH (with the `-ExportCollector kvm` and `-KvmEvidence` path when SSH from the runner is not allowed), Hyper-V over WinRM (with the `-ExportCollector hyperv` and `-HyperVEvidence` path), a full disk or an unwritable output folder, application control (language mode) and checks that could not be evaluated.
- Detail blocks in `collection.log`: each failure gets a `VSAT-ERR-` code with the phase, target, the call that failed (for example `POST /api/session/create`), the last calls to the same host, the exception chain with HResult, socket and HTTP codes, the PowerCLI version, the TLS facts and the script lines involved.
- An environment block at the top of `collection.log`: VSAT, PowerShell, .NET and OS versions, culture, language mode, whether proxy variables are set, the parameters without credentials, which credentials were supplied and the pins in use.
- One log line per refused or failed read (fact, asset, REST call or cmdlet, status, message), up to 200 lines, and at the end one block per endpoint such as "3 reads were refused". It names the reads, says the checks that need them show `UNKNOWN`, and points at [docs/privileges.md](https://github.com/NextSecurity/VSAT/blob/master/docs/privileges.md), where some reads need more than the documented role and leaving them out is allowed. Reads that failed for another reason (a service down or a tool missing on the host) get their own block: how many failed, up to five of their names, the first error, and a pointer to `read: Read` in `collection.log`. A replay of such a package shows the same block, worded for the auditor.
- The browser shows the fix steps for a failed sign-in under the endpoint list and those for a failed run under the FAILED banner, instead of pointing at the terminal window. `report.html` lists them too.
- [Troubleshooting](https://github.com/NextSecurity/VSAT/blob/master/README.md#troubleshooting) section in the README. Quickstart Step 8 shows a real block and keeps the errors PowerShell raises before VSAT starts (parameter binding, execution policy, blocked downloads), which VSAT cannot catch.
- The offline package now includes `docs/quickstart.md` and `SUPPORT.md`.

### Changed

- Doctor failures feed the same fix list as run failures, so `-Doctor` ends with numbered steps after its table.
- A Ctrl+C or a canceled run prints no block and writes no `troubleshooting.txt`, in the terminal and in the browser.
- When several hosts have TLS certs this machine does not trust, for example a self-signed vCenter and NSX Manager, the fix steps give one rerun command with a `-TrustedThumbprint` value for each host. Before it, one line per host says to compare that fingerprint with what your browser shows for `https://<host>`. README and quickstart have a Self-signed TLS cert section, and the hint under the browser's thumbprint field says the same.

### Fixed

- `Cannot find an overload for "Probe"` when an older VSAT had run earlier in the same PowerShell window. The TLS helper is now compiled under a name taken from a hash of its source, so two versions no longer collide.
- `-Doctor` printed `Cannot reach host:443:443` for an address that already had a port. It also names the addresses the TLS cert lists on a name mismatch.
- An operator-approved NSX certificate pin is now written to `collection.log`.
- Fixes found in testing before this release:
  - `collection.log` in `evidence.json` and `results.json` was a list inside a list. It is a plain list of entries again, as in 3.0.
  - The signing key path reached `report.html` and the zip through the rerun commands. Every rerun command, on the console, in `troubleshooting.txt` and in `report.html`, now shows `<path to your signing key>`, and the key path never appears in any output.
  - When the output folder could not be created, the saved `collection.log` held only the environment block. It now holds the error and its detail block. A fatal error is logged as `[error]`, not `[debug]`.
  - A mistyped `-Replay` path now gets the package fix with a `Test-Path` command. An unknown problem in a replay or in the browser no longer starts with "Then, if it still fails".
  - A TLS cert that lists the host but is not trusted no longer reads "It names 127.0.0.1, not 127.0.0.1". It gets the untrusted-cert fix.
  - In the browser, fixes that are not on the page (the output folder, PowerCLI, the TLS helper, a PowerCLI proxy setting) tell you to stop VSAT with Ctrl+C and start it again with the command shown. Other steps no longer say "Fix this on the browser page" when the fix is on the network or the host; a failed read keeps its host fix.
  - The refused-reads fix says that privileges.md lists rights by area, not by read name.
  - Wording: a receipt mismatch asks for the code again (`'<receipt code>'`) instead of reusing the wrong one; a parameter error shows the command to fix; the why line no longer starts with "VSAT stopped:" or quotes `Exception calling "WriteAllText"`; the DNS check says what an error means; a `-Doctor` run no longer repeats its command in the PowerCLI fix; the rerun command keeps `-OutputPath`, and a run into a folder that holds an old `troubleshooting.txt` removes it.

### Security

- More secret shapes are masked in logs: `JSESSIONID` cookies, API keys, bare bearer tokens and `user:password@` in URLs.
- In detail blocks, the environment block and `report.html`, VSAT replaces the account names you entered, user folder paths, this machine's name and its Windows domain. Target host names stay.
- Detail blocks are only in `collection.log`. `evidence.json`, `results.json` and the redacted package keep the 3.0 log shape without them.
- vCenter without a pin: VSAT sets PowerCLI's `InvalidCertificateAction` to `Fail` for its own session while it connects, then puts the old session value back. Before, a `Warn` or `Ignore` setting at User or AllUsers scope (VSAT 1.x left `Warn`) let PowerCLI accept an untrusted TLS cert without a word. The run now stops with the untrusted TLS cert fix.
- If the signing key file disappears during a run, the error shows `<path to your signing key>` instead of PowerShell's `Cannot find path` message with the real path.

## [3.0.1] - 2026-12-20

Evidence signatures now verify across PowerShell editions.

### Fixed

- `-SignEvidence` and `-VerifyEvidence` on Windows PowerShell 5.1 with a UTF-8 console (code page 65001, as on GitHub's Windows runners) put the bytes `EF BB BF` in front of the statement they gave ssh-keygen. .NET Framework writes the console input encoding's byte order mark into a redirected stdin when the process starts. As a result, a package signed on 5.1 failed with `bad-signature` (exit 3) on PowerShell 7 and with plain `ssh-keygen -Y verify`, and 5.1 rejected packages signed anywhere else. VSAT now starts ssh-keygen with a UTF-8 encoding that has no byte order mark, so the exact statement file is signed and verified on every edition. The same fix applies to signed manual attestations in `-ImportEvidence`.
- A signature made by VSAT 3.0.0 on such a console (over `EF BB BF` + statement) still verifies, with the same exit code, and is marked `signature.legacyBom: true` in `verify.json` and on the `Signature:` line. The signature still covers every byte of the statement. See [docs/usage.md](https://github.com/NextSecurity/VSAT/blob/master/docs/usage.md#signing-and-verifying-evidence).
- The release workflow publishes VSAT to the PowerShell Gallery as a module named VSAT, which carries the release's `vsat.ps1` unchanged. It used to publish `vsat.ps1` as a Gallery script, which the Gallery rejects as too large.

### Changed

- [docs/limitations.md](https://github.com/NextSecurity/VSAT/blob/master/docs/limitations.md) records that an offline ATT&CK Navigator v5.3.2 opened both v3.0.0 layers.
- CI signs a package with Windows PowerShell 5.1 and verifies it with PowerShell 7 and with `ssh-keygen -Y verify`, and the reverse.

## [3.0.0] - 2026-12-19

Adds ATT&CK Enterprise and ICS coverage with numerator and denominator, offline inventory imports with a dependency twin, offline what-if scenarios, a plan-only remediation overlay, a canonical evidence manifest, and evidence signing and verification with your own OpenSSH key. 2.x packages replay with the same findings and exit code. Every ATT&CK and crosswalk mapping ships as proposed; ATT&CK output is a configuration audit with no detection validation. Upgrading: [docs/migration-from-2x.md](https://github.com/NextSecurity/VSAT/blob/master/docs/migration-from-2x.md).


### Added

- MITRE ATT&CK Enterprise 20.1 and ICS 20.1 in the embedded catalog, with tactics, techniques and sub-techniques, mitigations, groups, software, campaigns, ICS assets, detection strategies, analytics and data components (IDs, names, links and relationships only). It counts exactly the active upstream techniques: 706 Enterprise and 104 ICS (revoked and deprecated entries are kept and flagged). That is catalog size, not coverage. ATLAS stays separate from the two ATT&CK domains.
- `data/attack/mappings.json` with a JSON Schema: one record per edge mapping, each with mapping type, rationale, status, version and test fixture. Rule `attack` blocks add one mitigation record per technique. All records ship as `proposed`; 0 are reviewed.
- ICS technique mappings for OT context only (target asset at Purdue level 0 to 3): T0859 on admin edges, T0886 on management reach, and T0822 with T1133 from declared entry points.
- `attack-coverage.json`: per technique, applicability, assessability, control evidence, telemetry (`missing` or `unknown`) and `detectionValidation: not-assessed`, plus a gap with owner and reason. Four summary measures per domain, each as numerator and denominator. New scope key `gapOwner` (default `assessment operator`).
- `attack-enterprise-layer.json` and `attack-ics-layer.json` (Navigator layer format 4.5), filtered by catalog domain. `attack-layer.json` stays and equals the Enterprise layer.
- `-ImportEvidence <folder>`: offline import of facility, network, identity and backup inventory from `import.json` (format `vsat-import/1`) and the CSV or JSON files it lists, plus native NetBox list exports and Redfish `Managers`, `Systems` and `Chassis` exports. VSAT never calls those APIs. 27 record kinds, from sites and racks to PDUs, firewall rules, backup vaults, services and redundancy groups. New coverage domain `facility-import`. Schemas in `data/import-schemas/`.
- Records from different sources with the same serial number or UUID are listed in `importCandidates`; nothing is merged on IP address or name.
- `twin.json`: a dependency twin of collected and imported assets with typed edges (`runs-on`, `depends-on`, `feeds-power`, `cools`, `managed-by`, `authorized-for`, `routes`, `enforces`, `backed-up-by`, `observed-flow`), sites, services with criticality and RTO/RPO, redundancy groups, gaps and conflicts. A dependency on something no file describes is an `unknown` node with a gap. `authorized-for` comes only from identity records, never from connectivity.
- `-Scenario <file>` (format `vsat-scenario/1`): offline what-if over the twin. Remove nodes, dependency edges or imported firewall rules and get every affected node with `known`, `possible` or `unknown` impact, reasons, alternates, redundancy, recovery and RTO gaps. Every result is labeled `simulated`. Cooling loss is always `possible` pending facility engineer review; an unknown edge never gives known impact. Writes `scenarios.json`.
- Remediation plan: every evaluated run writes `plan.json` and `plan.csv` (format `vsat-plan/1`). Failing findings with one of 10 data-only templates get a simulated before and after, the patch, techniques before and after, dependency risks (`backup-path-cut`, `change-window`), the work package owner, window and rollback, and a ranked score. VSAT never applies a plan.
- `-Plan <file>`: checks an earlier `plan.json`. An item is `closed` only when every validator rule passes on evidence collected after the plan; otherwise `open` with a reason, or `unsupported`.
- Rule `RW-IMPORT-FW-BACKUP` (ransomware readiness, high): the imported firewall policy must deny every blast-radius entry point access to each imported backup vault. It applies only to imported `backup-vault` records. 202 rules in total.
- Report page **ATT&CK**: one matrix per domain with tactic columns in catalog order, cell states in words, every mapping with its status in the detail panel, and the 706 and 104 tiles titled catalog size.
- Report page **What-if and plan**: scenarios with their facts, modeled steps, assumptions and affected nodes, and the plan items with simulated before and after, risks, work package, score breakdown and closure. Its `plan.json` and `plan.csv` downloads are built from the plan inside the report.
- Parser fuzzing (`tests/Fuzz.Tests.ps1`): 500 cases each for nine readers (import CSV, JSON, NetBox and Redfish files, `import.json`, scenario and plan files, plan templates and evidence packages); 0 crashes on every edition.
- Benchmark (`build/New-SyntheticEstate.ps1`, `perf` job): measured numbers are in [docs/limitations.md](https://github.com/NextSecurity/VSAT/blob/master/docs/limitations.md).
- Report page **Dependencies**: the twin filtered by site, zone, service, dependency kind and provenance, with unknown edges dashed and labeled "unknown".
- `evidence-manifest.json` (format `vsat-evidence-manifest/1`), written once before the zip, inside it and beside it: separate digests for raw evidence, normalized facts, results, the ATT&CK catalog and the rules, every zipped file with its SHA-256, collection failures, sign-offs, classification and access restriction. The redacted package gets its own manifest naming the parent manifest's SHA-256 and the redaction method, with no reverse map.
- `-SignEvidence <key>`: signs a statement holding the evidence manifest's SHA-256, the signer's clock time (asserted, not trusted) and the key fingerprint with your own Ed25519 or ECDSA P-256 key through `ssh-keygen -Y sign` (namespace `vsat-evidence`). Writes `<zip>.sig` and `<zip>.sigstatement.json`; the zip and receipt do not change. Also signs the redacted package with `-Redact`.
- `-VerifyEvidence <zip>` and `-TrustedSigners <allowed_signers>`: checks every zip entry against the evidence manifest and the signature, writes `verify.json`, prints `Signature:` and `Assessment status:` as separate lines, then replays the package. Exit `0` trusted, `2` unsigned, legacy or self-asserted, `3` on any failure (nothing replayed); never `1`. Key validity is checked at the package's `createdUtc`. A `<zip>.tsr` timestamp token is listed, not checked.
- Signed manual attestations in `-ImportEvidence` (`<file>.sig`, namespace `vsat-attestation`): records show `signed-trusted`, `signed-self-asserted` or `unsigned`.
- Report page **Evidence**: digests, collection failures, sign-offs, provenance, how to verify, and the signature only when a `-VerifyEvidence` run checked it.
- Replayed packages carry `provenance.state`: `legacy-unsigned` (2.x), `manifest-unsigned` (3.0, not verified) or `signed` (after `-VerifyEvidence`).
- Crosswalk: Commission Implementing Regulation (EU) 2024/2690 (rows derived from the NIST SP 800-53 rows, all `proposed`), a CyFun entry with 0 controls (no license to redistribute its IDs was confirmed) and NIST SP 800-82 Rev. 3 with the Rev. 4 draft as non-binding guidance. New mapping status `reviewed`, which needs a reviewer and a review date.
- Release files get a signed build provenance attestation (`actions/attest-build-provenance`, pinned by commit SHA). Check it with `gh attestation verify vsat.ps1 --repo NextSecurity/VSAT` on a connected machine.

### Changed

- Evidence schema `3.0` for new collections and results. The reader accepts schema 2.x and 3.x. VSAT 2.8 cannot replay 3.0 packages: it refuses evidence schema 3.0, which every package VSAT 3.0 collects carries.
- Port 22 alone now gives generic T1021 plus an evidence gap (`attackNeedsEvidence`) instead of T1021.004. T1021.004 needs a collected service fact that shows SSH running.
- Blast-radius edges carry every matching technique in `attackMappings`; the primary `attack` label is kept.
- Two uplinks or two NSX edge nodes no longer count as redundancy: failure-impact `redundancy` reads `unverified` unless a group is declared. The observed count is kept in `reason`.
- `data/attack/edge-techniques.json` is replaced by `data/attack/mappings.json`.
- Evidence keeps the 2.x relationship names and adds five types (`feeds-power`, `cools`, `backed-up-by`, `authorized-for`, `observed-flow`). The twin reads `depends` as `depends-on` and reverses `manages` to `managed-by`.
- Layer descriptions say configuration audit, no detection validation, and that every mapping is proposed until reviewed.
- Crosswalk edition and source references moved from ATT&CK v19.2 to v20.1.
- The compliance note says the control matrix is not an audit opinion.
- Canonical JSON and the ATT&CK catalog load are faster, with byte-identical output.
- The built-in demo evidence is written at schema `3.0` by tool `3.0.0`. Its findings are the same as in 2.8.0 (exit `1`, 79 FAIL); it has no imported records, no scenario and no zone with an OT Purdue level.

### Security

- A package with duplicate entry names (for example two `evidence.json`) is refused with exit `3`. 2.x read the last one.
- Import files are bounded (32 MiB checked before reading, 200 000 rows, JSON depth 32 checked before parsing; every limit is in docs/limitations.md), paths must stay inside the import folder, and a file holding a private key, an `Authorization` value, an AWS key ID or a non-empty password, token or similar field is rejected whole. A rejected file makes the run exit `2`, except under `-CollectOnly`, which still exits `0` (its replay exits `2`).
- `-Redact` pseudonymizes import owners, approvers, attesters and contacts, record IDs, serial numbers, e-mail addresses, `gapOwner`, and scope exception owners and approvers. Sign-off reviewer names, which 2.x left in the redacted copy, are now pseudonymized too.
- `ssh-keygen` is the only process the new modules start, from one function, by absolute path, with VSAT-quoted arguments and a 60 s timeout. An AST test enforces it. Key and `allowed_signers` paths are resolved before use and never written to an output.
- Threat model rows T15 (imported files), T16 (evidence signing and verification), T17 (the `ssh-keygen` call), T18 (scenarios) and T19 (plans).
- Package reader errors on a damaged zip, an unreadable entry or invalid JSON are VSAT messages instead of raw .NET exceptions (fuzz findings).

## [2.8.0] - 2026-12-16

Adds progress with step timings, a guided start and NSX user name guidance. Fixes a crash when no console input handle is available, a misleading summary after an aborted run, server addresses pasted as URLs, and TLS 1.2 on Windows PowerShell. Windows PowerShell 5.1 is now supported and tested in CI; PowerShell 7.4+ is recommended.

If you ran an older VSAT in the same PowerShell window, open a new window before running 2.8 (the TLS helper type is cached per session).

### Added

- Progress on every CLI run (`-Cli`, `-Guided`, `-Demo -Cli`, `-Replay`). Each finished step prints one line with its status, object count and duration. On PowerShell 7 in a terminal, a live line shows the running step, items done, elapsed time, an ETA once items are counted, and step N of T, where T counts the collectors and the analysis and writing steps after them. A `Step timings` table with a `Total` prints before the receipt code, which stays the last line. Redirected process output, `NO_COLOR`, `TERM=dumb`, hosts other than the PowerShell console and Windows PowerShell 5.1 get plain lines with no escape codes. Set `NO_COLOR=1` before capturing a console run with `*>` or `Start-Transcript`. Timings are shown only, never stored in the evidence or results.
- `-Guided` (implies `-Cli`): asks for the vCenter and NSX addresses, shows each certificate's trust status and SHA-256 fingerprint, and pins untrusted certificates only after you type `YES`. Then it asks for credentials and runs. Exit code `4` when you do not confirm, `3` when certificates cannot be checked or an address cannot be reached, or when there is no interactive console. `-Guided` covers vCenter and NSX; with Hyper-V or KVM targets it exits `3` and points you to `-Cli`.
- NSX login: `DOMAIN\user` is converted to `user@domain` only when `DOMAIN` is the current Windows session's domain (`USERDOMAIN`) and its DNS name (`USERDNSDOMAIN`) is known. The log records that a conversion happened, without names. An HTTP 403 on login now reads `NSX rejected the login. Check the password and the user name format: ...` and names the accepted formats and the Auditor role.
- Windows PowerShell 5.1 support. CI runs the test suite (except the STIG and CIS importer tests, which are build tools) and the demo smoke test on Windows PowerShell 5.1. `-Doctor` reports 5.1 as supported and recommends PowerShell 7.4+. Progress on 5.1 prints plain lines.
- `docs/quickstart.md`: a step-by-step field guide from installing PowerShell to sending the package to the auditor, with a troubleshooting table.
- `tests/integration/Invoke-IntegrationTest.ps1 -LabOnly` starts the simulated lab (govmomi vcsim and a mock NSX Manager) for demos, sized with `-LabClusters`, `-LabHosts` and `-LabVms`, and prints a ready-to-run VSAT command.

### Changed

- The vCenter and NSX credential prompts and the UI user name hints show the accepted user name formats.

### Fixed

- `-Cli` live collection no longer aborts with `Exception setting "TreatControlCAsInput": "The handle is invalid."` when there is no console input handle (redirected input, ISE, remote session, some launchers). VSAT now logs the condition at debug level, keeps collecting, and puts the Ctrl+C mode back as it found it.
- When a live run aborts, the summary now lists each endpoint you supplied with the abort reason. Before, it said `No endpoints were supplied`, because endpoints were only registered while connecting.
- `-Server` and `-NsxServer` now accept `https://host[:port][/]` and comma lists passed through VSAT.cmd; pin keys use the same normalized form.
- Windows PowerShell 5.1: the TLS helper failed to compile, so certificate pinning was unavailable. It now compiles on .NET Framework 4.7.1 or later, and on an older framework VSAT says so in the log, turns pinning off and still checks certificates against the Windows trust store.
- On Windows PowerShell 5.1, VSAT adds TLS 1.2 for NSX and vCenter connections and for the certificate probe (`-Doctor`, pin check). Nothing is removed and certificate validation is unchanged; PowerShell 7 keeps the OS default. `-TrustedThumbprint` accepts several `host=SHA256HEX` pins as one comma list, as VSAT.cmd passes them.

## [2.7.0] - 2026-09-27

Adds the **Audit pack**: one control matrix across frameworks, with sign-offs and exceptions, ready to hand to an auditor.

### Added

- `-AuditPack` (live runs, `-Demo` and `-Replay`) writes `audit-pack/`: `control-matrix.csv`, a standalone `control-matrix.html`, `signoffs.csv`, `exceptions.csv`, a copy of the evidence package and a manifest with the SHA-256 of every file and the package receipt.
- Framework mappings for all 201 rules: NIST SP 800-53 Rev. 5, IEC 62443-3-3 system requirements, MITRE ATT&CK mitigations and DISA STIG for vSphere 8 (ESXi, vCenter, virtual machine), matched by exact setting names from the published DISA package. Mappings carry IDs and VSAT's own wording only, with a review status (`proposed` or `verified`).
- CIS with your own license: `build/Import-CisMapping.ps1` imports a licensed CIS benchmark; VSAT ships no CIS content.
- Scope key `signoffs` for manual checks, and exception fields `approver`, `compensatingControl`, `ticket` and `expires`.
- A Compliance page in the report with a framework selector, the matrix and both registers.
- Control states stay separate: `satisfied`, `not-satisfied`, `partial`, `not-assessed`, `manual-open`, `manual-signed-off`, `excepted`. Missing evidence is always `not-assessed`.
- End-to-end test and CI smoke step covering blast radius, change timeline, receipt, ransomware readiness, AI workloads and the audit pack together.

### Changed

- CIS and Security Configuration Guide IDs carried over from VSAT 1.x are labeled `legacy-unverified`.

## [2.6.0] - 2026-09-27

Adds **AI & GPU isolation** across VMware, Hyper-V and KVM.

### Added

- Ten rules in the new non-mandatory domain `ai-infra`: `AI-IOMMU-OFF`, `AI-IOMMU-IR`, `AI-ACS-OVERRIDE`, `AI-IOMMU-GROUP-SHARED`, `AI-GPU-SHARED-NO-MIG`, `AI-SRIOV-HOST`, `AI-SHARE-WORLD`, `AI-SHARE-SMB`, `AI-SHARE-PLAINTEXT`, `AI-K8S-CP-EXPOSED`.
- Read-only accelerator and storage evidence: ESXi PCI passthrough, graphics and SR-IOV; Hyper-V GPU partitioning, assignable devices, SR-IOV switches and SMB shares; KVM kernel command line, IOMMU groups, mediated devices, `nvidia-smi` MIG state (when installed), NFS exports and mounts; accelerators on every VM.
- Scope key `aiWorkloads` with roles (`k8s-control-plane`, `k8s-worker`, `training`, `inference`, `dataset-store`, `model-registry`). Control planes, model registries and dataset stores become blast-radius crown jewels.
- Findings on hosts list the AI workloads they affect. MITRE ATLAS techniques on the model and dataset storage rules.
- An AI infra page in the report. Work packages `WP-AI-ISOLATION` and `WP-AI-STORAGE`.

## [2.5.0] - 2026-09-27

Adds **Ransomware readiness**: could one stolen account encrypt every hypervisor, and the backups too?

### Added

- Scope key `backupSystems`: declared backup systems become blast-radius crown jewels.
- Three rules in the new non-mandatory domain `ransomware-readiness`: `RW-BACKUP-REACHABLE` (an attacker path reaches the backup system), `RW-BACKUP-COLOCATED` (it runs in the same cluster or on the same host as production), `RW-BACKUP-SHARED-ADMIN` (production hypervisor admins also administer its host).
- "One account reach": for every account, how many hypervisor hosts it administers across VMware, Hyper-V and KVM, worst first.
- 20 existing rules tagged as ransomware-relevant (patching, execInstalledOnly, acceptance level, ESX Admins group, lockdown, SSH/shell/SLP, remote syslog, backups, admin rights).
- A Ransomware page in the report and a summary card in the local UI.
- Work package `WP-RANSOMWARE`.

### Fixed

- Report cards in the same row line up, and severity labels on the overview are no longer clipped.

## [2.4.0] - 2026-09-27

Adds **Audit integrity** for audits the customer runs with their own rights: the auditor can see what changed during the engagement and prove the evidence package is the one from the session.

### Added

- Change timeline from the platforms' own history since the engagement started: vCenter/ESXi events, NSX "last modified" data, Windows event logs on Hyper-V hosts, and file changes, package history and logins on KVM hosts. `-EngagementStart <yyyy-MM-dd>` sets the window (default 30 days, up to 180).
- "Changed during engagement" on findings whose setting or service changed inside the window. The result itself is unchanged.
- Earlier-runs detector: earlier sign-ins by the account VSAT uses.
- Coverage domain `change-history` (non-mandatory): reports when a platform's history starts after the engagement start, when logs were full or cleared, or when reads were denied.
- Receipt code `VSAT-XXXX-XXXX-XXXX-XXXX` at the end of every run, derived from the evidence package hash. `-Replay <zip> -Receipt <code>` verifies it; a mismatch exits with code 3.
- `-CollectOnly`: writes only the evidence package, collection log and manifest, and shows the receipt instead of findings.
- `changes.csv` and an Engagement timeline section on the report's Changes page.

### Fixed

- `-Replay` without `-ScopeFile` no longer fails on an empty scope.

## [2.3.0] - 2026-09-27

Adds **Blast radius**: pick a compromised account or VM and see what an attacker reaches across VMware, NSX, Hyper-V and KVM, and which fixes break the most paths.

### Added

- Blast radius analysis in every run: a cross-platform security graph built from collected evidence (admin rights, VM placement, NSX firewall decisions, shared virtual switches, management networks) with a deterministic path search and a ranked fix list. The report and the local UI get a Blast radius page with a radial map; ticking a fix shows the paths it breaks.
- Hops VSAT cannot verify are listed as "collect this to confirm" and are never ranked.
- MITRE ATT&CK techniques on every graph hop and rule, from a pinned offline ATT&CK catalog. Every run writes `attack-layer.json` for the ATT&CK Navigator.
- OT/ICS segmentation lens: give scope zones a Purdue level and six rules (`OT-*`) check that OT and IT workloads do not share hosts, virtual switches, management planes, admin accounts or network paths. Virtualization layer only.
- Scope file keys `entryPoints`, `identityDomains`, `identityGroups`, `credentialStores` and `zones[].purdueLevel`.
- VMware 9.x: vCenter, ESX and NSX 9.0/9.1 advisory and lifecycle data, version-gated rules (checks for components removed in ESX 9.0 report not applicable), and detection of both `VCF.PowerCLI` and `VMware.PowerCLI` installs.
- One-command start that downloads `vsat.ps1`, verifies it against `SHA256SUMS.txt` and runs the demo, with a pinned-version variant.
- Canonical JSON serialization and hashing for deterministic evidence digests.

### Changed

- Evidence and results schema `2.3` (additive; 2.0–2.2 packages still replay).
- CISA KEV labels apply per CVE instead of per advisory.
- The report and local UI header is a single compact row.
- The release has three files: `vsat.ps1`, `SHA256SUMS.txt` and the optional offline builder ZIP (with the SBOM and dependency lock inside). The sample report and evidence moved to the website demo.
- `vsat.ps1` embeds its rules, data and report assets as plain text instead of base64, so every line is readable. `docs/security-review.md` explains what to download, how to verify it and what the script does.
- A host that vCenter cannot reach no longer aborts collection; its checks report `UNKNOWN`.

## [2.2.0] - 2026-09-23

Adds **KVM/libvirt** as the third audited platform.

### Added

- KVM collection (`-KvmServer`, `-KvmUser`) by running a read-only POSIX shell collector over SSH with key authentication (`BatchMode`) and strict host-key checking; host keys can be pinned per endpoint with `-TrustedThumbprint "host=SHA256:<base64>"`.
- Air-gapped workflow: `-ExportCollector kvm` writes `vsat-kvm-collect.sh` (virsh always `--readonly`, domain XML without `--security-info` so console passwords are never collected, no writes); import its output with `-KvmEvidence`.
- 23 KVM rules (`KVM-*`) across three new domains (hosts, VMs, virtual networks): package update age and OS lifecycle, sVirt (SELinux/AppArmor), unauthenticated libvirt TCP, QEMU running as root, VNC TLS/loopback, seccomp, Secure Boot, host firewall, SSH root/password login, libvirt group review, nested virtualization, per-VM seclabel, network-exposed consoles, host device passthrough, TCP serial consoles, USB redirection, nwfilter anti-spoofing, guest Secure Boot/vTPM, snapshot age, open-forward networks.
- Hyper-V, KVM and VMware can be assessed together in one run and one report.

### Security

- Untrusted XML from collector output is parsed with DTD processing prohibited and no resolver (XXE-safe); malformed or unsafe documents become `ERROR` evidence, never passes.

### Fixed

- CLI runs without vSphere targets, and runs with an empty remediation worklist, no longer fail.

## [2.1.0] - 2026-09-23

Adds **Microsoft Hyper-V** as the second audited platform.

### Added

- Hyper-V collection (`-HyperVServer`, `-HyperVCredential`) through one read-only collector script executed over PowerShell remoting (Kerberos/Negotiate, or `https://host` for WinRM over HTTPS) or locally (`localhost`). Collects host OS/build, update age, VBS/HVCI/Credential Guard, Secure Boot, TPM, Windows Firewall, SMB, services, RDP NLA, live migration, Replica, local/Hyper-V admin groups, failover cluster, virtual switches and per-VM security, firmware, adapters (MAC spoofing, DHCP/router guard, mirroring, VLAN mode), integration services, checkpoints and devices.
- Air-gapped workflow: `-ExportCollector hyperv` writes `vsat-hyperv-collect.ps1` (Windows PowerShell 5.1 compatible, `Get-*`/CIM reads only); import its JSON with `-HyperVEvidence`.
- 32 Hyper-V rules (`HV-*`) across three new mandatory-when-in-scope domains: Hyper-V hosts, virtual machines and virtual switches.
- Verified OS lifecycle snapshot `data/os-lifecycle.json` (Windows Server 2012 R2–2025, RHEL, Rocky, AlmaLinux, Ubuntu, Debian, Proxmox VE) with official sources.
- Failure-impact modeling for Hyper-V: clustered VMs restart on other nodes, non-clustered VMs are an outage.
- Platform-neutral work packages (`WP-HOST-HARDENING`, `WP-HOST-SERVICES`, `WP-HOST-ACCESS`).

### Changed

- Coverage domains are platform-aware: VMware domains (and NSX) are `NOT_APPLICABLE` when no VMware endpoints are in scope; Hyper-V domains are mandatory whenever Hyper-V endpoints are in scope.

### Fixed

- The analysis pipeline no longer fails when a run produces zero findings (for example when every host collection fails); coverage is reported as `INCOMPLETE`.

## [2.0.0] - 2026-09-23

This is a full rewrite of VSAT.

### Breaking

- Replaced the 1.x console script. The new `vsat.ps1` is built from modular sources under `src/`, `rules/`, `data/` and `assets/` by `build/Build-Vsat.ps1`. The 1.x script is preserved unchanged at `legacy/vsat-1.x.ps1`.
- **PowerShell 7.4+ is required.** Windows PowerShell 5.1 is not supported.
- Results use six states: `PASS`, `FAIL`, `MANUAL`, `NOT_APPLICABLE`, `UNKNOWN` and `ERROR`. The 1.x passed/failed/unknown console counters are gone. Several 1.x "passed" outcomes now show up as `UNKNOWN` or `NOT_APPLICABLE` (see [docs/migration-from-1x.md](docs/migration-from-1x.md)).
- Exit codes now carry meaning: `0` complete with no failing automated controls, `1` complete with findings, `2` incomplete or unknown mandatory coverage, `3` fatal, `4` canceled.
- **NSX is a mandatory domain.** If NSX is detected but not assessed, the run is `INCOMPLETE: NSX NOT ASSESSED` with exit code `2`.
- The `vsat.log` file in the script directory has been replaced by `collection.log` and structured outputs in an output folder (`-OutputPath`).
- `vmware/patches.json` has been replaced by the dated advisory snapshot `data/advisories.json`. The old file is kept at `legacy/patches-1.x.json`.

### Added

- A guided local browser UI on `127.0.0.1` with these steps: launch, authenticate, mandatory NSX step, review scope, run, results.
- Terminal mode (`-Cli`) that covers the same mandatory domains and uses the same findings model.
- A readiness check (`-Doctor`) for runtime, modules, output folder permissions, endpoint reachability and TLS trust.
- A built-in synthetic demo lab (`-Demo`) that needs no connectivity.
- Evidence-first data model (schema `2.0`). Each fact records its own collection status (`ok`, `absent`, `denied`, `error`, `unsupported`). Assets have stable IDs namespaced by endpoint, and relationships record provenance and confidence.
- Coverage for seven domains: vCenter, ESXi hosts, clusters, VMs, virtual networking, NSX and storage & recovery. Each domain gets a coverage state (`ASSESSED`, `PARTIAL`, `INCOMPLETE`, `UNKNOWN`, `NOT_APPLICABLE`, `REVIEW`).
- NSX collection through the Policy/Manager REST API: manager, fabric, segments, gateways, distributed and gateway firewall, groups and realization, all read-only.
- Evaluation profiles `standard` and `strict` (`-Profile`).
- A credential-free scope file (`-ScopeFile`) for endpoints, exclusions, native VLANs, authorized collectors, critical assets, zones and time-limited exceptions.
- Outputs: standalone offline `report.html` with interactive topology, `results.json`, `evidence.json`, `findings.csv`, `worklist.csv`, `collection.log`, `manifest.json` (SHA-256) and the evidence package `assessment.vsat.zip`.
- **Drift** against a previous evidence package (`-Baseline`), showing new, resolved, changed and unassessed items and asset/NSX rule changes.
- **Explainable potential attack paths** inferred from configuration, with rule-level explanations, prerequisites and uncertainty. Also privilege paths and chokepoint ranking.
- **Failure-impact explorer**, a configuration model of which workloads depend on a host, uplink, datastore, VDS or NSX Edge/Tier-0.
- **Remediation work packages** grouped by corrective action and team, with impact, maintenance-window, rollback and validation guidance.
- **Collect-once replay** (`-Replay`) that re-evaluates saved evidence offline without credentials, and **redacted sharing** (`-Redact`) that uses consistent pseudonyms and preserves graph relationships.
- Framework references on findings, each with a `mappingStatus`. All CIS mappings in this release are `unverified`.
- A Pester 5 test suite (104 tests) with synthetic fixtures, including regression fixtures for the 1.x defects listed under Fixed, NSX coverage-state scenarios, read-only guards, local-server security, injection and archive-safety cases.
- A protocol-level integration test (`tests/integration/`) against the govmomi vcsim vSphere simulator and a mock NSX Manager over pinned TLS; it runs in CI. It found and fixed several collector defects before release. A simulator is not a supported product version.
- A dated, source-verified advisory and lifecycle snapshot (`data/advisories.json`, 2026-09-23): VMSA-2024-0012, -0013, -0019, VMSA-2025-0004, -0012, -0013 and VMSA-2026-0006, with fix lines selected per update level.
- A connected-side offline package builder (`build/New-OfflinePackage.ps1`) pinned to PowerShell 7.6.6 LTS (SHA-256 verified) and PowerCLI Core/Storage 13.5.1; verified to produce a complete package that loads PowerCLI from `./modules`.
- Release automation: reproducible build check, CI on Windows and Linux, SPDX SBOM, `SHA256SUMS.txt`, sample synthetic report and evidence package.
- Documentation, community files, branding and a GitHub Pages site.

### Changed

- Patch assessment now evaluates product and build against dated advisory ranges instead of comparing package versions.
- Findings include observed and expected values, evidence references, rationale, mitigation, validation, rollback and limitations.
- Priority scoring shows its reasons and keeps findings, coverage and evidence confidence as separate dimensions. `UNKNOWN` results never raise a score.
- vSphere modules are loaded process-locally from the package's `./modules` folder. VSAT does not install modules globally.

### Fixed

These 1.x defects are covered by regression fixtures:

- **Patch check by static VIB equality.** 1.x compared host packages with a fixed ESXi 7.0.3 list, so any other release or later patch was misreported. 2.0 evaluates product/build against advisory ranges, and unknown builds stay `UNKNOWN`.
- **Lockdown mode read from a boolean.** 1.x compared the boolean `adminDisabled` with the strings `Normal`/`Strict`. 2.0 reads the `HostConfigInfo.lockdownMode` enum (`lockdownDisabled`, `lockdownNormal`, `lockdownStrict`) and applies profile-specific expectations.
- **VDS checks based on object existence.** 1.x treated the presence of a switch or policy object as compliance. 2.0 evaluates the effective security policy for each port group, including port group overrides of switch defaults.
- **Hardcoded native VLAN 1.** 1.x assumed VLAN 1 was the native VLAN. 2.0 returns `UNKNOWN` unless the native VLAN is supplied in the scope file.
- **Zero-object loops reported success.** When 1.x collected nothing, whether because of an empty scope, denied access or a collection failure, it could report a pass. 2.0 returns `NOT_APPLICABLE` only when evidence shows the object type is absent, and `UNKNOWN` or `ERROR` otherwise.

### Security

- **Removed the persistent `Set-PowerCLIConfiguration -Scope User -InvalidCertificateAction warn` change** that 1.x made on every connection. VSAT no longer modifies global or user PowerCLI certificate policy. Untrusted certificates are accepted only per endpoint with `-TrustedThumbprint "host=SHA256"`.
- The local UI listens on loopback only. Each run uses a random token in the URL fragment. Host and Origin are validated, a custom request header defends against CSRF, and no CORS is allowed.
- Secrets are kept in memory only as `PSCredential`, are never accepted on the command line, and are redacted from logs and outputs.
- NSX REST calls go through an enforced method/path allowlist. Only GET requests are allowed, apart from session create and destroy POSTs. Credentials are not sent across redirects.
- Reports use a strict Content Security Policy with script/style hashes and safe DOM rendering. Asset names and tags are treated as untrusted.
- CSV outputs neutralize spreadsheet formulas.
- Evidence ZIP imports are read in memory only (never extracted to disk), enforce entry count, size and compression-ratio limits, reject path-traversal entry names, verify `evidence.json` against the package manifest SHA-256, and refuse unsupported schema versions.
- PowerCLI CEIP telemetry is disabled for the VSAT process only (session scope); user settings are untouched.
- The local report route requires an `HttpOnly; SameSite=Strict` session cookie in addition to loopback Host/Origin validation.
- Output files get restrictive permissions where the platform supports it.

### Deprecated / Removed

- Removed the `Ensure-*` console functions and their colored console output.
- Dropped support for Windows PowerShell 5.1. The 2.0 runner target is Windows x64 with PowerShell 7.4+. Linux and macOS runners are not supported or validated. Linux may be added later as a separately tested package.
- Replaced the 1.x roadmap list (Hyper-V, Citrix, KVM, Proxmox, RHV, Nutanix AHV, Xen) with a focused roadmap in the README: Microsoft Hyper-V and KVM/libvirt are planned next. None of the 1.x roadmap items were ever implemented.

## [1.0.0] - 2023-11-21

### Added

- First release: the VMware vSphere security audit script `vsat.ps1`. It had PowerCLI-based `Ensure-*` checks derived from CIS VMware ESXi benchmark controls, console output and `vsat.log`.
- The static ESXi patch list `vmware/patches.json`.

[Unreleased]: https://github.com/NextSecurity/VSAT/compare/v3.1.0...HEAD
[3.1.0]: https://github.com/NextSecurity/VSAT/releases/tag/v3.1.0
[3.0.1]: https://github.com/NextSecurity/VSAT/releases/tag/v3.0.1
[3.0.0]: https://github.com/NextSecurity/VSAT/releases/tag/v3.0.0
[2.8.0]: https://github.com/NextSecurity/VSAT/releases/tag/v2.8.0
[2.7.0]: https://github.com/NextSecurity/VSAT/releases/tag/v2.7.0
[2.6.0]: https://github.com/NextSecurity/VSAT/releases/tag/v2.6.0
[2.5.0]: https://github.com/NextSecurity/VSAT/releases/tag/v2.5.0
[2.4.0]: https://github.com/NextSecurity/VSAT/releases/tag/v2.4.0
[2.3.0]: https://github.com/NextSecurity/VSAT/releases/tag/v2.3.0
[2.2.0]: https://github.com/NextSecurity/VSAT/releases/tag/v2.2.0
[2.1.0]: https://github.com/NextSecurity/VSAT/releases/tag/v2.1.0
[2.0.0]: https://github.com/NextSecurity/VSAT/releases/tag/v2.0.0
[1.0.0]: https://github.com/NextSecurity/VSAT/commit/5f7eda7dc99e859566b21258a49bdc7147b457e3
