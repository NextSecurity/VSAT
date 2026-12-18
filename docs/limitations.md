# Limitations

This page lists what VSAT does not cover. It is updated with every release.

## Benchmarks and results

- **CIS control IDs** are carried over from the 1.x mapping and carry the `legacy-unverified` mapping status in reports. The technical checks are original implementations.
- **Audit pack mappings** (NIST SP 800-53, IEC 62443-3-3, ATT&CK mitigations, DISA STIG) ship as `proposed`: no reviewer has confirmed them yet, so the control matrix shows them as unverified. DISA STIG rows cover only the vSphere 8.0 ESXi, vCenter and Virtual Machine STIGs and only settings VSAT reads by name. CIS mappings need a licensed reviewer (bring your license). ISO/IEC 27001 is not included. The control matrix is an aid for an auditor, not a certification.
- **VSAT is not certified by, endorsed by or affiliated with CIS, VMware or Broadcom.** A run with no failures does **not** mean compliance with any benchmark or standard.
- "Complete" means every applicable planned check reached a known result. It does not mean every risk was assessed. `MANUAL` controls always need human review.
- Advisory evaluation depends on a dated snapshot. It cannot know about later advisories. Version exposure does not prove exploitability.
- STIG profiles are not currently included. The profiles are `standard` and `strict`.
- **ATT&CK and crosswalk mappings are proposed.** Every mapping from a rule or attack-path edge to an ATT&CK technique, and every EU 2024/2690 row, ships as `proposed` until a named reviewer marks it `reviewed`. Today 0 ATT&CK mapping records are reviewed. CyFun ships with 0 controls because no license to redistribute its IDs was confirmed. NIST SP 800-82 is listed as guidance only.
- **ATT&CK output is a configuration audit with no detection validation.** VSAT reads configuration, not logs, alerts or detections. Telemetry is reported as `missing` (a detection strategy names data components) or `unknown`, never `present`: logs being configured is not detection. The 706 Enterprise and 104 ICS techniques are catalog size (active techniques in ATT&CK 20.1), not coverage. Most techniques have no VSAT assessment route and stay `unknown` with a gap.

## Platforms

- **Runner:** Windows x64 with PowerShell 7.4+ (recommended; the offline package pins PowerShell 7.6.6 LTS) or Windows PowerShell 5.1. CI runs the test suite on Windows with both, and on Linux. Development happens on macOS. Neither Linux nor macOS is a supported assessment runner.
- **Windows PowerShell 5.1:** certificate pinning (`-TrustedThumbprint`, `-Guided`) needs .NET Framework 4.7.1 or later. On an older framework VSAT logs a warning, turns pinning off and still checks certificates against the Windows trust store. Progress prints plain lines only. The CI runner for 5.1 has no PowerCLI, so 5.1 with PowerCLI against a real vCenter is not covered by CI.
- **vCenter sign-in:** user name and password only. Logins through an external identity provider with MFA (AD FS, Entra ID, Okta, Ping) are not supported; use a local SSO account. NSX directory users must sign in as `user@domain`.
- **vSphere:** targets 8.x and 9.x as modern, and 7.x as legacy. Older versions and historical ESX are inventoried where possible and marked with legacy or manual coverage.
- **NSX:** targets modern NSX via the Policy/Manager API. NSX-V and unsupported versions are reported as such and get manual coverage. NSX Federation (Global Manager), projects and VPCs are not currently modeled.
- **Hyper-V:** Windows Server 2016–2025 hosts over PowerShell remoting or an exported collector script.
- **KVM/libvirt:** Linux hosts over SSH or an exported collector script.

## Scope of assessment

- Guest operating systems are not assessed. Guest metadata and virtual hardware are inventoried only.
- vCenter appliance OS and database hardening is not assessed from inventory. Appliance and SSO checks may be `UNKNOWN` with read-only rights.
- Physical network visibility is limited to LLDP/CDP immediate neighbors. Switches, firewall rules, routes and other inventory can be added from exported files with `-ImportEvidence`; VSAT does not read network devices itself.
- External backup products are not audited. A snapshot is not proof of a backup, and a successful job is not proof of a restore.
- IDS/IPS and licensing-dependent NSX features are inventoried where exposed. A missing license is reported as a capability gap, not a violation.

## Imports

- **Files only.** `-ImportEvidence` reads exported files. VSAT never calls NetBox, Redfish, a DCIM, a BMS or any other system, never talks to field devices or controllers and never polls OT networks.
- **Supported formats:** the VSAT canonical format (`vsat-import/1`, CSV or JSON) for every record kind, a NetBox export of `dcim/sites`, `dcim/racks`, `dcim/devices`, `dcim/power-feeds`, `dcim/power-ports` and `ipam/prefixes` list responses, and a Redfish export of `Managers`, `Systems` and `Chassis` with members expanded. Fixtures cover these shapes; no particular NetBox or Redfish product version has been tested. Any other source must be mapped to the canonical format by you.
- **Limits:** 64 files, 32 MiB and 200 000 rows per file, JSON nesting depth 32, 4096 characters per field. A file over a limit, malformed or holding a secret is rejected whole; a paged or partial native export is rejected too. Measured: a 30 MiB file imported in 8.8 to 27.9 s (canonical JSON) and 10.5 to 43.8 s (NetBox), the slowest on Windows PowerShell 5.1 (GitHub-hosted CI runners, `Slow` tests in `tests/Import.Tests.ps1`).
- **-CollectOnly import gap.** A rejected import file makes a normal run exit `2`, but a `-CollectOnly` run still exits `0`. The package records the rejected file and its replay exits `2`.
- **Imported data is what the customer exported.** VSAT checks shape, size and secrets, not whether the export is current or true. Each record keeps its source, collection time, owner and approver.
- **No merge on name or IP.** Two records are the same node only when an approved `reconcile` entry names them and both carry the same serial number or UUID.

## Analysis features

- **Attack paths** are *configuration-inferred*. They ignore guest firewalls, upstream ACLs and runtime state that VSAT did not collect, and they list this as uncertainty. They are not proof of reachability or exploitability.
- **Blast radius** paths are configuration-inferred like attack paths. Group nesting, stored credentials and hops VSAT cannot read come only from the scope file and are marked operator-declared. Searches are bounded (depth, paths, sources); when a bound is hit the report says so. On a synthetic graph of 10,000 VMs and 2,000 principals the search finishes in about 9 seconds (PowerShell 7.6, Apple M-series laptop).
- **Scale** was measured on a seeded synthetic estate (`build/New-SyntheticEstate.ps1`: 10,000 assets, 100,000 twin edges, three sites, 277,944 findings) on GitHub-hosted runners with 4 CPUs and about 16 GB of memory. Building the twin, one scenario and the blast-radius search took 9.4 s together on PowerShell 7.6 (Ubuntu) and 30.4 s on Windows PowerShell 5.1, inside the 60-second target. Both searches stopped at their path limit (500 paths), not their time budget, and say so in the output. The whole analysis misses the target: 241 s and a 2.5 GiB peak working set on PowerShell 7.6, 905 s and 2.3 GiB on Windows PowerShell 5.1, against 60 s and 2 GiB. Rule evaluation takes most of that time (159 s and 678 s when run alone). The remediation plan adds 1.3 s and 3.2 s; no failing finding in this estate has a plan template, so that is its fixed cost, and an estate with many plan items takes longer. The peak covers the whole test process. A run on an 8-core, 16 GB lab machine is still pending.
- **OT segmentation lens** covers the virtualization layer only. It depends on the Purdue levels you declare; without them it is `NOT_APPLICABLE`. OT networks, industrial protocols and field devices are not assessed.
- **Ransomware readiness** is based on configuration only. Backup systems are the assets you declare in `backupSystems`. VSAT does not check the backup product itself: immutability, offline or air-gapped copies, retention, repository storage and whether restores work are not assessed. One-account reach counts only rights VSAT collects (vCenter permissions, Hyper-V local groups, KVM admin groups). AD group nesting counts only when you declare it in `identityGroups`.
- **AI & GPU isolation** reads configuration only: IOMMU and interrupt remapping come from `/sys` and `/proc/cmdline` (interrupt remapping is read from the Intel VT-d capability register, so AMD KVM hosts report `UNKNOWN`), ESXi IOMMU state is inferred from active passthrough, MIG mode needs `nvidia-smi` already installed on the KVM host, and PCIe ACS bits are hidden from an unprivileged `lspci`. SMB checks read share permissions, not NTFS permissions. Kubernetes itself (RBAC, admission, pod security) is not assessed; `AI-K8S-CP-EXPOSED` is configuration-inferred reachability of declared control-plane VMs.
- **Failure impact** is a configuration model. It does not prove failover behavior, and physical redundancy is often `unknown`. VSAT performs no failure injection. Two uplinks or two NSX edge nodes do not prove redundancy: failure-impact `redundancy` reads `unverified` unless a redundancy group is declared (an imported `redundancy-group` record with mode `any` that lists the component). The observed count stays in `reason`. HA-based host redundancy is read from cluster configuration and is unchanged.
- **Engagement timeline** shows only changes the platforms recorded themselves, inside their retention: vCenter events (up to 50,000 per run), NSX objects' last modification (earlier edits of the same object are not visible), the Hyper-V host's System, Security, firewall and VMMS event logs (the Security log needs Event Log Readers), and on KVM file modification times (latest write only), the current package history log (rotated logs are not read) and `last` login records. Changes made directly on an ESXi host that vCenter did not see, in guest operating systems or on physical devices are not visible. Log clearing and short retention are reported as a history gap, not hidden. Packages from before VSAT 2.4 have no change history (`change-history` `UNKNOWN`).
- **Receipt codes** identify a package; they are not signatures and do not prove who produced it. Use `-SignEvidence` for a signature.
- **Evidence signatures** prove that the package is unchanged and that the signer held the key. They do not prove that the assessment is complete or that the source systems reported the truth. The signing time comes from the signer's clock and is asserted, not trusted. Key validity in `allowed_signers` is checked at the package's `createdUtc`, which the package maker writes, so remove a key you no longer trust. A timestamp token (`<zip>.tsr`) beside the zip is listed with its SHA-256, not checked. `-CollectOnly` packages have no evidence manifest and cannot be signed; sign the replayed package.
- **Dependency twin** shows only what was collected or imported. A dependency nobody exported is missing, and a dependency named in a record but not described anywhere shows as `unknown`.
<!-- TODO Task 9: scenarios are simulation, not prediction; cooling and power results need facility engineer review -->
<!-- TODO Task 11: plan overlay limits (a simulated change is never reported as fixed) -->
<!-- TODO Task 18: measured performance numbers and hardware -->
- **Drift** needs evidence packages written with a compatible schema. Findings whose evidence has disappeared are shown as `unassessed`, not `resolved`.
- **Traceflow and other active verification** are not implemented. The audit is passive.
- **Topology exports** (SVG/PNG) and the print layout are implemented in the standalone report; very large graphs are capped per expansion level to stay responsive.

## Security

- PowerShell cannot guarantee that secrets are wiped from memory (see [threat-model.md](threat-model.md#residual-risks)).
- Loopback is not an authentication boundary. Run VSAT on a trusted, single-user machine.
- Evidence hashes show changes to outputs. On their own they are not signatures (add `-SignEvidence`), and they do not prove what the source systems reported was true.
- Encryption of evidence packages is not implemented. Protect outputs with your own controls.
