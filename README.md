<p align="center">
  <img src="site/assets/logo.svg" alt="VSAT logo" width="96" height="96">
</p>

<h1 align="center">VSAT: Virtualization Security Audit Tool</h1>

<p align="center"><strong>New here?</strong> Follow the <a href="docs/quickstart.md">quick start</a>: install, verify, check readiness, run, send the results.</p>

<p align="center">
  <strong>Read-only security assessment of the virtualization layer: VMware vSphere with NSX, Microsoft Hyper-V and KVM/libvirt.<br>
  For connected networks and air-gapped IT/OT enclaves. One command, no agents, no internet, no changes to the target.<br>
  You get an evidence-backed report with topology, attack paths, blast radius and fixes ranked by impact.</strong>
</p>

<p align="center">
  <a href="https://nextsecurity.github.io/VSAT/">Website</a> ·
  <a href="https://nextsecurity.github.io/VSAT/demo/report.html">Demo report</a> ·
  <a href="docs/quickstart.md">Quick start</a> ·
  <a href="docs/usage.md">Usage</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="SECURITY.md">Security</a>
</p>

<p align="center">
  <img src="site/assets/screenshot-overview.png" alt="VSAT report overview showing coverage by domain, prioritized findings and an interactive topology map of a synthetic lab" width="900">
  <br><sub>Screenshot of the synthetic demo lab (<code>example.local</code>). No real infrastructure is shown.</sub>
</p>

---

## What's new in 3.0

- **ATT&CK Enterprise and ICS.** The embedded catalog is ATT&CK 20.1 for both domains (706 Enterprise and 104 ICS active techniques: catalog size, not coverage). Every evaluated run writes one Navigator layer per domain and `attack-coverage.json` with numerator and denominator for each measure. Every mapping is proposed by VSAT until reviewed (0 reviewed today). This is a configuration audit with no detection validation.
- **Imported inventory and a dependency twin.** `-ImportEvidence` reads facility, network, identity and backup exports from files (VSAT CSV or JSON, NetBox and Redfish JSON) and never calls their APIs. `twin.json` and the report's Dependencies page show what depends on what, with unknown dependencies drawn as unknown.
- **Signed, checkable evidence.** Every full package (not `-CollectOnly`) carries `evidence-manifest.json`. `-SignEvidence` signs it with your own OpenSSH key; `-VerifyEvidence` checks every file and the signature, then replays the package. A signature proves the package is unchanged and that the signer held the key, nothing more.
- **Offline what-if.** `-Scenario <file>` removes nodes, dependency edges or imported firewall rules from a copy of the twin and lists what is affected, as known, possible or unknown impact. Every result is simulated on the model, not a prediction. Cooling loss always reads possible, pending a facility engineer's review. VSAT contacts no target. Results go to `scenarios.json` and the report's What-if and plan page.
- **Plan-only remediation impact.** Every evaluated run writes `plan.json` and `plan.csv`: failing findings that have one of the 10 plan templates, ranked, each with a simulated before and after, dependency risks, and the owner, change window and rollback of its work package. VSAT never applies a plan. A later run with `-Plan plan.json` marks an item closed only when every validator rule passes on evidence collected after the plan was made.

Upgrading from 2.x: 2.x packages replay with the same findings and exit code. Read [docs/migration-from-2x.md](docs/migration-from-2x.md) for the few changed answers.

### What a run looks like

<p align="center">
  <img src="site/assets/vsat-run.gif" alt="Terminal recording of VSAT collecting from a simulated vCenter and NSX lab: live progress per collector, then step timings and the receipt code" width="900">
  <br><sub>Simulated lab data: govmomi vcsim and a mock NSX Manager on 127.0.0.1, no real infrastructure. The simulator has no esxcli or full NSX scope, so the run ends INCOMPLETE by design.</sub>
</p>

## Who it's for

Security professionals who assess infrastructure that cannot be exposed or changed:

- **Penetration testers, red and blue teams.** Attack paths, blast radius from a compromised account or VM, and a MITRE ATT&CK Navigator layer, all from one read-only run.
- **Security assessors and auditors.** Every finding carries observed and expected values, the evidence it came from, a mitigation, rollback and validation steps. Evidence can be replayed offline and shared as a redacted copy.
- **Defense, government and critical-infrastructure (OT/ICS) teams.** VSAT runs inside isolated enclaves from a portable, hash-verified package. It installs nothing, sends nothing and never writes to the systems it audits.
- **MSSPs and consultancies.** One tool and one report format across VMware, Hyper-V and KVM estates, with baselines to show drift between engagements.

## Download

| Artifact | What it is |
|---|---|
| `vsat.ps1` | **The whole tool in one plain PowerShell file:** engine, rules, local UI and report, all readable text. No binaries, no encoded content. It needs PowerShell 7.4+ (recommended) or Windows PowerShell 5.1, plus PowerCLI for VMware targets. |
| `SHA256SUMS.txt` | SHA-256 of every release file. |
| `VSAT-<version>-offline-builder.zip` | Optional, for networks without PowerShell 7 and PowerCLI: sources, dependency lock, SBOM and a builder that produces a portable Windows package on a connected machine. See [docs/offline-package.md](docs/offline-package.md). |

For your security team: [docs/security-review.md](docs/security-review.md) explains what to download, how to verify it, how `vsat.ps1` is laid out and exactly what it does on a system.

Get releases from the [Releases page](https://github.com/NextSecurity/VSAT/releases).

## One-command start

VSAT is a credential-bearing security tool, so these lines never download and run in a single piped step. Each one downloads `vsat.ps1`, verifies it against the published SHA-256 checksum, then runs it, in that order. Re-running the same line later fetches and verifies whatever is newest.

Windows PowerShell 5.1 is supported and tested in CI (plain progress output); PowerShell 7.4+ is recommended. Certificate pinning on 5.1 needs .NET Framework 4.7.1 or later.

Downloads VSAT, checks it wasn't tampered with, then runs the safe built-in demo (no connectivity needed):

```powershell
# Windows / any PowerShell 7.4+ (recommended)
$u="https://github.com/NextSecurity/VSAT/releases/latest/download";iwr "$u/vsat.ps1" -OutFile vsat.ps1;iwr "$u/SHA256SUMS.txt" -OutFile SHA256SUMS.txt;$h=((gc SHA256SUMS.txt|?{$_ -match '\svsat\.ps1$'}) -split '\s+')[0];if((Get-FileHash vsat.ps1).Hash -ne $h){throw 'checksum mismatch - do not run'};Unblock-File vsat.ps1 -EA 0;./vsat.ps1 -Demo
```

```bash
# Linux / macOS (pwsh installed)
u=https://github.com/NextSecurity/VSAT/releases/latest/download; curl -fsSLO $u/vsat.ps1 -O $u/SHA256SUMS.txt && grep ' vsat.ps1$' SHA256SUMS.txt | (sha256sum -c - 2>/dev/null || shasum -a 256 -c -) && pwsh ./vsat.ps1 -Demo
```

Then, for a real audit: `./vsat.ps1` opens the guided UI on `127.0.0.1`. Credentials are prompted securely and are never typed on the command line.

The `Unblock-File` step clears Windows' Mark-of-the-Web on the download; `-EA 0` makes it a silent no-op on platforms where it does not apply.

### Pin a version (reproducible)

Use these instead of the lines above when you want a specific release rather than always the newest:

```powershell
$v='3.2.0';$u="https://github.com/NextSecurity/VSAT/releases/download/v$v";iwr "$u/vsat.ps1" -OutFile vsat.ps1;iwr "$u/SHA256SUMS.txt" -OutFile SHA256SUMS.txt;$h=((gc SHA256SUMS.txt|?{$_ -match '\svsat\.ps1$'}) -split '\s+')[0];if((Get-FileHash vsat.ps1).Hash -ne $h){throw 'checksum mismatch - do not run'};Unblock-File vsat.ps1 -EA 0;./vsat.ps1 -Demo
```

```bash
v=3.2.0; u=https://github.com/NextSecurity/VSAT/releases/download/v$v; curl -fsSLO $u/vsat.ps1 -O $u/SHA256SUMS.txt && grep ' vsat.ps1$' SHA256SUMS.txt | (sha256sum -c - 2>/dev/null || shasum -a 256 -c -) && pwsh ./vsat.ps1 -Demo
```

### From the PowerShell Gallery

```powershell
# PowerShell 7.4+
Install-PSResource VSAT -Scope CurrentUser
vsat -Demo

# Windows PowerShell 5.1 (in-box PowerShellGet 1.0.0.1 needs TLS 1.2 and the NuGet provider first)
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
Install-PackageProvider NuGet -MinimumVersion 2.8.5.201 -Scope CurrentUser -Force
Install-Module VSAT -Scope CurrentUser
Set-ExecutionPolicy -Scope Process Bypass    # only under Restricted (the Windows client default) or AllSigned; this window only
vsat -Demo
```

The module holds the release's `vsat.ps1` unchanged. `(Get-FileHash (Get-Command vsat).Definition).Hash` must equal the `vsat.ps1` line in that release's `SHA256SUMS.txt`, and `gh attestation verify (Get-Command vsat).Definition --repo NextSecurity/VSAT` works on it. The other two files, `VSAT.psm1` (two lines) and `VSAT.psd1`, are generated at release time and are not attested. They sit next to it in `(Get-Module -ListAvailable VSAT).ModuleBase`, so read them.

Help: `Get-Help (Get-Command vsat).Definition -Full`.

From cmd, cron or CI: `pwsh -c 'vsat -Cli ...; exit $LASTEXITCODE'`, or the exit code collapses to 1.

### More ways to start

```powershell
# Offline package (Windows): extract, then
.\VSAT.cmd

# Or, with PowerShell 7.4+ (recommended) or Windows PowerShell 5.1, and PowerCLI already present
.\vsat.ps1                                  # guided browser UI on 127.0.0.1
.\vsat.ps1 -Demo                            # try it with the built-in synthetic lab, no connectivity needed
```

The guided flow has six steps: **launch → authenticate to vCenter/ESXi → NSX step (mandatory) → review detected scope → run → results**. VSAT prompts for credentials securely. Passwords are never accepted on the command line.

```powershell
.\vsat.ps1 -Server vc01.example.local -NsxServer nsx01.example.local
.\vsat.ps1 -Guided                          # terminal run that checks certificate fingerprints first
.\vsat.ps1 -Cli                             # terminal-only, same mandatory domains
.\vsat.ps1 -Doctor                          # readiness check only
.\vsat.ps1 -Replay .\assessment.vsat.zip    # reopen/re-evaluate evidence offline, no credentials
```

For all parameters, exit codes and output files, see [docs/usage.md](docs/usage.md).

## Mandatory audit coverage

Coverage is organized **by platform, then by domain**. All three platforms can be assessed in one run and one report. Cross-platform checks add 20 more rules: OT segmentation (6), ransomware readiness (4) and AI & GPU isolation (10), 202 in total.

| Platform | Rules | How VSAT reads it |
|---|---|---|
| VMware vSphere + NSX | 127 | Read-only PowerCLI cmdlets; NSX REST through a GET-only allowlist (`-Server`, `-NsxServer`) |
| Microsoft Hyper-V | 32 | Read-only collector over PowerShell remoting or locally (`-HyperVServer`), or offline (`-ExportCollector hyperv` + `-HyperVEvidence`) |
| KVM / libvirt | 23 | Read-only collector over SSH with key auth and a pinned host key (`-KvmServer`), or offline (`-ExportCollector kvm` + `-KvmEvidence`) |

### VMware vSphere + NSX

Every full VMware assessment covers all seven domains. A domain VSAT could not read is reported as `INCOMPLETE` or `UNKNOWN`, never as a pass.

| Domain | What is examined |
|---|---|
| **vCenter** | Build and advisories, SSO/identity and session policy where accessible, roles and inherited permissions, certificates, extensions, services, time, logs, backup configuration |
| **ESXi hosts** | Build vs. advisory ranges, lockdown mode (`HostConfigInfo.lockdownMode`), SSH/shell/DCUI, firewall, services, Secure Boot/TPM where exposed, acceptance level, NTP/DNS, remote logging, advanced settings |
| **Clusters** | HA/DRS, admission control, isolation response, shared failure dependencies |
| **VMs** | Firmware and Secure Boot, vTPM, encryption, devices and passthrough, console settings, snapshots, sensitive advanced settings, VMware Tools |
| **Virtual networking** | Standard and distributed switches, **effective per-portgroup security policy including overrides**, VLANs/trunks, VMkernel separation, uplinks/teaming, LLDP/CDP neighbors, NetFlow/mirroring destinations |
| **NSX** (mandatory) | Manager/cluster, fabric and transport nodes, segments, Tier-0/Tier-1, distributed and gateway firewall order/scope/defaults/exclusions, group membership and realization, logging, backup |
| **Storage & recovery** | vSAN encryption and fault domains, NFS/iSCSI authentication, multipathing, datastore dependencies, snapshot age, backup evidence |

NSX cannot be switched off. If VSAT detects NSX but cannot read it, the whole run reports **`INCOMPLETE: NSX NOT ASSESSED`** and exits with code `2`. You can declare NSX absent with `-NsxDeclaredAbsent`. That declaration is recorded and marked for review. It is not counted as an NSX pass.

The per-control coverage matrix (`docs/coverage.md`) is generated from the rule pack at build time.

### Microsoft Hyper-V

| Domain | What is examined |
|---|---|
| **Hyper-V hosts** | Update age and OS lifecycle, Secure Boot and TPM, HVCI and Credential Guard, Windows Firewall, SMBv1 and SMB signing, Print Spooler, RDP NLA, live migration authentication and networks, Replica authentication, enhanced session mode, administrator memberships, Server Core |
| **VMs** | Generation 2, Secure Boot and vTPM, encrypted state and migration traffic, MAC spoofing, DHCP and router guard, port mirroring, VLAN trunk mode, Guest Service Interface, checkpoint age, attached media and COM pipes, Discrete Device Assignment |
| **Virtual switches** | External switches shared with the management OS, authorized switch extensions |

### KVM / libvirt

| Domain | What is examined |
|---|---|
| **KVM hosts** | Package update age and OS lifecycle, sVirt (SELinux/AppArmor), unauthenticated libvirt TCP, QEMU running as root, VNC TLS, seccomp, Secure Boot, host firewall, SSH root and password login, libvirt group membership, nested virtualization |
| **Guests** | sVirt labeling, network-exposed consoles, host device passthrough, network serial consoles, USB redirection, nwfilter anti-spoofing, Secure Boot and vTPM, snapshot age |
| **Virtual networks** | Open forward-mode networks |

Each result is one of `PASS`, `FAIL`, `MANUAL`, `NOT_APPLICABLE`, `UNKNOWN` or `ERROR`. Each domain's coverage is one of `ASSESSED`, `PARTIAL`, `INCOMPLETE`, `UNKNOWN`, `NOT_APPLICABLE` or `REVIEW`.

### Analysis features

1. **Blast radius:** pick a compromised account or VM and see what an attacker reaches across every platform, and which fixes break the most paths. Paths are inferred from configuration.
2. **OT segmentation lens:** give scope zones a Purdue level and six `OT-*` rules check that OT and IT workloads do not share hosts, virtual switches, management planes, admin accounts or network paths.
3. **Ransomware readiness:** "could one stolen account encrypt every hypervisor and the backups?" Declare your backup systems and VSAT checks whether an attacker path reaches them, whether they run alongside production, and whether production admins also control them. A card shows how many hypervisors each account controls, worst first.
4. **AI & GPU isolation:** GPU passthrough, vGPU and MIG sharing, IOMMU and interrupt remapping, ACS overrides, SR-IOV next to management traffic, model and dataset storage exposure, and Kubernetes control planes reachable from other workloads. VMs with accelerators are found automatically; declare roles with `aiWorkloads`.
5. **Audit pack:** `-AuditPack` writes one control matrix across NIST SP 800-53 Rev. 5, IEC 62443-3-3, DISA STIG (vSphere 8) and MITRE ATT&CK mitigations, with your sign-offs for manual checks and your exception register, plus the evidence package and its receipt. CIS works with your own licensed benchmark through the included importer. EU 2024/2690 Annex points are added as proposed rows. Every mapping shows its review status (for example `proposed`, `reviewed` or `verified`).
6. **MITRE ATT&CK mapping:** each attack-path hop and rule is mapped to Enterprise and, with OT context, ICS techniques. Every mapping is proposed by VSAT until reviewed. Every evaluated run writes one Navigator layer per domain and `attack-coverage.json`. No technique is assigned from an open port alone.
7. **Drift:** `-Baseline <previous .vsat.zip>` shows new, resolved, changed and unassessed items. Evidence that has disappeared is not treated as a resolved finding.
8. **Explainable attack paths:** inferred from configuration. Each path lists the firewall rules and prerequisites involved, plus its uncertainty. These paths are not proof of exploitability.
9. **Failure-impact explorer:** pick a host, uplink, datastore or Edge and see which workloads could be affected. This is a configuration model. VSAT injects no failures.
10. **Remediation work packages:** findings grouped by corrective action and team, with impact, maintenance window, rollback and validation steps. VSAT writes guidance and never applies changes.
11. **Audit integrity:** when the customer runs VSAT for you, the report shows what changed during the engagement (from vCenter events, NSX, Windows event logs and KVM host history), earlier runs by the same account, and a warning when log history is too short. `-CollectOnly` shows no findings, and a receipt code (`VSAT-XXXX-XXXX-XXXX-XXXX`) read aloud at the end of the session proves later that the package you received is the one from that session: `-Replay assessment.vsat.zip -Receipt <code>`.
12. **Collect once, replay, share safely:** `-Replay` re-evaluates saved evidence offline. `-Redact` writes a separate sharing copy that uses consistent pseudonyms.
13. **Dependency twin:** `-ImportEvidence` adds racks, power, cooling, switches, firewall rules, BMCs, identity groups, backup vaults and service dependencies from offline exports. Records are never merged on IP address or name.
14. **Evidence signing:** `-SignEvidence <key>` signs the evidence manifest with your own SSH key through `ssh-keygen`; `-VerifyEvidence <zip>` checks it offline. VSAT holds no keys.

To check a signed package:

```powershell
.\vsat.ps1 -VerifyEvidence .\assessment.vsat.zip -TrustedSigners .\allowed_signers -Cli
```

Exit `0` means every file matches and the signer is in your `allowed_signers` file; `2` means unsigned, 2.x or self-asserted; `3` means changed or unreadable. See [Signing and verifying evidence](docs/usage.md#signing-and-verifying-evidence).

## Sample report and topology

Open the **[synthetic demo report](https://nextsecurity.github.io/VSAT/demo/report.html)**. It was generated from the built-in demo lab (`example.local`, RFC 5737/1918 addresses). It is the same standalone `report.html` a real run produces, with coverage, findings, the interactive topology, NSX policy views and work packages.

Every run writes these files to the output folder:

| File | Purpose |
|---|---|
| `report.html` | A standalone interactive report that works offline from `file://` |
| `results.json` / `evidence.json` | Machine-readable results and normalized evidence ([data model](docs/architecture/data-model.md)) |
| `findings.csv` / `worklist.csv` | Findings and the remediation worklist, protected against spreadsheet formula injection |
| `changes.csv` | The engagement change timeline: who changed what, when, and which checks it touched |
| `audit-pack/` | With `-AuditPack`: control matrix (CSV and HTML), sign-off and exception registers, evidence package and manifest |
| `attack-enterprise-layer.json` / `attack-ics-layer.json` | MITRE ATT&CK Navigator layers (format 4.5) scored by open attack paths and failing controls; `attack-layer.json` is the Enterprise layer under its 2.x name |
| `attack-coverage.json` | Per-technique ATT&CK state with numerator and denominator per measure |
| `twin.json` | The dependency twin of collected and imported assets |
| `scenarios.json` | The `-Scenario` results, all labeled simulated |
| `plan.json` / `plan.csv` | The remediation plan: ranked items with simulated before and after, never applied. With `-Plan`, the closure of an earlier plan. |
| `verify.json` | The `-VerifyEvidence` result |
| `collection.log` | Collection log with secrets redacted; each failure has a detail block under a `VSAT-ERR-` code |
| `troubleshooting.txt` | Only when something failed or a read was refused: what failed and the steps to fix it. Not in the package. |
| `manifest.json` | SHA-256 hashes of all outputs |
| `evidence-manifest.json` | Canonical evidence manifest: separate digests for evidence, facts, results, catalog and rules, and every zipped file's hash |
| `assessment.vsat.zip` | Evidence package for `-Replay` and `-Baseline` |

With `-Redact` you also get `assessment.redacted.vsat.zip` and `report.redacted.html`. With `-SignEvidence` you also get `assessment.vsat.zip.sig` and `assessment.vsat.zip.sigstatement.json`.

For the full list, see [docs/usage.md](docs/usage.md#outputs).

## Supported versions

| Component | Supported |
|---|---|
| Runner OS | Windows x64 |
| PowerShell | 7.4+ recommended (offline package pins 7.6.6 LTS); Windows PowerShell 5.1 supported (certificate pinning needs .NET Framework 4.7.1+) |
| PowerCLI | `VMware.VimAutomation.Core` + `.Storage` 13.5.1 (from `VCF.PowerCLI` 9.1.1) |
| vCenter / ESXi | 8.x and 9.x as modern; 7.x as legacy |
| NSX | Modern NSX (Policy/Manager REST API) |
| Hyper-V | Windows Server 2016–2025 (lifecycle data for 2012 R2–2025) |
| KVM/libvirt | RHEL/Rocky/Alma 8–10, Ubuntu 22.04–26.04, Debian 12–13 (lifecycle data) |

Older and unrecognized versions are still inventoried, and VSAT marks their coverage as legacy or manual.

## Offline operation

- **No internet needed during an audit, report viewing or replay.** VSAT has no telemetry, CDN, external fonts or cloud accounts.
- The offline package loads its modules **process-locally** from `./modules`. VSAT does not install anything globally, run profile scripts, change execution policy or make permanent configuration changes.
- Advisory data is a dated snapshot. Reports show how old it is. An isolated installation cannot know about advisories published after that snapshot.
- Reports and evidence open without any connection to your infrastructure.

For details, see [docs/offline-package.md](docs/offline-package.md).

## Troubleshooting

When a run fails, VSAT ends with a block titled `WHAT FAILED AND WHAT TO RUN NEXT`, before the receipt line when there is one. Each problem gets one sentence on why and numbered fix steps, with the exact command to run next. On a support call, ask the customer to read you the title and the lines under `Fix:`.

The same text goes to `troubleshooting.txt` next to `collection.log`. `collection.log` holds the full detail under the `VSAT-ERR-` code the block names: the call that failed, the calls just before it, the exception chain and an environment block, with secrets, entered account names and user folder paths replaced. If VSAT stops before it has an output folder, it saves both files in the output folder it would have used, or in the temp folder if it cannot write there, and prints the path. In the browser, the fix steps for a failed sign-in appear under the endpoint list, and those for a failed run under the FAILED banner.

Errors that PowerShell shows before VSAT starts, such as a mistyped parameter or a script blocked by the execution policy, never reach VSAT. They are listed with their fixes in [quickstart Step 8](docs/quickstart.md#step-8-troubleshooting).

### Self-signed TLS cert

By default VSAT only connects to a vCenter or NSX Manager whose TLS cert this machine trusts, or that you approved by its fingerprint. The last resort is `-SkipCertificateCheck` or the `Continue without checking the certificate (this run only)` checkbox on the browser sign-in form. Either one applies to that run only. Two ways to approve a fingerprint:

- Run `.\vsat.ps1 -Guided`. It shows each fingerprint and asks you to type `YES`.
- Or run with `-Cli`. When the TLS certs are not trusted, the run ends with one command that approves all of them, with the real fingerprints filled in:

  ```powershell
  .\vsat.ps1 -Server vc01.corp.example.com -NsxServer nsx01.corp.example.com -Cli -TrustedThumbprint 'vc01.corp.example.com=<64 hex>','nsx01.corp.example.com=<64 hex>'
  ```

  Before you run it, compare each fingerprint with what your browser shows for `https://<host>`. Details in [quickstart Step 6](docs/quickstart.md#self-signed-tls-cert).

Last resort, if you cannot check the fingerprints: add `-SkipCertificateCheck`. VSAT connects without checking the TLS certs, for that run only. It warns before it sends any password, and report.html lists every endpoint it did not check.

Send `collection.log` and `troubleshooting.txt` to your VSAT support contact, never to a public issue: they contain host names. See [SUPPORT.md](SUPPORT.md).

## Security model

- **Read-only by design.** vSphere is accessed through read cmdlets. NSX REST calls go through an enforced allowlist of GET requests, and the only POSTs allowed are session create and destroy. VSAT never auto-remediates.
- **Local UI hardening.** The listener binds to loopback only. Each run gets a random token in the URL fragment. VSAT validates Host and Origin, requires a custom-header CSRF check and allows no CORS.
- **Secrets** are kept in memory only and redacted from logs and outputs. VSAT does not use browser storage and never embeds credentials in reports.
- **TLS trust** can be pinned per endpoint with `-TrustedThumbprint "host=SHA256"`. As a last resort, `-SkipCertificateCheck` connects without checking, for that run only, and the report says so. VSAT **never saves a change to PowerCLI's TLS cert policy**.
- **Hostile inventory content** is treated as untrusted. Reports use a strict CSP with hashes and safe DOM rendering. CSV formulas are neutralized. ZIP imports have size limits and path validation, and a zip with duplicate entry names is refused.
- **Imported files** are bounded (32 MiB and 200 000 rows per file; every limit is in [docs/limitations.md](docs/limitations.md)) and a file holding a secret is rejected whole. Import makes no network call.
- **Evidence signing** runs your own `ssh-keygen` for `-SignEvidence`, `-VerifyEvidence` and signed attestations. VSAT holds no keys and no signing code. The key path never appears in any output: rerun commands on the console, in `troubleshooting.txt`, `report.html` and `collection.log` show `<path to your signing key>` or `<key file>` instead.

The full threat model and residual risks are in [docs/threat-model.md](docs/threat-model.md). Recommended least privileges are in [docs/privileges.md](docs/privileges.md).

## Limitations

- **VSAT is not certified by, endorsed by or affiliated with CIS, VMware or Broadcom**, and a clean run does not mean compliance.
- Guest operating systems, the physical network beyond LLDP/CDP neighbors, and external backup products are not assessed.
- In OT environments VSAT audits the virtualization layer that hosts OT workloads. Field devices (PLCs, RTUs) and industrial protocols are out of scope.
- Attack paths and failure impact are inferred from configuration, not observed.
- ATT&CK output is a configuration audit with no detection validation. Every ATT&CK and crosswalk mapping is proposed by VSAT until a named reviewer marks it reviewed.
- A signature proves integrity and key possession, not that the assessment is complete. The signing time comes from the signer's clock and is asserted, not trusted.
- PowerShell cannot guarantee that secrets are wiped from process memory.

The complete list is in [docs/limitations.md](docs/limitations.md).

## Documentation and contributing

| Topic | Link |
|---|---|
| Quick start | [docs/quickstart.md](docs/quickstart.md) |
| Usage and parameters | [docs/usage.md](docs/usage.md) |
| Security review of `vsat.ps1` | [docs/security-review.md](docs/security-review.md) |
| Framework mappings | [docs/compliance-mapping.md](docs/compliance-mapping.md) |
| Offline package | [docs/offline-package.md](docs/offline-package.md) |
| Migrating from 2.x | [docs/migration-from-2x.md](docs/migration-from-2x.md) |
| Migrating from 1.x | [docs/migration-from-1x.md](docs/migration-from-1x.md) |
| Least privileges | [docs/privileges.md](docs/privileges.md) |
| Threat model | [docs/threat-model.md](docs/threat-model.md) |
| Architecture | [docs/architecture/overview.md](docs/architecture/overview.md), [data model](docs/architecture/data-model.md) |
| Release process | [docs/release.md](docs/release.md) |
| Limitations and FAQ | [docs/limitations.md](docs/limitations.md), [docs/faq.md](docs/faq.md) |

Contributions are welcome, especially field reports with sanitized evidence and new rules. Read [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md) first. Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). For help, see [SUPPORT.md](SUPPORT.md).

The 1.x script is preserved at [`legacy/vsat-1.x.ps1`](legacy/vsat-1.x.ps1).

## License

[MIT](LICENSE). The VSAT license does not grant any rights to third-party benchmark content. VMware, vSphere, vCenter, ESXi and NSX are trademarks of Broadcom Inc. or its subsidiaries. CIS and CIS Benchmarks are trademarks of the Center for Internet Security. They are used here only to describe compatibility. MITRE ATT&CK and ATLAS are trademarks of The MITRE Corporation. The embedded ATT&CK Enterprise and ICS catalog and the ATLAS IDs are (c) The MITRE Corporation, used under the ATT&CK Terms of Use; VSAT ships their IDs, names, links and relationships, not their descriptions.
