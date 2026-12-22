# Using VSAT

Review every result before acting on it. See [limitations.md](limitations.md) for what is and is not covered.

## Getting vsat.ps1

Download `vsat.ps1` and verify it against the published `SHA256SUMS.txt` before running it; never pipe a download straight into the shell. See the README's [One-command start](../README.md#one-command-start) for copy-paste one-liners (Windows and Linux/macOS) that download, verify and run the built-in demo, plus a pinned-version variant for reproducible installs. On Windows, `Unblock-File` clears Mark-of-the-Web from the download so it is not silently blocked.

## Requirements

- Windows x64 (the first target). Linux and macOS are not supported or validated.
- PowerShell 7.4 or later (recommended), or Windows PowerShell 5.1. On 5.1, certificate pinning needs .NET Framework 4.7.1 or later.
- VMware PowerCLI (`VCF.PowerCLI` or `VMware.PowerCLI`; the core module is `VMware.VimAutomation.Core`). The offline package loads it from `./modules`. When you run `vsat.ps1` on its own, VSAT uses modules that are already available to the session and does not install anything.
- A read-only account on vCenter (or ESXi) and NSX. See [privileges.md](privileges.md).
- Network access from the runner to the endpoints on HTTPS (443).

Run `.\vsat.ps1 -Doctor` first. It checks the runtime, modules, output folder, reachability and TLS trust, and reports problems in plain language without starting an audit.

## Supported VMware versions

Point VSAT at vCenter. One vCenter connection covers the vCenter itself, its clusters, distributed switches, datastores, VMs and every ESX/ESXi host it manages.

| Product | Versions | Connect via | Notes |
|---|---|---|---|
| vCenter Server (recommended) | 7.0 U3, 8.0 (up to 8.0 U3), 9.0, 9.1 | `-Server vc01.example.local` | Host checks run on every host the vCenter manages, including hosts in maintenance mode. A disconnected or not-responding host stays in the inventory. Its checks, and the checks of VMs running on it, report UNKNOWN; none pass. A FAIL based on the build vCenter cached is kept, as are not-applicable and manual results. Tested in CI (vcsim) with the simulator's default API version and with vSphere API 8.0.3.0 and 9.0.0.0. |
| ESXi / ESX host, direct | 7.0 U3, 8.0 (up to 8.0 U3), 9.0, 9.1 | `-Server esx01.example.local` | Host and VM checks only. vCenter and distributed-switch checks are skipped. ESX 9.0 removed CIM, SFCB and OpenSLP, so the CIM and SLP checks are not applicable on 9.x. |
| NSX | NSX-T 3.2, NSX 4.0 to 4.2, NSX 9.0 and 9.1 (with VCF 9) | `-NsxServer nsx01.example.local` | GET calls to the Policy and Manager APIs only. Every endpoint VSAT reads is listed in the NSX 9.0 and 9.1 API guides. Tested in CI against a mock NSX Manager. |
| PowerCLI | `VCF.PowerCLI` 9.x (pinned: 9.1.1.25718932, which contains `VMware.VimAutomation.Core` 13.5.1) or `VMware.PowerCLI` 13.x | `Install-Module VCF.PowerCLI -Scope CurrentUser` | VSAT loads only `VMware.VimAutomation.Core`, which both install forms provide. `-Doctor` names the form it finds. Broadcom recommends removing `VMware.PowerCLI` before installing `VCF.PowerCLI`. The Broadcom Product Interoperability Matrix lists which PowerCLI release supports which vCenter and ESXi release. |
| Advisory and lifecycle data | 7.0, 8.0, 9.0, 9.1 (NSX 3.2, 4.x) | none | Advisory branches are keyed by the first two version parts (`9.0`, `9.1`). 7.0 reached end of general support on 2025-10-02, so it is reported as a lifecycle FAIL. No exact end-of-general-support day is confirmed on an official page for 8.0 or 9.x, so those lifecycle checks are MANUAL. |

## Starting an assessment

New to VSAT? The [quick start](quickstart.md) walks through every step with copy-paste commands.

### Guided browser UI (default)

```powershell
.\VSAT.cmd          # offline package launcher
.\vsat.ps1          # same, with an existing runtime
```

VSAT starts a local listener on `127.0.0.1` and opens your default browser. Use `-Port` to choose the port and `-NoBrowser` to print the URL without opening it. The URL contains a per-run token in its fragment (`#…`). Do not share it.

1. **Launch.** A readiness summary.
2. **Authenticate.** Add one or more vCenter or ESXi endpoints. VSAT prompts for credentials in the terminal where practical. If you cannot check an untrusted TLS cert, tick `Continue without checking the certificate (this run only)` on the sign-in form; the report then lists that endpoint as not checked. When VSAT was started with `-SkipCertificateCheck`, the box shows ticked and locked.
3. **NSX (mandatory).** Enter your NSX Manager(s), or confirm NSX is not deployed. VSAT shows what it discovered, such as a registered NSX extension in vCenter.
4. **Review scope.** Check the discovered systems and exclusions. The profile defaults to `standard`.
5. **Run.** Watch phase progress, object counts and plain-language errors. You can cancel.
6. **Results.** Browse Overview, Findings, Topology, NSX, Changes, Remediation and Exports.

### Endpoints on the command line

```powershell
.\vsat.ps1 -Server vc01.example.local -NsxServer nsx01.example.local
```

VSAT prompts for credentials. To script a run, pass `PSCredential` objects:

```powershell
$vc  = Get-Credential -Message 'vCenter read-only account'
$nsx = Get-Credential -Message 'NSX Auditor account'
.\vsat.ps1 -Cli -Server vc01.example.local -Credential $vc -NsxServer nsx01.example.local -NsxCredential $nsx
```

Passwords are never accepted as plain command-line strings. For the user name formats, see [Domain accounts](#domain-accounts).

### Terminal only

```powershell
.\vsat.ps1 -Cli
```

Terminal mode has the same mandatory domains, statuses and findings, and does not need a browser.

### `-Guided`

```powershell
.\vsat.ps1 -Guided
.\vsat.ps1 -Guided -Server vc01.example.local -NsxServer nsx01.example.local
```

`-Guided` is a terminal run (it implies `-Cli`) for operators in the field. In order, it:

1. asks for the vCenter or ESXi address and the NSX Manager address, unless you passed them (`none` at the NSX prompt declares NSX not deployed, as `-NsxDeclaredAbsent` does),
2. connects to each address on TLS, without credentials, and prints its certificate: `trusted by this machine`, or `NOT trusted` with subject, issuer, expiry and the SHA-256 fingerprint in the colon form browsers show,
3. if any certificate is not trusted, asks you to compare the fingerprints with the browser and type `YES`, then pins those certificates for this run,
4. asks for the vCenter and NSX credentials and runs the assessment.

| Situation | Message | Exit code |
|---|---|---|
| No interactive console (script, scheduler, redirected input, or Hyper-V/KVM targets in the same run) | `-Guided needs an interactive console. Run it in a PowerShell window, or use -Cli with -TrustedThumbprint.` | `3` |
| The certificate helper cannot be loaded | `Cannot check certificate fingerprints on this machine (TLS helper unavailable). Run .\vsat.ps1 -Doctor, or pass -TrustedThumbprint yourself.` | `3` |
| An address does not answer | `Cannot reach <address>: <reason>` | `3` |
| You type anything other than `YES` | `Stopped. Nothing was collected.` | `4` |

`YES` is case-sensitive. A pin made by `-Guided` lasts for that run only. To repeat the run unattended, pass the same fingerprints with `-TrustedThumbprint`.

`-Guided` cannot be combined with `-SkipCertificateCheck`.

### Progress output

Every terminal run (`-Cli`, `-Guided`, `-Demo -Cli`, `-Replay`) prints one line per finished step:

```text
   ok     Loaded synthetic lab evidence (no collection)                 54ms
   ok     Correlating inventory                                   704ms
   ok     Evaluating rules                                        11.1s
```

The columns are the status (`ok`, or `DENIED`, `ERROR`, `FAILED`, `SKIPPED`, `UNSUPPORTED`), the step, the object count for collectors, and the duration. Before the receipt code, a `Step timings` table lists every step and a `Total`. The total starts after the last prompt, so time spent typing credentials is left out. The receipt code stays the last line.

**Live mode.** On PowerShell 7 in a terminal, one extra line at the bottom is redrawn while a step runs: the step, a bar and `done/total` when VSAT knows the item count (hosts, VMs, NSX groups, rules), elapsed time, an ETA estimated from the items done so far, and `step N/T`. Steps without an item count show elapsed time only, never an ETA. Log lines print above the live line.

**Plain mode.** VSAT prints only the finished lines, with no escape codes or carriage returns, when the process output is redirected (`pwsh -File .\vsat.ps1 ... > run.txt`, CI logs), when `NO_COLOR` is set, when `TERM` is `dumb`, in hosts other than the PowerShell console (Windows PowerShell ISE, the VS Code PowerShell extension console), and on Windows PowerShell 5.1. To force it in a terminal, for example for screen sharing:

```powershell
$env:NO_COLOR = '1'
.\vsat.ps1 -Guided
```

Set `NO_COLOR` the same way before capturing a run with `*>` or `Start-Transcript` inside a console window. Otherwise VSAT still draws the live line, and the step lines reach only the screen (`collection.log` keeps the log lines either way).

Timings appear on the console only. They are not written to `evidence.json`, `results.json` or `manifest.json`.

The browser UI shows its own progress and does not draw the live line.

### Domain accounts

| System | Accepted user names | Examples |
|---|---|---|
| vCenter or ESXi | `user@domain`, `DOMAIN\user`, or a vCenter SSO account | `jdoe@corp.example.com`, `CORP\jdoe`, `audit@vsphere.local` |
| NSX Manager | `user@domain` for directory users, or a local NSX user | `jdoe@corp.example.com`, `audit` |

- **vCenter:** VSAT passes the user name to `Connect-VIServer` unchanged. A name with a domain is checked against that domain, if it is one of vCenter's identity sources; a name without a domain goes to the default identity source ([vSphere Authentication with vCenter Single Sign-On](https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/8-0/vsphere-authentication/vsphere-authentication-with-vcenter-single-sign-on.html)). If one form is rejected, try the other.
- **NSX:** NSX expects `user@domain` for remote users, and the domain must match an LDAP or VIDM identity source configured in NSX ([NSX 4.2.2 API guide](https://developer.broadcom.com/xapis/nsx-t-data-center-rest-api/4.2.2/): "If the user is a remote user, append "@domain" to the username").
- **`DOMAIN\user` for NSX:** VSAT converts it to `user@domain` only when `DOMAIN` matches the current Windows session's domain (`USERDOMAIN`, case-insensitive) and that domain's DNS name (`USERDNSDOMAIN`) is set. Then `CORP\jdoe` becomes `jdoe@corp.example.com`. VSAT never guesses another domain, so on macOS, Linux or a machine in a different domain, enter `user@domain` yourself. The log notes that a conversion happened, without the user or domain name.
- **Rejected NSX login:** NSX answers HTTP 403 for a wrong password as well as for an unknown name, so VSAT reports both as: `NSX rejected the login. Check the password and the user name format: NSX accepts user@domain for directory accounts, for example jdoe@corp.example.com (the domain must match an LDAP or VIDM identity source configured in NSX), or a local NSX user such as audit. The account also needs the Auditor role.`
- **Federated vCenter logins with MFA** (AD FS, Entra ID, Okta, Ping) do not work with VSAT. VSAT signs in with a user name and password; those logins need PowerCLI's token sign-in ([New-VISamlSecurityContext](https://developer.broadcom.com/powercli/latest/vmware.vimautomation.core/commands/new-visamlsecuritycontext)). Use a local SSO account such as `audit@vsphere.local`.

### Demo and replay

```powershell
.\vsat.ps1 -Demo                              # built-in synthetic lab, no connectivity
.\vsat.ps1 -Replay .\assessment.vsat.zip      # reopen and re-evaluate saved evidence
```

What the 3.0.0 demo gives (`.\vsat.ps1 -Demo -Cli`): exit `1`, `COMPLETE: FINDINGS PRESENT`; 1082 finding records (PASS 762, FAIL 79, MANUAL 45, NOT_APPLICABLE 196, UNKNOWN 0, ERROR 0), the 79 failures split critical 6, high 17, medium 28, low 26, info 2; attack paths AP-001 to AP-012, 4 privilege paths, 2 chokepoints, 13 impact entries and 17 work packages; a twin of 107 nodes and 108 edges with 0 gaps; a plan of 4 items, all open. ATT&CK: Enterprise catalog 706 of 706, reviewed mappings 0 of 280, applicable techniques with control evidence 34 of 37; ICS catalog 104 of 104, reviewed 0 of 3, applicable 0 of 0. The demo has no imported records, no scenario (`scenarios.json` reads `not-requested`) and no zone with an OT Purdue level, so the ICS layer is empty. Add `-ImportEvidence` and `-Scenario` to see those parts.

Replay needs no credentials or connectivity. It re-evaluates rules only where the required facts exist in the package. A rule that needs evidence the package does not contain returns `UNKNOWN`, never `PASS`.

### When the customer runs VSAT

Often the customer runs VSAT with their own rights and the auditor sees the output later. VSAT does not try to stop the customer from fixing gaps first, running it privately or editing files. It makes those things visible:

1. **Kickoff.** Agree the engagement start date. Write it in the engagement notes.
2. **Collect on a call.** While the auditor is on the call, the customer runs:

   ```powershell
   .\vsat.ps1 -CollectOnly -EngagementStart 2026-09-01
   ```

   Collect-only writes three files: `assessment.vsat.zip`, `collection.log` and `manifest.json`, plus `troubleshooting.txt` only when something failed or a read was refused (outside the package, not covered by the receipt). It shows no findings and no report, so there is nothing to read, fix and re-run.
3. **Read the receipt aloud.** The last line (and, in the browser, the final step in large type) is a code like `VSAT-7Q2M-XK4D-9HNB-3TRE`. The customer reads it to the auditor.
4. **Write it down.** The auditor records the receipt in the engagement notes.
5. **Transfer the package.** The customer sends only `assessment.vsat.zip`.
6. **Verify and evaluate.** The auditor runs:

   ```powershell
   .\vsat.ps1 -Replay .\assessment.vsat.zip -Receipt VSAT-7Q2M-XK4D-9HNB-3TRE
   ```

   A match produces the full report with a **Receipt verified** banner. A mismatch stops with exit code `3` and no report: this is not the package from that session, or it was changed.

The report's Changes page then shows the **Engagement timeline**: what the platforms themselves recorded as changed since the engagement start, who changed it and when.

- A check that passes now but whose setting changed in the window is marked **Changed during engagement**. The result stays as collected (a `PASS` stays a `PASS`); the badge tells you to ask about it. The overview shows "N checks pass now but changed during the engagement".
- **Earlier sessions by the VSAT account** (vCenter sign-in events, KVM login records) show private dry runs.
- If a platform's history starts after the engagement start (short retention, rotated or cleared logs), the `change-history` coverage domain is `PARTIAL` and names both dates. Denied reads make it `UNKNOWN`. It is never silently empty, and it is not mandatory, so it never changes the exit code.

Sources, all read-only: vCenter and ESXi events (`Get-VIEvent`, window start, at most 50,000 records), NSX objects' own `_last_modified_time` / `_last_modified_user` (no extra API call), the Hyper-V host's System, Security, Windows Firewall and Hyper-V VMMS event logs (`Get-WinEvent`; the Security log needs the Event Log Readers group), and on KVM the modification time of key configuration files, the package history log and `last` login records. The offline collectors take the start date too: `vsat-hyperv-collect.ps1 -Since 2026-09-01` and `sh vsat-kvm-collect.sh 2026-09-01`.

## Parameters

| Parameter | Description |
|---|---|
| `-Server <string[]>` | vCenter or ESXi endpoint(s) |
| `-Credential <PSCredential>` | Credential for `-Server` |
| `-NsxServer <string[]>` | NSX Manager endpoint(s) |
| `-NsxCredential <PSCredential>` | Credential for `-NsxServer` |
| `-NsxDeclaredAbsent` | Operator declaration that NSX is not deployed in scope. It is recorded with discovery evidence. NSX coverage becomes `NOT_APPLICABLE` only when the evidence supports it, and `REVIEW` otherwise. |
| `-ScopeFile <path>` | Credential-free JSON scope (see below) |
| `-Profile standard\|strict` | Evaluation profile. Default: `standard` |
| `-OutputPath <path>` | Output folder. Default: a new timestamped folder |
| `-Baseline <path>` | A previous `.vsat.zip` to compare against (drift) |
| `-Redact` | Also write a redacted sharing copy with consistent pseudonyms |
| `-TrustedThumbprint "host=SHA256"` | Pin an endpoint certificate. It applies only to that endpoint. For several endpoints, pass one comma-separated list: `-TrustedThumbprint "vc01=SHA256","nsx01=SHA256"`. The host must match the `-Server`/`-NsxServer` value exactly. `-Doctor` prints the value to use. |
| `-SkipCertificateCheck` | Last resort for an untrusted vCenter, ESXi or NSX TLS cert. Connects without checking it, for this run only. A pin still wins. Cannot be combined with `-Guided`. The report lists the endpoints that were not checked. |
| `-Cli` | Terminal-only workflow |
| `-Guided` | Interactive terminal run (implies `-Cli`): addresses, certificate fingerprints, `YES` to pin, then credentials. See [`-Guided`](#-guided). |
| `-Doctor` | Readiness check only |
| `-Replay <path>` | Reopen an evidence package offline |
| `-Demo` | Use the built-in synthetic lab |
| `-Port <int>` | Local UI port. If the port is busy, VSAT reports it and picks a free loopback port. |
| `-NoBrowser` | Do not open a browser automatically |
| `-Version` | Print tool, rule pack, advisory snapshot and schema versions |
| `-EngagementStart <yyyy-MM-dd>` | Start of the change window for the engagement timeline. Default: 30 days before the run. At most 180 days back. Stored in the evidence, so a replay shows the same window. |
| `-CollectOnly` | Write only `assessment.vsat.zip`, `collection.log` and `manifest.json`, plus `troubleshooting.txt` only when something failed or a read was refused (outside the package, not covered by the receipt), then show the receipt code. No findings, no report. Exit `0` on success, `3` when nothing could be collected. |
| `-Receipt <code>` | With `-Replay`: verify the package against the receipt code read out when it was collected. Match: report banner "Receipt verified". Mismatch: message and exit `3`. |
| `-AuditPack` | Also write `audit-pack/`: the control matrix as CSV and offline HTML, the sign-off and exception registers, a copy of `assessment.vsat.zip` and a manifest with hashes and the receipt code. Works on live runs, `-Demo` and `-Replay`. See [Audit pack](#audit-pack). |
| `-ImportEvidence <folder>` | Read the inventory exports listed in the folder's `import.json`, offline. Works with `-Cli`, `-Demo` and `-CollectOnly`, not with `-Replay`. See [Importing inventory](#importing-inventory). |
| `-Scenario <file>` | Run the what-if scenarios of a `vsat-scenario/1` file over the dependency twin, offline. Simulated on the model; no target is contacted. Works with `-Cli`, `-Demo` and `-Replay`, not with `-CollectOnly`. An invalid file exits `3` before any output. See [What-if scenarios](#what-if-scenarios). |
| `-Plan <file>` | Check the `plan.json` of an earlier run against this run's evidence. An invalid file exits `3` before any output; the result never changes the exit code. Not with `-CollectOnly`. See [Remediation plan](#remediation-plan). |
| `-SignEvidence <key>` | Sign the package with your own OpenSSH key. See [Signing and verifying evidence](#signing-and-verifying-evidence). |
| `-VerifyEvidence <zip>` | Check a package and its signature, then replay it. Exits `0`, `2` or `3`, never `1`. See [Signing and verifying evidence](#signing-and-verifying-evidence). |
| `-TrustedSigners <file>` | OpenSSH `allowed_signers` file for `-VerifyEvidence` and signed attestations in `-ImportEvidence` |
| `-HyperVServer`, `-HyperVCredential`, `-HyperVEvidence` | Hyper-V hosts over PowerShell remoting, or import of offline collector output |
| `-KvmServer`, `-KvmUser`, `-KvmEvidence` | KVM/libvirt hosts over SSH, or import of offline collector output |
| `-ExportCollector hyperv\|kvm` | Write the read-only offline collector script and exit |

## Scope file

The scope file is JSON and must never contain credentials. All fields are optional:

```json
{
  "endpoints": [
    { "type": "vcenter", "address": "vc01.example.local" },
    { "type": "nsx",     "address": "nsx01.example.local" }
  ],
  "exclusions":   [ { "pattern": "vm:lab-*", "reason": "Disposable test VMs" } ],
  "nativeVlans":  [ { "switch": "*", "vlan": 1 } ],
  "authorizedNetflowCollectors": [ "192.0.2.10" ],
  "authorizedSyslogTargets":     [ "udp://192.0.2.20:514" ],
  "criticalAssets": [ { "match": "name:vc01*", "criticality": "high" } ],
  "zones":          [ { "name": "DMZ", "match": "tag:zone=dmz" },
                      { "name": "Plant-L2", "match": "tag:zone=plant-l2", "purdueLevel": 2 } ],
  "entryPoints":      [ { "zone": "DMZ" }, { "principal": "EXAMPLE\\helpdesk" } ],
  "identityDomains":  [ { "dns": "example.local", "netbios": "EXAMPLE" } ],
  "identityGroups":   [ { "group": "EXAMPLE\\vi-admins", "members": [ "EXAMPLE\\jdoe" ] } ],
  "credentialStores": [ { "match": "name:backup01", "grants": "name:vc01*", "note": "backup service account" } ],
  "backupSystems":    [ { "match": "name:backup01" } ],
  "aiWorkloads":      [ { "match": "name:k8s-cp*", "role": "k8s-control-plane" } ],
  "exceptions": [
    { "ruleId": "ESXI-SVC-SSH", "asset": "esx03.example.local", "owner": "infra-team",
      "rationale": "Vendor support session", "expires": "2026-12-31",
      "approver": "CISO", "compensatingControl": "Jump host only", "ticket": "CHG-1234" }
  ],
  "signoffs": [
    { "ruleId": "VC-SSO-POLICY", "asset": "name:vc01*", "reviewer": "auditor1", "decision": "satisfied",
      "evidenceRef": "EVD-12", "dateUtc": "2026-10-01" }
  ]
}
```

VSAT records exclusions and reports their effect on completeness. Excepted findings stay `FAIL` and are shown with the owner and expiry. Once an exception expires, the finding goes back onto the active worklist.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Complete. No failing automated controls. Manual controls may still need review. |
| `1` | Complete. Findings present. |
| `2` | Incomplete. At least one mandatory domain is incomplete or unknown (for example `INCOMPLETE: NSX NOT ASSESSED`). |
| `3` | Fatal startup or collection failure |
| `4` | Canceled |

Installed from the PowerShell Gallery, run `vsat` inside PowerShell and read `$LASTEXITCODE`. From another shell use `pwsh -c 'vsat ...; exit $LASTEXITCODE'`: without the `exit`, `pwsh -c` returns 1 for every failure. If the execution policy stops the module from loading, `vsat` never runs, `$LASTEXITCODE` stays empty and that command exits 0, so check its error output too.

When something failed or a read was refused, the lines before the receipt say what failed and what to run next, and `troubleshooting.txt` holds the same text (see [Troubleshooting](quickstart.md#step-8-troubleshooting)). A canceled run (`4`) prints none.

An incomplete or fatal status takes precedence over a clean finding count. A "complete" run means every applicable planned check reached a known result. It is not a certification.

An invalid `-Scenario` or `-Plan` file exits `3` before any output; scenario results and plan closure never change the exit code. With `-ImportEvidence`, an invalid `import.json` exits `3` before any output, and a rejected data file makes the run exit `2` (see [Importing inventory](#importing-inventory)). `-VerifyEvidence` has its own codes and never exits `1` (see [Signing and verifying evidence](#signing-and-verifying-evidence)).

## Outputs

| File | Contents |
|---|---|
| `report.html` | Standalone interactive report (works from `file://`, no server, no internet) |
| `results.json` | Findings, coverage, analysis ([data model](architecture/data-model.md)) |
| `evidence.json` | Normalized evidence with per-fact collection status |
| `findings.csv` | One row per finding, with formula neutralization |
| `worklist.csv` | Remediation worklist grouped by work package |
| `changes.csv` | Engagement timeline: one row per platform change in the window (time, asset, user, category, change, source, checks it touches), with formula neutralization |
| `attack-enterprise-layer.json`, `attack-ics-layer.json` | MITRE ATT&CK Navigator layers (format 4.5), one per domain: each technique scored by open Blast Radius paths that use it plus failing controls that mitigate it. Open them in the ATT&CK Navigator (Open Existing Layer, Upload from local). The ICS layer is empty when no asset has an OT Purdue level. |
| `attack-layer.json` | Same content as `attack-enterprise-layer.json`, kept for tools written for 2.x |
| `attack-coverage.json` | Per-technique ATT&CK state for Enterprise and ICS (applicability, assessability, control evidence, telemetry, gaps) and four summary measures, each as numerator and denominator. Detection validation is always `not-assessed`. See [ATT&CK coverage](#attck-coverage). |
| `twin.json` | Dependency twin: collected and imported assets, typed dependency edges (`runs-on`, `depends-on`, `feeds-power`, `cools`, `managed-by`, `authorized-for`, `routes`, `enforces`, `backed-up-by`, `observed-flow`), sites, redundancy groups, services, gaps and conflicts |
| `verify.json` | Result of `-VerifyEvidence` (the only file written when the check fails). Other evaluated runs write a stub with `"status": "not-requested"`. |
| `collection.log` | Collection log, secrets redacted. A failure gets a detail block under a `VSAT-ERR-` code (see [Troubleshooting](quickstart.md#step-8-troubleshooting)). |
| `troubleshooting.txt` | Written only when something failed or a read was refused: what failed and the steps to fix it. Outside the package, not covered by the receipt. |
| `manifest.json` | Versions, timestamps and SHA-256 of every output, plus the package hash and receipt code |
| `evidence-manifest.json` | Canonical evidence manifest (`vsat-evidence-manifest/1`), inside the zip and beside it: digests of raw evidence, normalized facts, results, ATT&CK catalog and rules, every zipped file with its SHA-256, collection failures and sign-offs. Written once, before the zip. Not written by `-CollectOnly`. |
| `assessment.vsat.zip` | Evidence package for `-Replay` and `-Baseline` |
| `assessment.vsat.zip.sig`, `assessment.vsat.zip.sigstatement.json` | With `-SignEvidence`: detached signature and the statement it signs (see [Signing and verifying evidence](#signing-and-verifying-evidence)) |
| `audit-pack/` | With `-AuditPack`: control matrix, registers, package copy and manifest (see [Audit pack](#audit-pack)) |
| `assessment.redacted.vsat.zip`, `report.redacted.html` | With `-Redact`: sharing copies with consistent pseudonyms. The redacted zip has its own evidence manifest that names the original manifest's SHA-256 and the redaction method, and holds no map back to the original names. |

| `scenarios.json` | `-Scenario` results (`vsat-scenarios/1`): per scenario the affected nodes with `known`, `possible` or `unknown` impact, reasons, alternates, redundancy, recovery and RTO gaps, plus the facts, modeled steps and assumptions. Every result is labeled `simulated`. Without `-Scenario` it is a stub with `"status": "not-requested"`. See [What-if scenarios](#what-if-scenarios). |
| `plan.json`, `plan.csv` | The remediation plan (`vsat-plan/1`), written on every evaluated run, also with no items: ranked items with a simulated before and after, the patch, dependency risks and the work package. `closure` is `not-requested` without `-Plan`. The redacted package carries the plan only inside its `results.json`. See [Remediation plan](#remediation-plan). |

The report gains an **ATT&CK** page (one matrix per domain, Enterprise then ICS, tactic columns in catalog order; each cell reads Controls fail, Controls mixed, Controls pass, No control evidence, Not applicable or Applicability unknown, and its detail lists every mapping with its status and the gap owner; the 706 and 104 tiles are titled catalog size), a **What-if and plan** page (see [What-if scenarios](#what-if-scenarios) and [Remediation plan](#remediation-plan)), a **Dependencies** page (the twin, filtered by site, zone, service, dependency kind and provenance; unknown edges are dashed and labeled "unknown") and an **Evidence** page (digests, collection failures, sign-offs, provenance, and the signature only when the run checked one with `-VerifyEvidence`).

**These outputs describe your infrastructure in detail. Handle them as sensitive.** Share the redacted copies, not the originals.

**Receipt code.** Every run ends with `VSAT-XXXX-XXXX-XXXX-XXXX`: the first 80 bits of the SHA-256 of `assessment.vsat.zip`, in Crockford base32 (no I, L, O or U; `O` read as `0` and `I`/`L` as `1` are accepted). It is computed after the zip is written, so it is recorded in the `manifest.json` and `collection.log` next to the zip, not inside it. Check it with `-Replay assessment.vsat.zip -Receipt <code>`.

## Blast radius

Every run answers one question: **if this account or VM is compromised, what can an attacker reach?** The report's Blast radius page lets you pick an entry point and shows the crown jewels it reaches, the path to each one, and a ranked list of fixes. Tick a fix to see which paths it breaks.

- **Crown jewels** are your `criticalAssets` rated `high`, plus vCenter, NSX Manager and Hyper-V clusters automatically.
- **Entry points** default to one representative VM per platform and network, plus every account that administers something. Set `entryPoints` to choose your own (`match`, `zone`, `assetId` or `principal`).
- **Paths** are built only from collected evidence: admin rights, VM placement, NSX firewall decisions, shared virtual switches and management networks. Hops VSAT cannot verify are listed separately as "collect this to confirm" and are never ranked.
- `identityDomains` joins `EXAMPLE\user` and `user@example.local` across platforms. `identityGroups` and `credentialStores` add group nesting and stored credentials that VSAT cannot read itself; they are marked operator-declared.
- Each hop carries a primary MITRE ATT&CK technique plus every other matching technique (`attackMappings`), and the layer files open in the ATT&CK Navigator. See [ATT&CK coverage](#attck-coverage).

Paths are inferred from configuration. They do not account for guest firewalls or upstream ACLs VSAT did not collect.

## ATT&CK coverage

VSAT embeds the MITRE ATT&CK Enterprise and ICS catalogs, release 20.1, and writes one Navigator layer per domain plus `attack-coverage.json`. This is a configuration audit with no detection validation: VSAT reads settings, not logs or alerts, and never claims that an attack would be seen.

- **Mappings are proposed.** Every mapping from a rule or an attack-path edge to a technique ships with status `proposed` until a named reviewer marks it `reviewed`. Today 0 are reviewed. The layers and `attack-coverage.json` show the reviewed count as it is.
- **No sub-technique from a port alone.** An open port 22 gives the generic T1021 (Remote Services) and an evidence gap. T1021.004 (SSH) also needs a collected service fact that shows SSH running.
- **ICS techniques need OT context.** They are mapped only when the target asset has Purdue level 0 to 3 from the scope file.
- **Four measures per domain,** each a numerator and a denominator: catalog size (active techniques loaded against active techniques in the upstream release, 706/706 Enterprise and 104/104 ICS), reviewed mappings, applicable techniques with control evidence, and techniques with unknown applicability. Catalog size is not coverage.
- **Per technique:** applicability (`applicable`, `not-applicable`, `unknown`), assessability, control evidence (`pass`, `fail`, `mixed`, `unknown`), telemetry (`missing` or `unknown`; logs being present is not detection) and `detectionValidation: not-assessed`. A technique with unknown applicability or control evidence carries a gap with an owner (scope key `gapOwner`, default `assessment operator`) and a reason.

## Importing inventory

`-ImportEvidence <folder>` adds facility, network, identity and backup inventory that VSAT cannot read from the hypervisors: racks, power, cooling, switches, firewall rules, BMCs, identity groups, backup vaults, services and their dependencies. VSAT reads files only. It never calls NetBox, Redfish or any other API, and import needs no account on a target.

```powershell
.\vsat.ps1 -Demo -Cli -ImportEvidence .\import
.\vsat.ps1 -Server vc01.example.local -NsxServer nsx01.example.local -Cli -ImportEvidence .\import
```

The folder holds `import.json` and the files it lists:

```json
{
  "format": "vsat-import/1",
  "sources": [
    { "id": "dcim", "kind": "site", "file": "sites.csv", "format": "csv", "collectedUtc": "2026-12-01T08:00:00Z", "owner": "facilities", "approvedBy": "it-security" },
    { "id": "netinv", "kind": "switch", "file": "switches.csv", "format": "csv", "collectedUtc": "2026-12-02T09:30:00Z" },
    { "id": "cmdb", "kind": "switch", "file": "cmdb-switches.csv", "format": "csv", "collectedUtc": "2026-12-02T09:30:00Z" },
    { "id": "deps", "kind": "dependency", "file": "deps.json", "format": "json", "collectedUtc": "2026-12-03T10:00:00Z" }
  ],
  "reconcile": [ { "a": "import:netinv:sw-a", "b": "import:cmdb:core-1", "basis": "serial", "approvedBy": "it-security" } ]
}
```

- **Formats:** `csv` (header row) or `json` (array of objects) in the VSAT format, one record kind per file; `netbox` (a NetBox list export keyed by API path, for example `dcim/devices`) and `redfish` (`Managers`, `Systems` and `Chassis` with members expanded). The schemas are in `data/import-schemas/`.
- **Kinds:** `site`, `zone`, `conduit`, `rack`, `switch`, `firewall`, `firewall-rule`, `route`, `bmc`, `identity-group`, `identity-member`, `backup-vault`, `backup-job`, `ups`, `pdu`, `generator`, `hvac`, `bms`, `dcim-device`, `service`, `dependency`, `redundancy-group`, `attestation`, `passive-asset`, `observed-flow`, `power-feed`, `prefix`.
- **Records:** every record needs an `id` unique in its file and becomes asset `import:<sourceId>:<id>`. `dependency` and `observed-flow` records become relationships (`from`, `to`, `type`). A `redundancy-group` needs `mode` (`all` or `any`) and `members` (in CSV, one cell separated by `;`).
- **Identity:** records are never merged on IP address or name. Records from two sources with the same serial number or UUID are listed as candidates. They are merged in the twin only when a `reconcile` entry approves the pair and both records carry the same value.
- **Rejected files:** a file that is malformed, larger than 32 MiB, has more than 200 000 rows, nests JSON deeper than 32, has a field longer than 4096 characters, or holds a secret (a private key, an `Authorization` value, an AWS key ID, or a non-empty field whose name ends in `password`, `token`, `secret`, `community` or a similar word, such as `bmc_password` or `snmpCommunity`; `password_policy` is not one) is rejected whole. Its collector shows `error`, the `facility-import` coverage domain is `INCOMPLETE` and the run exits `2`. A `-CollectOnly` run still exits `0`; the replay of its package exits `2`. An invalid `import.json` exits `3` before any output.
- **Paged or partial native exports** (a NetBox list with `next` set, a Redfish member that is only a link) are rejected, so a partial export never reads as a full inventory.
- **Attestations:** a manual attestation may carry `<file>.sig` (see [Signing and verifying evidence](#signing-and-verifying-evidence)).

Imported records appear in `twin.json` and the report's Dependencies page. Each node and edge keeps its source record, collection time, owner and status (`observed`, `imported`, `declared` or `unknown`). A dependency on something no file describes shows as an `unknown` node with a gap, never as observed.

## What-if scenarios

`-Scenario <file>` asks "what if this were gone?" of the dependency twin. VSAT copies the twin, applies the removals and follows `depends-on`, `runs-on`, `feeds-power` and `cools` edges to see what loses a provider; `backed-up-by` and `managed-by` give recovery and management entries. Nothing is changed and no target is contacted.

```json
{
  "format": "vsat-scenario/1",
  "scenarios": [
    { "id": "pdu-a", "title": "PDU A lost", "remove": [ { "nodeId": "import:dcim:pdu-a" } ], "assumptions": [ "PDU B carries the full load" ] },
    { "id": "backup-deny", "title": "Deny to the backup vault removed", "remove": [ { "control": "import:fw:deny-backup" } ] }
  ]
}
```

- **Removals:** a twin node (`nodeId`), one edge (`edgeKind`, `source`, `target`), or an imported firewall rule (`control`: its asset id or an `enforces` edge id). Collected NSX DFW rules cannot be removed. Limits: 1 MiB, 50 scenarios, 1000 removals and 100 assumptions per scenario, 4096 characters per text. The schema is `data/import-schemas/scenario-1.json`.
- **Impact:** `known` when a node is lost through observed or imported edges, `possible` when the loss crosses a declared or unknown edge, and `unknown` when VSAT cannot tell. An unknown edge never gives known impact. Cooling loss always reads `possible`, "modeled availability impact, pending facility engineer validation". Two power feeds with no declared redundancy group read `possible` with redundancy `unverified` when one is lost.
- **Firewall rule loss** re-checks reachability from the blast-radius entry points to management, hypervisor, BMC and backup-vault nodes and to high or critical nodes. A newly allowed target reads `possible`; a target the remaining policy does not decide reads `unknown`, never safe.
- **Bounds:** depth 12, 500 paths and 30 s per scenario; a hit bound is stated in the scenario's modeled lines.

The report's **What-if and plan** page shows each scenario with its Facts, Modeled and Assumptions lists and the affected table, every line tagged simulated. Without `-Scenario` the page says to run one. Titles and assumptions are your own text and appear as written; `-Redact` replaces only names it has mapped, so keep host and person names out of them.

## Remediation plan

Every evaluated run writes `plan.json` and `plan.csv`. A plan item is a failing finding whose rule has a plan template: 10 templates in `data/plan-templates.json` (`ESXI-SVC-SSH`, `ESXI-LOCKDOWN`, `ESXI-ACCOUNT-LOCK`, `NET-VSS-PROMISC`, `NET-VDS-FORGED`, `NSX-MGR-AUTH-LOCKOUT`, `HV-SMB1`, `HV-SMB-SIGNING`, `KVM-SSH-PASSWORD`, `RW-IMPORT-FW-BACKUP`). Templates are data only; one holding a script, a command or a script block is refused when it loads.

- **Simulated before and after.** VSAT applies the template's patch to a copy of the asset's facts and re-runs only the validator rules. The source evidence is not changed. After always reads as simulated. A failed precondition makes the item not applicable; a missing fact makes the after `UNKNOWN`.
- **Impact and risks.** Each item lists the ATT&CK techniques before and after, affected services from the scenario solver, and dependency risks: `backup-path-cut` (the change cuts an allowed path to a backup vault) and `change-window` (what is unavailable while the asset is in maintenance).
- **Owner, window and rollback** come from the finding's work package. The owner is the work package team, or `unknown`. The recorded before values give an exact restore.
- **Ranking:** `score = 5 x severity + 3 x criticality + 2 x affected services + 2 x exposure - 1 x effort`, with the weights stored on each item. An unknown input is listed; no percentages are shown.
- **Closure.** Run again later with `-Plan <earlier plan.json>`. An item is `closed` only when every validator rule passes on evidence collected after the plan's `createdUtc`. Otherwise it is `open` with a reason (`still-failing`, `stale-evidence`, `absent-evidence`, `applicability-changed`), or `unsupported` when its patch is outside the template. Closure is reported, never applied, and never changes the exit code. Limits: 16 MiB and 20 000 items.

The report's **What-if and plan** page lists the items with their simulated before and after, residual, what was not assessed, risks, work package, score breakdown and closure. Its two download buttons build `plan.json` and `plan.csv` from the plan inside the report, so a redacted report gives the redacted plan.

## Ransomware readiness

The **Ransomware** page of the report answers: **could one stolen account encrypt every hypervisor, and the backups too?** It has three parts.

- **One account reach** lists every account and group by how many hypervisor hosts (ESXi, Hyper-V, KVM) it administers out of the total, worst first. Rights count whether they are granted on the host, through a group or through a vCenter or cluster that manages the host.
- **Ransomware-relevant checks** groups the results of 20 existing rules by status. These rules are tagged `"ransomware": true` in the rule files and cover patching, execInstalledOnly and acceptance level, the ESX Admins group, lockdown mode, SSH, ESXi Shell and SLP, remote syslog, vCenter admin users, NSX backups, recovery evidence, and Hyper-V and KVM patching and admin access.
- **Backup systems** covers the servers you list in `backupSystems` (`[{ "match": "name:backup*" }]`, using the same match syntax as `criticalAssets`). They become blast-radius crown jewels with reason "backup infrastructure", and three rules check each backup VM. A fourth rule reads imported records instead:

| Rule | Severity | Fails when |
|---|---|---|
| `RW-BACKUP-REACHABLE` | critical | A blast-radius entry point has a path to the backup system |
| `RW-BACKUP-COLOCATED` | high | The backup VM runs in the same vSphere cluster, Hyper-V cluster or KVM host as production workloads |
| `RW-BACKUP-SHARED-ADMIN` | high | An account that administers the backup VM's hypervisor also administers production hypervisors |
| `RW-IMPORT-FW-BACKUP` | high | An imported firewall rule allows a blast-radius entry point to reach an imported `backup-vault` record. `UNKNOWN` when no firewall policy was imported or it does not decide every entry point; `PASS` only when an explicit deny decides each. It needs `-ImportEvidence`, not `backupSystems`. |

Without `backupSystems` the `ransomware-readiness` domain is `NOT_APPLICABLE` ("No backup systems declared"). `RW-IMPORT-FW-BACKUP` still runs on imported backup vaults, and its findings count like any other. Missing admin or placement evidence, or a partial blast-radius search, gives `UNKNOWN`, never `PASS`. The fixes are grouped in work package `WP-RANSOMWARE`. The demo declares `backup01`, which fails all three rules.

## OT segmentation lens

For OT and ICS sites, VSAT checks whether the virtualization layer keeps OT workloads apart from IT. Turn it on by giving zones a Purdue level in the scope file: `0`–`3` are OT, `"dmz"` is the IT/OT DMZ, `4`–`5` are IT.

| Rule | Fails when |
|---|---|
| `OT-SHARED-HOST` | One hypervisor host runs both OT and IT workloads |
| `OT-SHARED-VSWITCH` | OT and IT VMs share a virtual switch or libvirt network |
| `OT-SHARED-MGMT` | One management plane manages both OT and IT hosts |
| `OT-IT-ADMIN` | An account administers both OT hosts and IT hosts |
| `OT-IT-PATH` | An OT workload is reachable from an IT entry point in the blast-radius graph |
| `OT-DMZ-BYPASS` | An IT VM reaches a level 0–2 OT VM directly, without passing the DMZ |

Without Purdue levels the `ot-segmentation` domain is `NOT_APPLICABLE`. VSAT audits the hypervisors, virtual networks, management planes and admin rights under OT workloads. It does not scan OT networks, speak industrial protocols or assess PLCs and other field devices.

## AI & GPU isolation

VSAT checks the virtualization layer under AI workloads: whether GPUs and other passed-through devices are isolated from the host and from each other, whether model and dataset storage is protected, and whether a Kubernetes control plane is reachable from workload networks. The `ai-infra` domain is optional.

VMs with a GPU, vGPU, passthrough device or SR-IOV function are found automatically on every platform. Declare what the workloads are with `aiWorkloads` in the scope file (a `role=<role>` tag on the VM works too):

```json
{
  "aiWorkloads": [
    { "match": "name:k8s-cp*",   "role": "k8s-control-plane" },
    { "match": "tag:ml=train",   "role": "training" },
    { "match": "name:registry01", "role": "model-registry", "criticality": "high" },
    { "match": "name:nas-ml*",   "role": "dataset-store" }
  ]
}
```

| Role | Meaning |
|---|---|
| `k8s-control-plane` | Kubernetes API server / etcd node. Crown jewel; `AI-K8S-CP-EXPOSED` checks its network exposure. |
| `k8s-worker` | Kubernetes worker (GPU) node |
| `training` | Model training workload |
| `inference` | Model serving workload |
| `dataset-store` | Holds training data. Crown jewel. |
| `model-registry` | Holds model weights and checkpoints. Crown jewel. |

| Rule | Fails when |
|---|---|
| `AI-IOMMU-OFF` | A KVM host passes devices to guests without an IOMMU |
| `AI-IOMMU-IR` | A KVM host passes devices to guests without interrupt remapping |
| `AI-ACS-OVERRIDE` | A KVM host boots with `pcie_acs_override` |
| `AI-IOMMU-GROUP-SHARED` | A guest's passed-through device shares its IOMMU group with a device it does not own |
| `AI-GPU-SHARED-NO-MIG` | Several guests share one GPU through mediated devices without MIG |
| `AI-SRIOV-HOST` | SR-IOV is enabled on a NIC (ESXi) or switch (Hyper-V) that carries host management |
| `AI-SHARE-WORLD` | A KVM host exports model/dataset storage read-write to everyone, or with `no_root_squash` to a wildcard or subnet |
| `AI-SHARE-SMB` | A Hyper-V host shares model/dataset storage with Everyone / Authenticated Users (Full or Change), or without SMB encryption |
| `AI-SHARE-PLAINTEXT` | An NFS datastore that holds AI VMs uses AUTH_SYS, or a KVM host mounts model/dataset storage without encryption in transit |
| `AI-K8S-CP-EXPOSED` | A declared Kubernetes control plane is reachable over the network from a modeled entry point |

The report's **AI infra** page lists every AI workload with its role, accelerators, failing findings and blast-radius paths, and names the workloads each host or storage finding affects. `ai-infra` is `NOT_APPLICABLE` only when every VM and host reported zero accelerators and no workload is declared. If the accelerator inventory was denied or not collected (for example when replaying evidence from an earlier VSAT version), it is `UNKNOWN` with the reason.

## Audit pack

`-AuditPack` turns one run (or the replay of its package) into the files an auditor files away. It maps every VSAT rule to framework controls and adds the sign-offs and exceptions recorded in the scope file. It changes no finding.

```powershell
.\vsat.ps1 -Replay .\assessment.vsat.zip -Receipt VSAT-7Q2M-XK4D-9HNB-3TRE -ScopeFile .\scope.json -AuditPack
```

| Framework | What VSAT ships | Mapping status |
|---|---|---|
| NIST SP 800-53 Rev. 5 | Every rule mapped by rule category, with a short VSAT paraphrase per control | `proposed` |
| IEC 62443-3-3 (system requirements) | SR identifiers and VSAT paraphrases only, no IEC text | `proposed` |
| MITRE ATT&CK mitigations | Each rule's mitigation, checked against the pinned ATT&CK catalog | `proposed` |
| DISA STIG (VMware vSphere 8.0 ESXi, vCenter, Virtual Machine) | STIG IDs proposed by `build/Import-StigXccdf.ps1` from the DISA package, pinned by SHA-256 | `proposed` |
| CIS Benchmarks | Nothing: bring your license and import a reviewed mapping with `build/Import-CisMapping.ps1` | import required |

A mapping is `verified` only when it carries a reviewer, a review date, a confirmed framework edition and a source reference; anything else is shown as unverified and never counts toward a verified result. [compliance-mapping.md](compliance-mapping.md) describes the review workflow. ISO/IEC 27001 is not included: VSAT would ship it only as rows derived from a pinned public NIST mapping.

**Control states.** Each control collects the findings of the rules mapped to it. The worst state wins:

| State | Meaning |
|---|---|
| `not-satisfied` | A mapped check failed (with no approved, active exception), or a manual sign-off says not satisfied |
| `not-assessed` | Evidence is missing (`UNKNOWN` or `ERROR`), or nothing but `NOT_APPLICABLE` results. Missing evidence is never satisfied. |
| `manual-open` | Manual checks without a valid sign-off |
| `excepted` | Failures covered by an approved, active exception |
| `partial` | Passing checks mixed with open manual checks or exceptions |
| `manual-signed-off` | Only manual checks, all signed off |
| `satisfied` | Every mapped check passed (signed-off manual checks included) |

**Sign-offs** (`signoffs` in the scope file) close `MANUAL` findings: `ruleId`, `asset` (`name:`, `type:`, `tag:`, `id:`, `zone:` or a name pattern), `reviewer`, `decision` (`satisfied`, `not-satisfied`, `not-applicable`), `evidenceRef`, `dateUtc` and optionally `expires`. The register shows each as `valid`, `expired`, `incomplete` (no reviewer, date or known decision), `orphan` (no matching manual finding) or `conflict` (satisfied on an automated `FAIL`, or two valid sign-offs that disagree).

**Exceptions** gain optional `approver`, `compensatingControl` and `ticket`. The register flags `unapproved`, `expired`, `no-expiry` and `orphan`. Only an approved, active exception makes a control `excepted`; the finding stays `FAIL` either way.

| File in `audit-pack/` | Contents |
|---|---|
| `control-matrix.csv` | One row per framework control: state, mapping status, mapped rules, assets and result counts |
| `control-matrix.html` | The same matrix plus both registers as a standalone page (no script, works from `file://`) |
| `signoffs.csv`, `exceptions.csv` | The sign-off and exception registers |
| `assessment.vsat.zip` | Copy of the evidence package |
| `manifest.json` | SHA-256 of every file above and the package's receipt code |

CSV cells beginning with `=`, `+`, `-` or `@` are prefixed with a quote. The report's **Compliance** page shows the same matrix with a framework selector.

## Signing and verifying evidence

```powershell
.\vsat.ps1 -Replay .\assessment.vsat.zip -Cli -SignEvidence ~\.ssh\id_ed25519
.\vsat.ps1 -VerifyEvidence .\assessment.vsat.zip -TrustedSigners .\allowed_signers -Cli
```

Both need the OpenSSH client with `ssh-keygen -Y` (OpenSSH 8.1 or later) on `PATH`. Older Windows inbox clients (OpenSSH 7.7) lack `-Y`; install a newer OpenSSH client then. VSAT holds no keys and no signing code.

`-SignEvidence` works on any run that writes a package, except `-CollectOnly` (that package has no evidence manifest; sign it when you replay it). It writes `assessment.vsat.zip.sigstatement.json` and `assessment.vsat.zip.sig` beside the zip, and the same pair beside `assessment.redacted.vsat.zip` with `-Redact`. The zip and its receipt do not change. Keys: Ed25519 or ECDSA P-256. For a key in ssh-agent or on a hardware token, give its `.pub` file. A key with a passphrase needs ssh-agent. The signing time in the statement comes from the signer's clock and is reported as asserted, not trusted.

`-VerifyEvidence` checks every file in the zip against `evidence-manifest.json`, then the signature. It goes only with `-TrustedSigners`, `-OutputPath`, `-Cli` and `-NoBrowser`. It writes `verify.json` and prints two separate lines: `Signature:` and `Assessment status:`. A signature proves the package is unchanged and that the signer held the key; it does not make the assessment complete.

| Exit | Meaning |
|---|---|
| `0` | Files match and the signer is listed in `-TrustedSigners` |
| `2` | Files match, but the package is unsigned, from VSAT 2.x (legacy), or signed without `-TrustedSigners` (self-asserted) |
| `3` | A file was changed, added or removed, the zip is unsafe, the manifest format is unknown, the key is wrong or outside its validity window, or OpenSSH is missing. Nothing is replayed. |

When the check passes, the package is replayed into `-OutputPath` as with `-Replay`, and the receipt line stays last.

**Key validity.** OpenSSH signatures carry no time, so `valid-after` and `valid-before` in `allowed_signers` are checked at the package's `createdUtc` from its evidence manifest, not at today's date. A key that expired after the package was made still verifies; a key that had already expired does not. Write those dates with a `Z` suffix (`valid-before="20270101000000Z"`); without it OpenSSH reads them as local time. `createdUtc` is written by whoever made the package, so a window does not stop the holder of an expired key from signing a package dated inside it: remove a key you no longer trust from `allowed_signers`.

To check a signature without VSAT, run this in cmd or a POSIX shell (PowerShell has no `<` redirection): `ssh-keygen -Y verify -f allowed_signers -I <principal> -n vsat-evidence -s assessment.vsat.zip.sig < assessment.vsat.zip.sigstatement.json`, then compare the statement's `manifestSha256` with the sha256 of `evidence-manifest.json` inside the zip.

**Signatures from VSAT 3.0.0 on Windows PowerShell 5.1.** When the console used UTF-8 (code page 65001), VSAT 3.0.0 on Windows PowerShell 5.1 signed the bytes `EF BB BF` followed by the statement, not the statement alone. Those signatures do not verify with the command above, and 3.0.0 on 5.1 rejected signatures made anywhere else. From 3.0.1 VSAT signs and verifies the exact statement file on every edition. It still accepts a 3.0.0 signature over `EF BB BF` + statement, with the same exit code, and marks it in `verify.json` (`signature.legacyBom: true`) and on the `Signature:` line. That is safe: the signature still covers every byte of the statement. To check such a signature with ssh-keygen alone, put the three bytes in front of the statement first, for example `printf '\357\273\277' | cat - assessment.vsat.zip.sigstatement.json | ssh-keygen -Y verify ... -s assessment.vsat.zip.sig`.

A manual attestation in `-ImportEvidence` may carry `<file>.sig` (namespace `vsat-attestation`). Its records show `signed-trusted`, `signed-self-asserted` (no `-TrustedSigners`) or `unsigned`; a signature that does not verify rejects the file.

## Result and coverage states

| Result | Meaning |
|---|---|
| `PASS` | Evidence collected and meets the profile expectation |
| `FAIL` | Evidence collected and violates the expectation |
| `MANUAL` | Cannot be decided automatically; a person must review it |
| `NOT_APPLICABLE` | Evidence shows the control does not apply |
| `UNKNOWN` | Evidence missing: denied, unsupported, or required operator input absent |
| `ERROR` | Collector or evaluator failure |

Domain coverage: `ASSESSED`, `PARTIAL`, `INCOMPLETE`, `UNKNOWN`, `NOT_APPLICABLE`, `REVIEW`. `UNKNOWN` results never improve coverage.
