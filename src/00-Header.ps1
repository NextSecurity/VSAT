<#
.SYNOPSIS
    VSAT - Virtualization Security Audit Tool for VMware vSphere, vCenter, ESX/ESXi and NSX.

.DESCRIPTION
    Read-only security assessment of VMware infrastructure including mandatory NSX
    coverage. Produces an offline interactive report, machine-readable findings,
    CSV worklists and an integrity-hashed evidence package.

    VSAT never modifies the assessed infrastructure. Mitigations are guidance only.

.PARAMETER Server
    vCenter Server or ESXi endpoints to assess.
.PARAMETER NsxServer
    NSX Manager endpoints to assess. NSX is a mandatory audit domain.
.PARAMETER Credential
    Credential for -Server endpoints. Prompted securely when omitted.
.PARAMETER NsxCredential
    Credential for -NsxServer endpoints. Prompted securely when omitted.
.PARAMETER NsxDeclaredAbsent
    Operator declaration that NSX is not deployed in scope. Recorded and checked
    against discovery evidence; it never produces an NSX security pass.
.PARAMETER ScopeFile
    Credential-free JSON scope file (endpoints, exclusions, zones, criticality,
    native VLANs, authorized collectors, exceptions).
.PARAMETER AuditProfile
    Evaluation profile: standard (default) or strict. Alias: -Profile.
.PARAMETER OutputPath
    Output folder. Defaults to .\vsat-output\<timestamp>.
.PARAMETER Cli
    Terminal-only workflow; no browser.
.PARAMETER Guided
    Interactive terminal run for field use (implies -Cli). Asks for the vCenter and NSX
    addresses, shows each certificate's SHA-256 fingerprint and trust status, and pins an
    untrusted certificate only after you compare it with the browser and type YES. Then it
    asks for credentials and runs the assessment. Needs an interactive console.
.PARAMETER Doctor
    Readiness check only.
.PARAMETER Replay
    Re-open and re-evaluate an evidence package (.vsat.zip) or evidence.json offline.
.PARAMETER Baseline
    Previous evidence package to compare against (drift).
.PARAMETER Redact
    Also write a redacted sharing copy with consistent pseudonyms.
.PARAMETER TrustedThumbprint
    Per-endpoint certificate pin, "host=SHA256HEX". Checked on every connection.
.PARAMETER SkipCertificateCheck
    Last resort for an untrusted vCenter, ESXi or NSX certificate: connect without checking it, for this run only. A -TrustedThumbprint pin still wins. The report lists the endpoints that were not checked.
.PARAMETER Port
    Loopback port for the local UI. 0 selects a free port.
.PARAMETER NoBrowser
    Do not open a browser automatically.
.PARAMETER Demo
    Run against the built-in synthetic lab. No connectivity or credentials.
.PARAMETER Version
    Print version information and exit.
.PARAMETER HyperVServer
    Microsoft Hyper-V hosts to assess over PowerShell remoting (WinRM). Use "https://host"
    for WinRM over HTTPS, or "localhost" to assess the local host.
.PARAMETER HyperVCredential
    Credential for -HyperVServer. Omit to use the current Windows identity (Kerberos).
.PARAMETER HyperVEvidence
    Import Hyper-V collector output (JSON) produced offline by vsat-hyperv-collect.ps1.
.PARAMETER KvmServer
    KVM/libvirt hosts to assess over SSH (key authentication only; host key must be known
    or pinned with -TrustedThumbprint "host=SHA256:<base64>"). Use "host:port" for non-22.
.PARAMETER KvmUser
    SSH user for -KvmServer (read access to libvirt, e.g. a member of the libvirt group).
.PARAMETER KvmEvidence
    Import output of vsat-kvm-collect.sh produced offline on a KVM host.
.PARAMETER ExportCollector
    Write the read-only offline collector script for a platform to -OutputPath and exit.
.PARAMETER EngagementStart
    Start of the engagement change window (yyyy-MM-dd). Default: 30 days before the run;
    at most 180 days back. Changes the platforms recorded since then form the timeline.
.PARAMETER CollectOnly
    Collect and write only assessment.vsat.zip, collection.log and manifest.json, then show
    the receipt code. No findings and no report; the auditor replays the package.
.PARAMETER Receipt
    With -Replay: verify the package against the receipt code read out when it was
    collected (VSAT-XXXX-XXXX-XXXX-XXXX). A mismatch stops with exit code 3.
.PARAMETER AuditPack
    Also write audit-pack/: the control matrix (NIST SP 800-53, DISA STIG, ATT&CK mitigations,
    IEC 62443-3-3) as CSV and offline HTML, the sign-off and exception registers, a copy of the
    evidence package and a manifest with hashes and the receipt code. Works with -Demo and -Replay.
.PARAMETER ImportEvidence
    Folder with import.json (format vsat-import/1) and the inventory exports it lists (facility,
    network, identity, backup) as CSV or JSON, or native NetBox and Redfish JSON exports, read
    offline (VSAT never calls those APIs). A file that is malformed, too large or holds a secret
    is rejected whole and the run exits 2; a -CollectOnly run still exits 0, and the replay of its
    package exits 2. Works with -Cli, -Demo and -CollectOnly.
.PARAMETER Scenario
    Scenario file (vsat-scenario/1) for the offline what-if model: remove nodes, edges or imported
    firewall rules and see what is affected (known, possible or unknown). Simulated on the model;
    no target is contacted. Writes scenarios.json. Works with -Cli, -Demo and -Replay.
.PARAMETER Plan
    plan.json from an earlier run. Each item closes only when every validator rule passes on evidence collected after that plan; otherwise it stays open with a reason. Every run writes its own plan.json and plan.csv; VSAT never applies a plan.
.PARAMETER VerifyEvidence
    Check an assessment.vsat.zip (every file against evidence-manifest.json) and its detached
    signature (<zip>.sig over <zip>.sigstatement.json), then replay it into -OutputPath and write
    verify.json. Goes only with -TrustedSigners, -OutputPath, -Cli and -NoBrowser. Exits 0 when the
    signer is in -TrustedSigners, 2 when the package is unsigned, legacy or only self-asserted, and
    3 on tampering, a wrong or expired key or an unreadable package (nothing is replayed then).
    Never exits 1. Needs OpenSSH ssh-keygen 8.1 or later on PATH for signed packages.
.PARAMETER SignEvidence
    Sign the evidence package with this SSH key (Ed25519 or ECDSA P-256) through the local OpenSSH
    ssh-keygen -Y sign. Give a private key file, or its .pub file when the key is in ssh-agent or
    on a hardware token. Writes <zip>.sigstatement.json and <zip>.sig beside the zip (and beside
    the redacted zip with -Redact); the zip and its receipt do not change. Not with -CollectOnly:
    replay that package with -SignEvidence instead.
.PARAMETER TrustedSigners
    OpenSSH allowed_signers file for -VerifyEvidence and signed attestations in -ImportEvidence.
    valid-after/valid-before apply at the package's creation time; write those dates with a Z
    suffix (for example 20270101000000Z), otherwise OpenSSH reads them as local time.

.EXAMPLE
    .\vsat.ps1
.EXAMPLE
    .\vsat.ps1 -Server vc01.example.local -NsxServer nsx01.example.local -Cli
.EXAMPLE
    .\vsat.ps1 -Guided
.EXAMPLE
    .\vsat.ps1 -Replay .\assessment.vsat.zip
.EXAMPLE
    .\vsat.ps1 -CollectOnly -EngagementStart 2026-09-01
.EXAMPLE
    .\vsat.ps1 -Replay .\assessment.vsat.zip -Receipt VSAT-7Q2M-XK4D-9HNB-3TRE
.EXAMPLE
    .\vsat.ps1 -Replay .\assessment.vsat.zip -ScopeFile .\scope.json -AuditPack

.NOTES
    Exit codes: 0 complete/no failing automated controls, 1 complete/findings present,
    2 incomplete/unknown mandatory coverage, 3 fatal failure, 4 canceled.
    https://github.com/NextSecurity/VSAT  (MIT License)
#>
[CmdletBinding()]
param(
    [string[]]$Server,
    [string[]]$NsxServer,
    [System.Management.Automation.PSCredential]$Credential,
    [System.Management.Automation.PSCredential]$NsxCredential,
    [switch]$NsxDeclaredAbsent,
    [string]$ScopeFile,
    [ValidateSet('standard', 'strict')]
    [Alias('Profile')]
    [string]$AuditProfile = 'standard',
    [string]$OutputPath,
    [switch]$Cli,
    [switch]$Guided,
    [switch]$Doctor,
    [string]$Replay,
    [string]$Baseline,
    [switch]$Redact,
    [string[]]$TrustedThumbprint,
    [switch]$SkipCertificateCheck,
    [ValidateRange(0, 65535)]
    [int]$Port = 0,
    [switch]$NoBrowser,
    [switch]$Demo,
    [switch]$Version,
    [string[]]$HyperVServer,
    [System.Management.Automation.PSCredential]$HyperVCredential,
    [string[]]$HyperVEvidence,
    [string[]]$KvmServer,
    [string]$KvmUser,
    [string[]]$KvmEvidence,
    [ValidateSet('hyperv', 'kvm')]
    [string]$ExportCollector,
    [string]$EngagementStart,
    [switch]$CollectOnly,
    [string]$Receipt,
    [switch]$AuditPack,
    [string]$ImportEvidence,
    [string]$Scenario,
    [string]$Plan,
    [string]$VerifyEvidence,
    [string]$SignEvidence,
    [string]$TrustedSigners,
    [Parameter(DontShow)]
    [switch]$LibraryMode
)

$ErrorActionPreference = 'Stop'
