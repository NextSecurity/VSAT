# Quick start: from zero to a report for your auditor

Every step is one command to copy, what it does, and what you should see. Windows comes first. macOS and Linux follow where a step differs.

Want to try VSAT before touching a real vCenter? Do steps 1 and 3, then run `.\vsat.ps1 -Demo -Cli`. It uses a built-in synthetic lab and connects to nothing.

## Step 0: What you need

| Item | Requirement |
|---|---|
| Runner machine | Windows x64 is the supported runner. macOS and Linux run VSAT with PowerShell 7 too, see [limitations.md](limitations.md#platforms). |
| PowerShell | 7.4 or later recommended; Windows PowerShell 5.1 also works (step 1) |
| PowerCLI | `VCF.PowerCLI` for VMware targets (step 2) |
| Network | HTTPS (TCP 443) from the runner to vCenter (or ESXi) and to NSX Manager |
| vCenter account | Read-only role, assigned at the vCenter root with "Propagate to children" ([privileges.md](privileges.md#vcenter)) |
| NSX account | Auditor role ([privileges.md](privileges.md#nsx)) |

VSAT only reads. It changes nothing on vCenter, ESXi or NSX.

## Step 1: Check or install PowerShell 7

```powershell
pwsh -Version
```

- **What it does:** prints the PowerShell 7 version, if it is installed. Works in Command Prompt, Windows PowerShell and Terminal.
- **Success:** `PowerShell 7.4.0` or higher. "pwsh is not recognized" means it is not installed yet. Windows PowerShell 5.1 (`powershell.exe`, built into Windows) is a different program. VSAT runs on it too, but PowerShell 7.4+ is recommended: it draws the live progress line, and it is what the offline package ships.

To install it on Windows:

```powershell
winget install --id Microsoft.PowerShell -e
```

No winget? Download the MSI from [Microsoft's install page](https://learn.microsoft.com/powershell/scripting/install/installing-powershell-on-windows). No internet on the runner? Use the [offline package](offline-package.md), which ships its own PowerShell 7.

macOS and Linux:

```bash
brew install --cask powershell        # macOS
sudo apt-get install -y powershell    # Debian/Ubuntu
sudo dnf install -y powershell        # RHEL/Rocky/Alma
```

On Linux, add Microsoft's package repository first, as [Microsoft's Linux install page](https://learn.microsoft.com/powershell/scripting/install/installing-powershell-on-linux) shows for your distribution.

- **Success:** `pwsh -Version` prints `PowerShell 7.4.0` or higher.

Do steps 2 to 7 in one PowerShell 7 window (`pwsh`).

## Step 2: Install PowerCLI

```powershell
Install-Module VCF.PowerCLI -Scope CurrentUser
```

- **What it does:** installs VMware PowerCLI for your user only. No administrator rights needed.
- **Success:** the prompt comes back with no red text. If PowerShell asks whether to trust the PSGallery repository, answer `Y`.

If `VMware.PowerCLI` is already installed, Broadcom recommends removing it first: `Uninstall-Module VMware.PowerCLI -AllVersions`. VSAT needs no other PowerCLI setting.

No internet on the runner? The [offline package](offline-package.md) carries the pinned PowerCLI modules in a `modules` folder next to `vsat.ps1`, and VSAT loads them from there.

## Step 3: Download VSAT and check it

Windows, in a new folder such as `C:\vsat`:

```powershell
$u="https://github.com/NextSecurity/VSAT/releases/latest/download";iwr "$u/vsat.ps1" -OutFile vsat.ps1;iwr "$u/SHA256SUMS.txt" -OutFile SHA256SUMS.txt;$h=((gc SHA256SUMS.txt|?{$_ -match '\svsat\.ps1$'}) -split '\s+')[0];if((Get-FileHash vsat.ps1).Hash -ne $h){throw 'checksum mismatch - do not run'};"checksum OK"
```

- **What it does:** downloads `vsat.ps1` and `SHA256SUMS.txt`, then compares the file's SHA-256 with the published one.
- **Success:** `checksum OK`. If you see `checksum mismatch - do not run`, delete the file and download again.

```powershell
Unblock-File .\vsat.ps1
Set-ExecutionPolicy -Scope Process Bypass
```

- **What it does:** `Unblock-File` removes the "downloaded from the internet" mark. `Set-ExecutionPolicy -Scope Process` lets scripts run in this window only. It ends when you close the window and changes nothing else on the machine.
- **Success:** no output. If PowerShell asks to confirm the policy change, answer `Y`.

macOS and Linux:

```bash
u=https://github.com/NextSecurity/VSAT/releases/latest/download; curl -fsSLO $u/vsat.ps1 -O $u/SHA256SUMS.txt && grep ' vsat.ps1$' SHA256SUMS.txt | (sha256sum -c - 2>/dev/null || shasum -a 256 -c -)
```

- **Success:** `vsat.ps1: OK`. Then start PowerShell with `pwsh` in that folder.

## Step 4: Run the readiness check

```powershell
.\vsat.ps1 -Doctor -Server vc01.corp.example.com -NsxServer nsx01.corp.example.com
```

- **What it does:** checks PowerShell, PowerCLI, the output folder, and whether each address answers on 443 with a certificate this machine trusts. It does not sign in and does not start an audit.
- **Success:** every line is `[OK  ]` or `[WARN]`, and the exit code is `0`. Any `[FAIL]` line makes the exit code `3` and names its fix.

Example from a macOS machine without PowerCLI, against a test server with a self-signed certificate (shortened):

```text
VSAT readiness check
  [OK  ] PowerShell runtime: PowerShell 7.5.2 (Core)
  [OK  ] Language mode: FullLanguage
  [WARN] Offline modules folder: No ./modules folder next to vsat.ps1; using modules already installed on this machine
  [FAIL] VMware PowerCLI: VMware.VimAutomation.Core not found. Fix: Install-Module VCF.PowerCLI -Scope CurrentUser -RequiredVersion 9.1.1.25718932 (or use the complete offline package)
  [OK  ] TLS helper: Certificate probing and per-endpoint pinning available
  [WARN] Endpoint 127.0.0.1:18444: Reachable; certificate NOT trusted (RemoteCertificateNameMismatch, RemoteCertificateChainErrors). Import the issuing CA, or approve this exact fingerprint with -TrustedThumbprint "127.0.0.1:18444=963e6e8771fed05c8b2aad8b7d50d7dc74de6bf76328b1273e01eef73c355048" after verifying it out of band.
```

How to read it:

- `[FAIL] VMware PowerCLI`: go back to step 2.
- `[WARN] Offline modules folder`: fine when PowerCLI is installed (step 2).
- `[WARN] Endpoint ... certificate NOT trusted`: common with the default vCenter and NSX certificates. Step 6 shows two ways to approve the fingerprint.
- `[FAIL] Endpoint ... Cannot reach`: name resolution or the firewall. Try the IP address instead of the name.

## Step 5: Pick the right accounts

| System | Formats VSAT accepts | Example |
|---|---|---|
| vCenter or ESXi | `user@domain`, `DOMAIN\user`, or a vCenter SSO account | `jdoe@corp.example.com`, `CORP\jdoe`, `audit@vsphere.local` |
| NSX Manager | `user@domain` for directory accounts, or a local NSX user | `jdoe@corp.example.com`, `audit` |

- **vCenter:** VSAT passes the name to vCenter unchanged. A name with a domain is checked against that domain, if it is one of vCenter's identity sources. A name without a domain goes to the default identity source ([vSphere Authentication with vCenter Single Sign-On](https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/8-0/vsphere-authentication/vsphere-authentication-with-vcenter-single-sign-on.html)). If one form is rejected, try the other. `administrator@vsphere.local` shows the SSO format only: use a dedicated read-only account such as `audit@vsphere.local`.
- **NSX:** directory users sign in as `user@domain`, and the domain must match an LDAP or VIDM identity source configured in NSX ([NSX 4.2.2 API guide](https://developer.broadcom.com/xapis/nsx-t-data-center-rest-api/4.2.2/): "If the user is a remote user, append "@domain" to the username").
- **`DOMAIN\user` for NSX:** VSAT converts it to `user@domain` only when `DOMAIN` is the domain of the Windows session you run VSAT in. Anywhere else (another domain, macOS, Linux), type `user@domain` yourself.
- **Not supported:** vCenter logins that go through an external identity provider with MFA (AD FS, Entra ID, Okta, Ping). VSAT signs in with a user name and password. Those logins need PowerCLI's token sign-in ([New-VISamlSecurityContext](https://developer.broadcom.com/powercli/latest/vmware.vimautomation.core/commands/new-visamlsecuritycontext)), which VSAT does not use. Ask for a local SSO account such as `audit@vsphere.local`.

## Step 6: Run the assessment

Recommended:

```powershell
.\vsat.ps1 -Guided
```

- **What it does:** asks for the vCenter and NSX addresses, then shows each certificate's trust status and SHA-256 fingerprint. If a certificate is not trusted by this machine, open the address in a browser, compare the fingerprint, and type `YES`. Only then does VSAT ask for the two accounts and start collecting.
- **Success:** progress lines appear (step 7). If you type anything other than `YES`, VSAT prints `Stopped. Nothing was collected.` and exits with code `4`.

You can pass the addresses up front: `.\vsat.ps1 -Guided -Server vc01.corp.example.com -NsxServer nsx01.corp.example.com`. Enter `none` at the NSX prompt only if NSX is not deployed. That is recorded in the report.

Manual alternative, for when you already have the fingerprints (from step 4 or from `-Guided`):

```powershell
$vc  = Get-Credential -Message 'vCenter read-only account'
$nsx = Get-Credential -Message 'NSX Auditor account'
.\vsat.ps1 -Cli -Server vc01.corp.example.com -NsxServer nsx01.corp.example.com -Credential $vc -NsxCredential $nsx -TrustedThumbprint "vc01.corp.example.com=HEX","nsx01.corp.example.com=HEX"
```

- **What it does:** the same run without prompts for addresses. Replace each `HEX` with the 64-character fingerprint. The colon form a browser shows (`96:3E:6E:...`) works too.
- **Success:** progress lines appear, as in step 7.

DNS does not resolve the names? Use the IP addresses in `-Server`, `-NsxServer` and in the `-TrustedThumbprint` keys: `-Server 10.0.0.10 -TrustedThumbprint "10.0.0.10=HEX"`. The host part of each pin must match the address exactly. A URL pasted from the browser (`https://vc01.corp.example.com/`) is accepted and trimmed to the host name.

## Step 7: Read the output and send the results

Each step prints one line when it finishes: status, step, object count and time. On PowerShell 7 in a terminal, a live line at the bottom shows the running step, a bar with items done, elapsed time, an ETA when VSAT knows the item count, and the step number. Set `$env:NO_COLOR = '1'` before the run to get the finished lines only, for example when you capture the run with `Start-Transcript`. Windows PowerShell 5.1 always gets the finished lines only.

Excerpt from `.\vsat.ps1 -Demo -Cli` (synthetic lab, no connectivity):

```text
[demo] Running against the built-in synthetic lab (no connectivity)
   ok     Loaded synthetic lab evidence (no collection)                 54ms
   ok     Correlating inventory                                   704ms
   ok     Evaluating rules                                        11.1s
   ...
==============================================================================
 STATUS: COMPLETE: FINDINGS PRESENT
...
 Step timings
   Loaded synthetic lab evidence (no collection)                 54ms
   ...
   Writing report and evidence package                          5.0s
   Total                                                       20.7s

 Receipt: VSAT-TT8J-MBB9-QX2Z-B52B   (read this code to your auditor)
```

- `ok` means the step finished. Any other tag (`DENIED`, `ERROR`, `FAILED`, `SKIPPED`, `UNSUPPORTED`) means that data was not collected. The checks that need it report `UNKNOWN`, never `PASS`.
- `STATUS` and the exit code tell you whether the run is complete ([exit codes](usage.md#exit-codes)).
- The files go to `.\vsat-output\<date-time>\` unless you set `-OutputPath`. The full list is under [Outputs](usage.md#outputs).
- The last line is the receipt code.

What to send your auditor:

1. Read the receipt code to them, on the call if you can.
2. Send `assessment.vsat.zip` from the output folder, over a channel you trust. It describes your infrastructure in detail.
3. They check it with `.\vsat.ps1 -Replay .\assessment.vsat.zip -Receipt <code>`.

If your auditor asked for a collect-only run, add `-CollectOnly`. The steps are in [When the customer runs VSAT](usage.md#when-the-customer-runs-vsat).

## Step 8: Troubleshooting

| Error text | Cause | Fix |
|---|---|---|
| `Exception setting "TreatControlCAsInput": "The handle is invalid."` | VSAT before 2.8.0, started without a console input handle (ISE, remote session, some launchers) | Download 2.8.0 or later (step 3) |
| `Invalid URI: The hostname could not be parsed.` (from PowerCLI) | VSAT before 2.8.0 with a URL such as `https://vc01/` in `-Server` | Download 2.8.0 or later (step 3). It accepts URLs. |
| `No such host is known` (Windows wording; macOS says `nodename nor servname provided, or not known`) | The runner cannot resolve the name | `.\vsat.ps1 -Guided -Server 10.0.0.10 -NsxServer 10.0.0.20` (use the IP addresses) |
| `The remote certificate is invalid according to the validation procedure: RemoteCertificateNameMismatch, RemoteCertificateChainErrors` | The certificate is not trusted by this machine, or does not name the address you used (common with IP addresses) | `.\vsat.ps1 -Guided -Server <address>`, or `.\vsat.ps1 -Doctor -Server <address>` and add the printed `-TrustedThumbprint` value |
| `Collection aborted: <reason>` | Collection stopped early. The summary lists each endpoint with the same reason. | Fix the reason shown, then run again. Details are in `collection.log` in the output folder. |
| `NSX rejected the login. Check the password and the user name format: ...` | Wrong password, wrong name format, or no NSX role | Sign in as `jdoe@corp.example.com` or a local NSX user, check the password, and ask for the Auditor role |
| `The file ...\vsat.ps1 is not digitally signed. You cannot run this script on the current system.` (Windows wording) | Windows blocks downloaded scripts | `Unblock-File .\vsat.ps1; Set-ExecutionPolicy -Scope Process Bypass` |
| `vsat : The 'vsat' command was found in the module 'VSAT', but the module could not be loaded. For more information, run 'Import-Module VSAT'.` (Windows PowerShell 5.1 wording; PowerShell 7 also gives the reason, for example `...VSAT.psm1 cannot be loaded because running scripts is disabled on this system.`) | VSAT installed from the PowerShell Gallery, and the execution policy is Restricted (the Windows client default) or AllSigned, which blocks the module's `VSAT.psm1` | `Set-ExecutionPolicy -Scope Process Bypass`, then `vsat` again |
| `Parameter cannot be processed because the parameter name 'Nsx' is ambiguous.` | `-Nsx` matches several parameters | Type the full name: `-NsxServer nsx01.corp.example.com` |
| `Invalid -TrustedThumbprint '...'. Expected host=SHA256HEX.` | Missing `=`, or a short or wrong fingerprint | `-TrustedThumbprint "vc01.corp.example.com=<64 hex characters>"`, copied from `-Doctor` |
| `Cannot find an overload for "Probe" and the argument count: "4".` | An older VSAT ran earlier in the same PowerShell window and its TLS helper is still loaded | Close the window, open a new PowerShell 7 window, run `Set-ExecutionPolicy -Scope Process Bypass` again, then run VSAT |
| `-Guided needs an interactive console. Run it in a PowerShell window, or use -Cli with -TrustedThumbprint.` | `-Guided` was started from a script, scheduler or redirected input (exit code `3`) | Run it in a PowerShell window, or use the manual command in step 6 |
| `Cannot check certificate fingerprints on this machine (TLS helper unavailable). Run .\vsat.ps1 -Doctor, or pass -TrustedThumbprint yourself.` | VSAT could not compile its certificate helper, for example because application control blocks `Add-Type` (exit code `3`) | `.\vsat.ps1 -Doctor`, then follow its `TLS helper` line |

Still stuck? Look in `collection.log` in the output folder, then see [SUPPORT.md](../SUPPORT.md).
