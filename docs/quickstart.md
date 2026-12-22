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

### Self-signed TLS cert

A fresh vCenter or NSX Manager usually has a self-signed TLS cert. By default VSAT only connects to a server whose TLS cert this machine trusts, or that you approved by its fingerprint. The last resort is `-SkipCertificateCheck` or the browser checkbox, for that run only (see the end of this section).

The easy way is `-Guided`: it shows each fingerprint and asks you to type `YES`.

```powershell
.\vsat.ps1 -Guided -Server vc01.corp.example.com -NsxServer nsx01.corp.example.com
```

With `-Cli`, a run that fails on untrusted TLS certs ends with one command that approves all of them. Before you run it, check each fingerprint it lists: open `https://<host>` in a browser, view the TLS cert, and compare its SHA-256 fingerprint with the one VSAT printed. The fix steps look like this (fingerprints shortened):

```text
      1. Compare this fingerprint with what your browser shows for
         https://vc01.corp.example.com:
         96:3E:6E:87:...
      2. Compare this fingerprint with what your browser shows for
         https://nsx01.corp.example.com:
         4A:1F:C2:09:...
      3. If they all match, run this command. VSAT asks for the passwords
         again:
         .\vsat.ps1 -Server vc01.corp.example.com -NsxServer nsx01.corp.example.com -Cli -TrustedThumbprint 'vc01.corp.example.com=963e6e87...','nsx01.corp.example.com=4a1fc209...'
```

Copy the command from your own console, not from this page: it holds the real 64-character fingerprints. `.\vsat.ps1 -Doctor -Server <address>` prints the same `-TrustedThumbprint` value without starting a run.

Cannot check the fingerprints? As a last resort, run with `-SkipCertificateCheck`. VSAT then connects without checking the TLS certs, for that run only. It cannot tell the real server from an impostor, so it warns before sending any password, and report.html lists the endpoints it did not check. In the browser, the same choice is the Continue without checking box on the sign-in form.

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

### When a run fails, VSAT prints the fix

From 3.1.0, a run that fails ends with a block titled `WHAT FAILED AND WHAT TO RUN NEXT`, before the receipt line when there is one. Each problem in it has three parts:

- `Why:` one sentence on the cause (`What happened:` when VSAT does not recognize the error).
- `Fix:` numbered steps. Each command sits on its own line, ready to copy.
- `Details:` what to search for in `collection.log`, usually a code such as `VSAT-ERR-0001`.

If you are helping someone over the phone, ask them to read you the title and the lines under `Fix:`. This is a real block for an NSX Manager that refused the connection:

```text
==============================================================================
 WHAT FAILED AND WHAT TO RUN NEXT (1 problem)
==============================================================================
 1. NSX nsx01.corp.example.com: nothing accepts connections on TCP 443
    Why: nsx01.corp.example.com answered, but refused the connection on TCP
         443.
    Fix:
      1. Test the port from this machine:
         Test-NetConnection nsx01.corp.example.com -Port 443
      2. If the test fails, check that 443 is the right port and that the NSX
         service on nsx01.corp.example.com is running.
      3. Then run the same command again:
         .\vsat.ps1 -NsxServer nsx01.corp.example.com -Cli
    Details: collection.log, search for VSAT-ERR-0001
------------------------------------------------------------------------------
 Still stuck? Send these two files to your VSAT support contact.
 They contain host names, so never attach them to a public issue:
   C:\vsat-output\20261221-101500\collection.log
   C:\vsat-output\20261221-101500\troubleshooting.txt
==============================================================================
```

The rerun command repeats the parameters you used, never a password. VSAT asks for credentials again. Every copy shows the signing key as `<path to your signing key>`, on screen, in `troubleshooting.txt` and in `report.html`. The copy in `report.html` also shows your user folder as `<user>`.

When reads were refused, the run still completes and the block says how many, names up to five of them, and says that the checks needing them show `UNKNOWN`. Before asking for more rights, find the area each name belongs to in [privileges.md](privileges.md). It lists rights by area, such as host configuration or appliance settings. Some areas need more than the documented role, and leaving them out is allowed.

When reads failed for another reason, such as a service that is down or a tool that is missing on the host, the block says how many failed, names up to five of them, quotes the first error and tells you to search `collection.log` for `read: Read`. Fix the cause on the host and run again, or leave those checks at `UNKNOWN`. <!-- vsat:reads -->

### Where the files are

- `troubleshooting.txt` holds the same text as the screen. VSAT writes it next to `collection.log` only when something failed or a read was refused. It is not inside `assessment.vsat.zip` and the receipt code does not cover it.
- `collection.log` holds the full detail under each `VSAT-ERR-` code: the phase, the target, the call that failed (for example `POST /api/session/create`), the last calls to the same host, the exception chain with error codes, and the script lines involved. An environment block at the top gives the VSAT, PowerShell and OS versions, the language mode, whether proxy variables are set, the parameters without credentials (a signing key path shows as `<key file>`), and the pins in use. Passwords, tokens and cookies are masked before anything is written. In the error detail and the environment block, VSAT also replaces the account names you entered, user folder paths (`C:\Users\<name>`, `/home/<name>`), this machine's name and its Windows domain. Target host names stay, because they are what was assessed. `collection.log` goes inside `assessment.vsat.zip`; `troubleshooting.txt` does not, and it keeps full paths in its commands.
- If VSAT stops before it has an output folder (a bad scope file, a parameter combination VSAT rejects such as `-Scenario` with `-Doctor`, a failed `-Doctor` check), it still saves both files: in the output folder it would have used, or, if it cannot write there, in a `vsat-<date-time>` folder in the temp folder. It prints the path.
- In the browser, the fix steps for a failed sign-in show under the endpoint list, and those for a failed run under the FAILED banner. For a failed run, the same text also goes to the console and to `troubleshooting.txt`.

A run with no problems, a canceled run and Ctrl+C print no block and write no `troubleshooting.txt`.

### Errors PowerShell shows before VSAT starts

VSAT cannot catch an error that PowerShell raises before VSAT's own code runs: a mistyped or ambiguous parameter, a value a parameter does not accept, the execution policy, or a downloaded file that Windows blocks. There is no diagnosis block and no `collection.log` for these. They are in the table below.

### Error messages and their fixes

The table lists the messages PowerShell shows before VSAT starts, messages from versions before 3.1.0, which print no diagnosis block, and common messages you may still find in `collection.log`.

| Error text | Cause | Fix |
|---|---|---|
| `Exception setting "TreatControlCAsInput": "The handle is invalid."` | VSAT before 2.8.0, started without a console input handle (ISE, remote session, some launchers) | Download 2.8.0 or later (step 3) |
| `Invalid URI: The hostname could not be parsed.` (from PowerCLI) | VSAT before 2.8.0 with a URL such as `https://vc01/` in `-Server` | Download 2.8.0 or later (step 3). It accepts URLs. |
| `No such host is known` (Windows wording; macOS says `nodename nor servname provided, or not known`) | The runner cannot resolve the name | `.\vsat.ps1 -Guided -Server 10.0.0.10 -NsxServer 10.0.0.20` (use the IP addresses) <!-- vsat:dns --> |
| `The remote certificate is invalid according to the validation procedure: RemoteCertificateNameMismatch, RemoteCertificateChainErrors` | The TLS cert does not name the address you used (common with IP addresses), and this machine may not trust it either | `.\vsat.ps1 -Guided -Server <address>`, or `.\vsat.ps1 -Doctor -Server <address>` and add the printed `-TrustedThumbprint` value. As a last resort: `-SkipCertificateCheck` (the report records it). <!-- vsat:tls-name --> |
| `The remote certificate is invalid according to the validation procedure: RemoteCertificateChainErrors` | This machine does not trust the TLS cert: it is self-signed, or signed by a CA this machine does not know | `.\vsat.ps1 -Doctor -Server <address>`, check the printed fingerprint against the one a browser shows, then add the printed `-TrustedThumbprint` value. As a last resort: `-SkipCertificateCheck` (the report records it). <!-- vsat:tls-untrusted --> |
| `Collection aborted: <reason>` | Collection stopped early. The summary lists each endpoint with the same reason. | Fix the reason shown, then run again. Details are in `collection.log` in the output folder. |
| `NSX rejected the login. Check the password and the user name format: ...` | Wrong password, wrong name format, or no NSX role | Sign in as `jdoe@corp.example.com` or a local NSX user, check the password, and ask for the Auditor role <!-- vsat:login --> |
| `The file ...\vsat.ps1 is not digitally signed. You cannot run this script on the current system.` (Windows wording) | Windows blocks downloaded scripts | `Unblock-File .\vsat.ps1; Set-ExecutionPolicy -Scope Process Bypass` |
| `vsat : The 'vsat' command was found in the module 'VSAT', but the module could not be loaded. For more information, run 'Import-Module VSAT'.` (Windows PowerShell 5.1 wording; PowerShell 7 also gives the reason, for example `...VSAT.psm1 cannot be loaded because running scripts is disabled on this system.`) | VSAT installed from the PowerShell Gallery, and the execution policy is Restricted (the Windows client default) or AllSigned, which blocks the module's `VSAT.psm1` | `Set-ExecutionPolicy -Scope Process Bypass`, then `vsat` again |
| `Parameter cannot be processed because the parameter name 'Nsx' is ambiguous.` | `-Nsx` matches several parameters | Type the full name: `-NsxServer nsx01.corp.example.com` |
| `A parameter cannot be found that matches parameter name 'Sever'.` | A mistyped parameter name | Check the spelling against [Parameters](usage.md#parameters), here `-Server` |
| `Invalid -TrustedThumbprint '...'. Expected host=SHA256HEX.` | Missing `=`, or a short or wrong fingerprint | `-TrustedThumbprint "vc01.corp.example.com=<64 hex characters>"`, copied from `-Doctor` <!-- vsat:arguments --> |
| `Cannot find an overload for "Probe" and the argument count: "4".` | An older VSAT ran earlier in the same PowerShell window and its TLS helper is still loaded. Fixed in 3.1.0. | Close the window, open a new PowerShell 7 window, run `Set-ExecutionPolicy -Scope Process Bypass` again, then run VSAT <!-- vsat:stale-session --> |
| `-Guided needs an interactive console. Run it in a PowerShell window, or use -Cli with -TrustedThumbprint.` | `-Guided` was started from a script, scheduler or redirected input (exit code `3`) | Run it in a PowerShell window, or use the manual command in step 6 |
| `Cannot check certificate fingerprints on this machine (TLS helper unavailable). Run .\vsat.ps1 -Doctor, or pass -TrustedThumbprint yourself.` | VSAT could not compile its TLS helper, for example because application control blocks `Add-Type` (exit code `3`) | `.\vsat.ps1 -Doctor`, then follow its `TLS helper` line <!-- vsat:tls-helper --> |

Still stuck? Send `collection.log` and `troubleshooting.txt` from the output folder to your VSAT support contact, never to a public issue. See [SUPPORT.md](../SUPPORT.md).
