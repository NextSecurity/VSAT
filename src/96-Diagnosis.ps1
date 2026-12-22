#region Diagnosis
# End-of-run diagnosis: each run problem ($script:VsatProblems) is matched to a cause in plain
# words, numbered fix steps and the exact rerun command. Read by a customer who may have no one
# to call, so every line says what failed, why, and what to run next.

# Only these parameters reach a rerun command, in this order, so credentials never appear.
$script:VsatSafeParams = @('Server', 'NsxServer', 'NsxDeclaredAbsent', 'Demo', 'Replay', 'Receipt', 'VerifyEvidence', 'TrustedSigners', 'ScopeFile', 'Profile', 'OutputPath', 'Cli', 'Guided', 'CollectOnly', 'Redact', 'AuditPack', 'Baseline', 'TrustedThumbprint', 'SkipCertificateCheck', 'EngagementStart', 'ImportEvidence', 'Scenario', 'Plan', 'SignEvidence', 'HyperVServer', 'HyperVEvidence', 'KvmServer', 'KvmUser', 'KvmEvidence', 'NoBrowser', 'Doctor')
$script:VsatTypeLabel = @{ nsx = 'NSX'; vcenter = 'vCenter'; esxi = 'ESXi'; kvm = 'KVM'; hyperv = 'Hyper-V' }
$script:VsatTypeParam = @{ nsx = 'NsxServer'; vcenter = 'Server'; esxi = 'Server'; kvm = 'KvmServer'; hyperv = 'HyperVServer' }

function Get-VsatRerunCommand {
    # One command line built from the parameters the user passed. -Set adds or replaces (pins
    # merge, a new pin replaces an older one for the same host); -Remove drops parameters.
    param([Parameter(Mandatory)][hashtable]$A, [hashtable]$Set = @{}, [string[]]$Remove = @())
    $viaCmd = [bool]$env:VSAT_HOME
    $hostOf = { param($pin) ("$pin" -split '=', 2)[0].Trim().ToLowerInvariant() }
    $v = @{}
    foreach ($k in $script:VsatSafeParams) { if ($A.ContainsKey($k)) { $v[$k] = $A[$k] } }
    foreach ($k in $Set.Keys) {
        if ($k -ne 'TrustedThumbprint') { $v[$k] = $Set[$k]; continue }
        $new = @(@($Set[$k]) | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        $newHosts = @($new | ForEach-Object { & $hostOf $_ })
        $old = @(@($v[$k]) | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ -and (& $hostOf $_) -notin $newHosts })
        $v[$k] = @($old) + @($new)
    }
    foreach ($k in $Remove) { $v.Remove($k) }
    $quote = {
        param([string]$s)
        if ($s -notmatch '[\s;|&$`''"(){}<>,@=]') { return $s }
        if ($viaCmd) { return '"' + $s.Replace('"', '""') + '"' }
        return "'" + $s.Replace("'", "''") + "'"
    }
    $prefix = if ($viaCmd) { '.\VSAT.cmd' }
    elseif ($script:VsatRoot -and (Test-Path -LiteralPath (Join-Path $script:VsatRoot 'VSAT.psd1'))) { 'vsat' }
    elseif (Test-VsatIsWindows) { '.\vsat.ps1' } else { './vsat.ps1' }
    $parts = [System.Collections.Generic.List[string]]::new()
    $parts.Add($prefix)
    foreach ($k in $script:VsatSafeParams) {
        if (-not $v.ContainsKey($k)) { continue }
        $val = $v[$k]
        if ($val -is [bool] -or $val -is [System.Management.Automation.SwitchParameter]) { if ($val) { $parts.Add("-$k") }; continue }
        $items = @(@($val) | ForEach-Object { "$_" } | Where-Object { $_ -ne '' })
        if (-not $items.Count) { continue }
        if ($k -eq 'Profile' -and $items[0] -eq 'standard') { continue }
        # Rerun commands reach the console, troubleshooting.txt and report.html: never the signing key path.
        if ($k -eq 'SignEvidence') { $items = @('<path to your signing key>') }
        # VSAT.cmd passes everything through pwsh -File, which hands over "a,b" as one string.
        $text = if ($viaCmd) { & $quote ($items -join ',') } else { @($items | ForEach-Object { & $quote $_ }) -join ',' }
        $parts.Add("-$k $text")
    }
    return ($parts -join ' ')
}

function Join-VsatWords {
    param([string[]]$Words)
    $w = @($Words | Where-Object { $_ })
    if ($w.Count -le 1) { return ($w -join '') }
    return (($w[0..($w.Count - 2)] -join ', ') + ' and ' + $w[-1])
}

function New-VsatRunStep {
    # A step that ends with a rerun command; in the browser UI the endpoints live on the page.
    # -Cli: the fix is not on the page (a folder, this machine's setup), so the command stays.
    param($C, [string]$Lead, [hashtable]$Set = @{}, [string[]]$Remove = @(), [hashtable]$A, [switch]$Cli)
    if ($C.ui -and -not $Cli) { return "On the browser page, $($C.again)." }
    if (-not $A) { $A = $C.A }
    return "$Lead`n$(Get-VsatRerunCommand -A $A -Set $Set -Remove $Remove)"
}

function Get-VsatSwapSet {
    # -Set that replaces this problem's target in the parameter the user passed it with, or $null.
    param($C, [string]$New)
    $k = $script:VsatTypeParam[$C.t.type]
    if (-not $k -or -not $C.t.target) { return $null }
    $want = $C.t.target.ToLowerInvariant()
    $found = $false
    $list = foreach ($x in @(@($C.A[$k]) | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
        if (-not $found -and (ConvertTo-VsatEndpointAddress $x) -eq $want) { $found = $true; $New } else { $x }
    }
    if ($found) { return @{ $k = @($list) } }
    return $null
}

function Get-VsatPinSteps {
    # CLI, fingerprint known. One command pins every untrusted TLS certificate of the run ($C.pins,
    # from Get-VsatDiagnosis). It is printed under the first of them; the others point there.
    param($C, [string]$Lead = '', [switch]$Guided)
    $pins = @($C.pins | Where-Object { $_ })
    if (-not $pins.Count) { $pins = @(@{ target = $C.t.target; url = $C.t.url; who = $C.who; sha = ([string]$C.f.sha256).ToLowerInvariant() }) }
    if ($pins[0].target -ne $C.t.target) {
        return @("$($Lead)The -TrustedThumbprint command under $($pins[0].who) approves this TLS certificate too. Check its fingerprint there first.")
    }
    $s = @($pins | ForEach-Object { "Compare this fingerprint with what your browser shows for $($_.url):`n$($_.sha.ToUpperInvariant() -replace '(..)(?!$)', '$1:')" })
    $s[0] = $Lead + $s[0]
    $when = if ($pins.Count -gt 1) { 'If they all match' } else { 'If it matches' }
    $s += New-VsatRunStep $C "$when, run this command. VSAT asks for the passwords again:" @{ TrustedThumbprint = @($pins | ForEach-Object { "$($_.target)=$($_.sha)" }) }
    if ($Guided) { $s += "To check it step by step on screen instead, run:`n$(Get-VsatRerunCommand -A $C.A -Set @{ Guided = $true } -Remove 'Cli', 'SkipCertificateCheck')" }
    return $s
}

function Get-VsatTlsSteps {
    param($C, [switch]$NameMismatch, [switch]$Chain)
    $t = $C.t; $s = [System.Collections.Generic.List[string]]::new()
    if ($C.f.sha256) {
        $sha = ([string]$C.f.sha256).ToLowerInvariant()
        if ($C.ui) {
            $s.Add("Compare this fingerprint with what your browser shows for $($t.url):`n$($sha.ToUpperInvariant() -replace '(..)(?!$)', '$1:')")
            $s.Add("If it matches, paste this value into the Certificate thumbprint field for $($t.target) on the browser page, then $($c.again):`n$sha")
        }
        else {
            $s.AddRange([string[]](Get-VsatPinSteps $C -Guided))
        }
    }
    else {
        $s.Add("Show the TLS certificate and its SHA-256 fingerprint:`n$($C.doctor)")
        $s.Add("On a machine with a browser, open $($t.url) and check that the TLS certificate shows the same fingerprint.")
        if ($C.ui) { $s.Add("If it matches, paste the fingerprint into the Certificate thumbprint field for $($t.target) on the browser page, then $($c.again).") }
        else { $s.Add("If it matches, run this command and approve it on screen:`n$(Get-VsatRerunCommand -A $C.A -Set @{ Guided = $true } -Remove 'Cli', 'SkipCertificateCheck')") }
    }
    $san = if ($C.f.sansRaw) { ConvertTo-VsatSanList -Raw ([string]$C.f.sansRaw) } else { $null }
    $alt = if ($san -and $san.parsed) { @($san.dns)[0] } else { $null }
    $swap = $null
    if ($alt) {
        $newAddr = if ($t.target -match ':\d+$') { "${alt}:$($t.port)" } else { $alt }
        $swap = Get-VsatSwapSet $C $newAddr
    }
    $ca = "To avoid the pin next time, import the CA that signed it into this machine's trust store"
    if ($NameMismatch -and $alt -and ($swap -or $C.ui)) {
        $lead = if ($Chain) { "$ca, then connect with a name the TLS certificate lists" } else { 'To avoid the pin next time, connect with a name the TLS certificate lists' }
        if ($C.ui) { $s.Add("$lead, such as $alt.") } else { $s.Add("${lead}:`n$(Get-VsatRerunCommand -A $C.A -Set $swap)") }
    }
    elseif ($NameMismatch -and $Chain) { $s.Add("$ca, or ask for a TLS certificate that names $($t.host).") }
    elseif ($NameMismatch) { $s.Add("To avoid the pin next time, ask for a TLS certificate that names $($t.host).") }
    else { $s.Add("$ca.") }
    $skip = Get-VsatSkipStep $C
    if ($skip) { $s.Add($skip) }
    return $s.ToArray()
}

function Get-VsatSkipStep {
    # Last resort after the pin steps: -SkipCertificateCheck (CLI, once per run on the first TLS block)
    # or the browser checkbox (every endpoint). None when the switch was used or a pin covers the host.
    param($C)
    if ($C.A.SkipCertificateCheck) { return $null }
    $target = ([string]$C.t.target).ToLowerInvariant()
    foreach ($p in @(@($C.A.TrustedThumbprint) | ForEach-Object { "$_" -split ',' })) { if (($p -split '=', 2)[0].Trim().ToLowerInvariant() -eq $target) { return $null } }
    if ($C.ui) { return "Last resort, if you cannot check the fingerprint: tick Continue without checking the certificate for $($C.t.target) on the browser page, then $($C.again). VSAT then cannot tell the real $($C.t.label) from an impostor, and the report says the check was off." }
    if ($C.skipAt -and $C.skipAt -ne $C.t.target) { return $null }
    return (New-VsatRunStep $C 'Last resort, if you cannot check the fingerprint: run without checking certificates for this run. VSAT then cannot tell the real server from an impostor, and the report says the check was off:' @{ SkipCertificateCheck = $true } @('Guided'))
}

function Get-VsatPortTest {
    param($T)
    if (Test-VsatIsWindows) { return "Test-NetConnection $($T.host) -Port $($T.port)" }
    return "Test-Connection -TargetName $($T.host) -TcpPort $($T.port)"
}

function Get-VsatDoctorStep {
    # "Check this machine" step. v3 options cannot be combined with -Doctor, so they are left out.
    param($C, [string]$Lead = 'Check this machine again:')
    return "$Lead`n$(Get-VsatRerunCommand -A $C.A -Set @{ Doctor = $true } -Remove (@($script:VsatV3Params) + 'TrustedSigners', 'SkipCertificateCheck'))"
}

function Get-VsatLeafName {
    # File name of a path; not [IO.Path], which throws on Windows PowerShell 5.1 for < > | in the text.
    param([string]$Path)
    return (([string]$Path) -split '[\\/]')[-1]
}

function Get-VsatCollectorSteps {
    # The offline path for KVM and Hyper-V: write the collector, run it on the host, import the output.
    param($C, [ValidateSet('kvm', 'hyperv')][string]$Platform)
    $h = $C.t.host
    $since = if ($C.A.EngagementStart) { " $($C.A.EngagementStart)" } else { '' }
    if ($Platform -eq 'kvm') {
        $tool = 'vsat-kvm-collect.sh'; $file = "kvm-$h.txt"; $srvKey = 'KvmServer'; $evKey = 'KvmEvidence'
        $run = "Copy $tool to the host and run it there:`nsh $tool$since > $file"
    }
    else {
        $tool = 'vsat-hyperv-collect.ps1'; $file = "hyperv-$h.json"; $srvKey = 'HyperVServer'; $evKey = 'HyperVEvidence'
        $sinceArg = if ($since) { " -Since$since" } else { '' }
        $run = "Copy $tool to the host and run it there in an elevated PowerShell window:`npowershell -NoProfile -File $tool$sinceArg > $file"
    }
    $rest = @(@($C.A[$srvKey]) | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ -and (ConvertTo-VsatEndpointAddress ($_ -replace '^https?://', '')) -ne "$($C.t.target)".ToLowerInvariant() })
    $set = @{ $evKey = @(@($C.A[$evKey]) | Where-Object { $_ }) + $file }
    $remove = @()
    if ($rest.Count) { $set[$srvKey] = $rest } else { $remove += $srvKey; if ($Platform -eq 'kvm') { $remove += 'KvmUser' } }
    return @("If this machine may not connect to the host, collect on the host instead. Write the collector script:`n$(Get-VsatRerunCommand -A @{}) -ExportCollector $Platform -OutputPath collector",
        $run,
        "Copy $file back to this machine and import it:`n$(Get-VsatRerunCommand -A $C.A -Set $set -Remove $remove)")
}

$script:VsatTlsTypes = @('nsx', 'vcenter', 'esxi')
$script:VsatChainPattern = 'RemoteCertificateChainErrors|UntrustedRoot|PartialChain|trust relationship|Invalid server certificate|InvalidCertificateAction'

# Ordered; the first match wins. Facts from the failure-time TLS probe come before message text,
# because message text may be localized.
$script:VsatDiagnosisCatalog = @(
    @{ id = 'receipt'; match = { param($c) $false }
        title = { param($c) 'the package does not match the receipt code' }
        why = { param($c) 'this is not the package from that session, or it was changed after collection.' }
        steps = { param($c) @('Ask the customer for the original assessment.vsat.zip and its receipt code.', "Then replay it again with the code they read you:`n$(Get-VsatRerunCommand -A $c.A -Set @{ Receipt = '<receipt code>' })") } }
    @{ id = 'arguments'; match = { param($c) $c.p.phase -eq 'arguments' }
        title = { param($c) 'a parameter needs fixing' }
        why = { param($c) $c.first }
        steps = { param($c)
            if ($c.text -match '-Guided needs an interactive console') {
                @('Run the same command in a PowerShell window.', "Or run without -Guided. This shows each TLS certificate and the -TrustedThumbprint value to add:`n$($c.doctor)")
            }
            elseif ($c.text -match 'Receipt code format is invalid') {
                @('Ask the customer to read the receipt code again, one character at a time. After VSAT- it has 16 letters and digits in four groups.',
                    "Then check and replay the package with that code:`n$(Get-VsatRerunCommand -A $c.A -Set @{ Receipt = '<receipt code>' })")
            }
            elseif ($c.text -match '-Guided supports vCenter and NSX') { @((New-VsatRunStep $c 'Run it with -Cli instead:' @{ Cli = $true } @('Guided'))) }
            else { @((New-VsatRunStep $c 'Fix the parameter named above in this command, then run it:')) } } }
    @{ id = 'scope-file'; match = { param($c) $c.p.phase -eq 'scope' }
        title = { param($c) 'VSAT cannot use the scope file' }
        why = { param($c)
            if ($c.text -match 'must not contain credentials') { 'it holds a password, secret or token field. A scope file never holds credentials.' }
            elseif ($c.text -match 'Cannot find path|does not exist|Could not find') { "the file $(Get-VsatLeafName $c.A.ScopeFile) was not found." }
            else { "it is not valid JSON or cannot be read: $($c.first)" } }
        steps = { param($c)
            $s = @()
            if ($c.text -match 'must not contain credentials') { $s += 'Open the file and remove every password, secret, token and apikey field. VSAT asks for credentials when it runs.' }
            elseif ($c.text -match 'Cannot find path|does not exist|Could not find') { $s += "Check the path from this machine:`nTest-Path -LiteralPath '$($c.A.ScopeFile -replace "'", "''")'" }
            else { $s += 'Open the file and check that it is valid JSON. The format is in docs/usage.md, section Scope file.' }
            $s += New-VsatRunStep $c 'Then run the same command again:'
            $s } }
    @{ id = 'language-mode'; match = { param($c) $false }
        title = { param($c) 'PowerShell is restricted on this machine' }
        why = { param($c) "application control on this machine runs PowerShell in $((($c.first -split '\s')[0]) -replace '[^A-Za-z]', ''), and VSAT does not bypass it." }
        steps = { param($c) @('Ask your administrator to allow the signed VSAT package.', (Get-VsatDoctorStep $c 'Then check this machine again:')) } }
    @{ id = 'output-folder'
        # Localized messages: the exception type and HResult in the error text match on any UI language.
        match = { param($c) $c.p.phase -eq 'output' -or $c.text -match 'not enough space|No space left|disk full|0x80070070|0x80070027' -or ($c.p.phase -notin 'connect', 'collector', 'scope' -and $c.text -match 'Access to the path .+ is denied|Read-only file system|UnauthorizedAccessException') }
        title = { param($c) 'VSAT cannot write to the output folder' }
        why = { param($c) $c.first }
        steps = { param($c)
            # The folder is a command-line setting, not a field on the browser page: VSAT has to start again.
            $again = if ($c.ui) { 'stop VSAT with Ctrl+C in its PowerShell window and start it again' } else { 'run again' }
            if ($c.text -match 'not enough space|No space left|disk full|0x80070070|0x80070027') { return @((New-VsatRunStep $c "Free space on the drive, or $again with a folder on another drive:" @{ OutputPath = '<folder on another drive>' } -Cli)) }
            $lead = if ($c.ui) { 'Stop VSAT with Ctrl+C in its PowerShell window, then start it again with a folder you can write to:' } else { 'Run again with a folder you can write to:' }
            @((New-VsatRunStep $c $lead @{ OutputPath = [IO.Path]::Combine($HOME, 'vsat-output') } -Cli)) } }
    @{ id = 'evaluator'; match = { param($c) $c.p.phase -eq 'evaluate' }
        title = { param($c) 'some checks could not be evaluated' }
        why = { param($c) 'VSAT hit an internal error in these checks. They show ERROR in the report. The collected evidence and the other results are fine.' }
        steps = { param($c)
            $s = @('Send collection.log and troubleshooting.txt to your VSAT support contact. The errors are under the codes listed below.')
            if (-not $c.replay) { $s += 'You can keep the package: the same evidence can be evaluated again with a fixed VSAT version using -Replay.' }
            $s } }
    @{ id = 'stale-session'; match = { param($c) $c.text -match 'Cannot find an overload for' }
        title = { param($c) if ($c.t.target) { "VSAT stopped while checking $($c.t.target)" } else { 'VSAT stopped' } }
        why = { param($c) 'code from another VSAT version is still loaded in this PowerShell window, and the two versions do not fit together.' }
        steps = { param($c) @('Close this PowerShell window and open a new PowerShell window.', "Go to the VSAT folder. On Windows, also run:`nSet-ExecutionPolicy -Scope Process Bypass", (New-VsatRunStep $c 'Run the same command again:' -Cli)) } }
    @{ id = 'tls-helper'; types = $script:VsatTlsTypes; match = { param($c) $c.text -match 'TLS helper (is )?unavailable|Cannot check certificate fingerprints' }
        title = { param($c) 'VSAT cannot check TLS certificates on this machine' }
        why = { param($c)
            if ("$script:VsatTlsError $($c.text)" -match '4\.7\.1') { 'this Windows PowerShell runs on a .NET Framework older than 4.7.1, which VSAT needs to check TLS certificate pins.' }
            else { 'VSAT could not load its TLS helper. Application control on this machine may block it.' } }
        steps = { param($c)
            $first = if ("$script:VsatTlsError $($c.text)" -match '4\.7\.1') { 'Install .NET Framework 4.8 from local media, or use PowerShell 7 from the VSAT offline package.' }
            else { 'Ask your administrator to allow the signed VSAT package. VSAT does not bypass application control.' }
            @($first, "Check the result:`n$($c.doctor)", (New-VsatRunStep $c $c.restart -Cli)) } }
    @{ id = 'pin-mismatch'; match = { param($c) $c.text -match 'does not match the approved fingerprint' }
        title = { param($c) if ($c.t.type -eq 'kvm') { "$($c.who): the SSH host key is not the one you pinned" } else { "$($c.who): the TLS certificate is not the one you pinned" } }
        why = { param($c)
            if ($c.t.type -eq 'kvm') { "$($c.t.host) presented a different SSH host key. The host may have been rebuilt, or the pin may be for another host." }
            else { "$($c.t.host) presented a different TLS certificate. It may have been replaced, or the pin may be for another host." } }
        steps = { param($c)
            $t = $c.t
            if ($t.type -eq 'kvm') {
                return @("On the console of $($t.host), read its host key fingerprint:`nssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub",
                    'Ask the host owner whether the key was changed. Do not pin a new value until they confirm it.',
                    (New-VsatRunStep $c 'Run again with the fingerprint from step 1. It starts with SHA256:' @{ TrustedThumbprint = "$($t.target)=SHA256:<fingerprint from step 1>" }))
            }
            $first = "Ask the $($t.label) administrator whether the TLS certificate on $($t.host) was replaced. Do not pin a new value until they confirm it."
            if ($c.ui) { return @($first, "Show the new fingerprint:`n$($c.doctor)", "Paste it into the Certificate thumbprint field for $($t.target) on the browser page, then $($c.again).") }
            $a2 = $c.A.Clone()
            $a2.TrustedThumbprint = @(@($c.A.TrustedThumbprint) | ForEach-Object { "$_" -split ',' } | Where-Object { $_.Trim() -and ($_.Trim() -split '=', 2)[0].ToLowerInvariant() -ne $t.target.ToLowerInvariant() })
            @($first, "Read the new fingerprint and approve it on screen:`n$(Get-VsatRerunCommand -A $a2 -Set @{ Guided = $true } -Remove 'Cli', 'SkipCertificateCheck')") } }
    @{ id = 'tls-expired'; types = $script:VsatTlsTypes; match = { param($c) $c.f.expired -eq $true -or $c.text -match 'NotTimeValid|certificate has expired' }
        title = { param($c) "$($c.who): the TLS certificate has expired" }
        why = { param($c) if ("$($c.f.notAfter)" -match '^\d{4}-\d{2}-\d{2}') { "it expired on $($Matches[0])." } else { 'it is past its end date.' } }
        steps = { param($c)
            $t = $c.t
            $s = @("Ask the $($t.label) administrator to renew the TLS certificate on $($t.host).")
            if ($c.f.sha256 -and -not $c.ui) { $s += Get-VsatPinSteps $c 'Until then you can pin it. ' }
            elseif ($c.f.sha256) {
                $sha = ([string]$c.f.sha256).ToLowerInvariant()
                $s += "Until then you can pin it. Compare this fingerprint with what your browser shows for $($t.url):`n$($sha.ToUpperInvariant() -replace '(..)(?!$)', '$1:')"
                $s += "If it matches, paste this value into the Certificate thumbprint field for $($t.target) on the browser page, then $($c.again):`n$sha"
            }
            else { $s += "Until then you can pin it. Show its fingerprint, then check it in a browser on $($t.url):`n$($c.doctor)" }
            $skip = Get-VsatSkipStep $c
            if ($skip) { $s += $skip }
            $s } }
    @{ id = 'tls-name'; types = $script:VsatTlsTypes
        # Some platforms report NameMismatch next to ChainErrors although the certificate lists the host:
        # then the trust is the problem (tls-untrusted), not the name.
        match = { param($c)
            $named = if ($c.pe) { $c.pe -match 'NameMismatch' } else { $c.text -match 'RemoteCertificateNameMismatch' }
            $san = if ($named -and $c.f.sansRaw) { ConvertTo-VsatSanList -Raw ([string]$c.f.sansRaw) } else { $null }
            $named -and -not ($san -and $san.parsed -and $c.t.host -and @(($san.text -split ',\s*') -replace '^(DNS|IP):', '') -contains $c.t.host) }
        title = { param($c) "$($c.who): the TLS certificate does not name the address you used" }
        why = { param($c)
            $san = if ($c.f.sansRaw) { ConvertTo-VsatSanList -Raw ([string]$c.f.sansRaw) } else { $null }
            $names = if ($san -and $san.parsed) { Join-VsatWords @(($san.text -split ',\s*') -replace '^(DNS|IP):', '') } elseif ($san) { [string]$san.text } else { '' }
            $tail = if ($c.chain) { ', and no CA trusted by this machine signed it.' } else { '.' }
            if ($names) { "it names $names, not $($c.t.host)$tail" } else { "it does not list $($c.t.host)$tail" } }
        steps = { param($c) Get-VsatTlsSteps $c -NameMismatch -Chain:$c.chain } }
    @{ id = 'tls-untrusted'; types = $script:VsatTlsTypes
        # NameMismatch here: tls-name passed it on because the certificate lists the host.
        match = { param($c) $c.pe -match 'ChainErrors|NameMismatch' -or $c.text -match $script:VsatChainPattern }
        title = { param($c) "$($c.who): this machine does not trust the TLS certificate" }
        why = { param($c)
            if ($c.f.issuer -and $c.f.issuer -eq $c.f.subject) { 'it is self-signed, so no CA trusted by this machine vouches for it.' }
            elseif ($c.f.issuer) { "it was issued by $($c.f.issuer), a CA this machine does not trust." }
            else { 'no CA trusted by this machine signed it.' } }
        steps = { param($c) Get-VsatTlsSteps $c -Chain } }
    @{ id = 'dns'; match = { param($c) $c.text -match 'HostNotFound|NameResolutionFailure|No such host is known|nodename nor servname|Name or service not known|could not be resolved' }
        title = { param($c) "$($c.who): this machine cannot find that name" }
        why = { param($c) "$($c.t.host) does not resolve to an address from this machine." }
        steps = { param($c)
            $t = $c.t
            $s = @("Check the name from this machine. If this shows an error, the name is wrong or the DNS server does not know it.`n[System.Net.Dns]::GetHostAddresses('$($t.host)')")
            $swap = Get-VsatSwapSet $c '<IP address>'
            if ($c.ui) { $s += "If the name is right but this machine has no DNS for it, enter the IP address on the browser page, then $($c.again)." }
            elseif ($swap) { $s += "If the name is right but this machine has no DNS for it, use the IP address. Replace <IP address> in this command:`n$(Get-VsatRerunCommand -A $c.A -Set $swap)" }
            else { $s += 'If the name is right but this machine has no DNS for it, use the IP address instead.' }
            if ($t.type -in $script:VsatTlsTypes) { $s += $(if ($c.ui) { 'If the TLS certificate does not list the IP address, the browser page shows the steps to approve it.' } else { 'If the TLS certificate does not list the IP address, VSAT stops and prints the steps to approve it.' }) }
            $s } }
    @{ id = 'refused'; match = { param($c) $c.text -match 'ConnectionRefused|actively refused|Connection refused' }
        title = { param($c) "$($c.who): nothing accepts connections on TCP $($c.t.port)" }
        why = { param($c) "$($c.t.host) answered, but refused the connection on TCP $($c.t.port)." }
        steps = { param($c)
            @("Test the port from this machine:`n$(Get-VsatPortTest $c.t)",
                "If the test fails, check that $($c.t.port) is the right port and that the $($c.t.label) service on $($c.t.host) is running.",
                (New-VsatRunStep $c 'Then run the same command again:')) } }
    @{ id = 'timeout'; match = { param($c) $c.text -match 'TimedOut|Timeout\b|timed out|TCP connect timeout|HttpClient.Timeout|connection attempt failed' }
        title = { param($c) "$($c.who): no answer on TCP $($c.t.port)" }
        why = { param($c) "$($c.t.host) did not answer on TCP $($c.t.port) in time. A firewall may be dropping the traffic." }
        steps = { param($c)
            $lead = if ($c.retry) { 'If the test passes, run the same command once more. Some failures are temporary:' } else { 'If the test passes, run the same command again:' }
            @("Test the port from this machine:`n$(Get-VsatPortTest $c.t)",
                "If the test fails, ask the network team to allow TCP $($c.t.port) from this machine to $($c.t.host).",
                (New-VsatRunStep $c $lead)) } }
    @{ id = 'ssh'; types = @('kvm'); match = { param($c) $c.text -match 'ssh client not found|Permission denied \(publickey|Host key verification failed|ssh to .+ failed' }
        title = { param($c) if ($c.text -match 'ssh client not found') { 'this machine has no SSH client' } else { "$($c.who): the SSH login failed" } }
        why = { param($c) $c.first }
        steps = { param($c)
            $t = $c.t
            $who = if ($c.A.KvmUser) { "$($c.A.KvmUser)@$($t.host)" } else { $t.host }
            $s = @()
            if ($c.text -match 'ssh client not found') { $s += 'Install the OpenSSH client, or collect on the host instead (the steps below).' }
            elseif ($c.text -match 'Host key verification failed') {
                $s += "This machine does not know the host key yet. On the console of $($t.host), read it:`nssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"
                $s += New-VsatRunStep $c 'Then run again with the fingerprint from the step above. It starts with SHA256:' @{ TrustedThumbprint = "$($t.target)=SHA256:<fingerprint>" }
            }
            else {
                $s += "VSAT logs in with SSH keys only. Check that this works without a password prompt:`nssh -o BatchMode=yes -p $($t.port) $who true"
                $s += New-VsatRunStep $c 'When it does, run the same command again:'
            }
            $s + @(Get-VsatCollectorSteps $c kvm) } }
    @{ id = 'winrm'; types = @('hyperv'); match = { param($c) $c.text -match 'WinRM|WS-Management|WSMan|TrustedHosts|PSRemoting|Connecting to remote server' }
        title = { param($c) "$($c.who): PowerShell remoting to the host failed" }
        why = { param($c) $c.first }
        steps = { param($c)
            $t = $c.t
            if ($c.text -match 'no supported WSMan client') {
                $s = @('PowerShell on this machine has no WSMan client, so it cannot reach Hyper-V hosts. Run VSAT on a Windows machine, or collect on the host (the steps below).')
            }
            else {
                $s = @("Test remoting from this machine:`nTest-WSMan $($t.host)",
                    "If the test fails, ask the Hyper-V host administrator to turn on PowerShell remoting on $($t.host) (Enable-PSRemoting, run on the host) and to allow TCP $(if ($t.port -eq 5986) { '5986' } else { '5985, or 5986 for https://' }).",
                    "If this machine is not in the host's domain, connect with https://$($t.host) instead. The host then needs a TLS certificate this machine trusts.")
            }
            $s + @(Get-VsatCollectorSteps $c hyperv) } }
    @{ id = 'proxy'; match = { param($c) $c.text -match '\b407\b|Proxy Authentication Required' }
        title = { param($c) "$($c.who): a proxy asked for a login" }
        why = { param($c) "a proxy between this machine and $($c.t.host) answered with HTTP 407. VSAT does not log in to proxies." }
        steps = { param($c)
            if ($c.t.type -in 'vcenter', 'esxi') {
                $stop = if ($c.ui) { ' Stop VSAT with Ctrl+C in its PowerShell window, then turn that off for that window only:' } else { ' Turn that off for this window only:' }
                @("PowerCLI may be set to use a proxy.$stop`nSet-PowerCLIConfiguration -Scope Session -ProxyPolicy NoProxy -Confirm:`$false", (New-VsatRunStep $c 'Run the same command again in the same window:' -Cli))
            }
            else { @("Ask the network team to let this machine reach $($c.t.host) on TCP $($c.t.port) without a proxy.", (New-VsatRunStep $c 'Then run the same command again:')) } } }
    @{ id = 'login'; match = { param($c) $c.text -match 'NSX rejected the login|incorrect user name or password|Cannot complete login|HTTP 401' }
        title = { param($c) "$($c.who): the login was rejected" }
        why = { param($c) 'the user name or password was not accepted.' }
        steps = { param($c)
            @('Check the user name and password. Directory accounts need the user@domain form.',
                'After several failed tries the account may be locked for a while. If so, wait or ask an administrator to unlock it before you try again.',
                (New-VsatRunStep $c 'Run the command again. VSAT asks for the user name and password:')) } }
    @{ id = 'package'
        match = { param($c)
            $pkg = [string]$(if ($c.A.VerifyEvidence) { $c.A.VerifyEvidence } elseif ($c.A.Replay) { $c.A.Replay } else { $c.A.Baseline })
            $c.text -match '\bPackage (is not|has|does not|entry|exceeds)|Evidence package integrity|evidence file is not valid JSON|Unsupported evidence schema|verifies an evidence package' -or
            ($pkg -and $c.text -match 'Cannot find path|does not exist' -and $c.text.Contains((Get-VsatLeafName $pkg))) }
        title = { param($c)
            $path = if ($c.A.VerifyEvidence) { $c.A.VerifyEvidence } elseif ($c.A.Replay) { $c.A.Replay } else { $c.A.Baseline }
            if ($path) { "VSAT cannot use the package $(Get-VsatLeafName $path)" } else { 'VSAT cannot use the package' } }
        why = { param($c) $c.first }
        steps = { param($c)
            $path = if ($c.A.VerifyEvidence) { [string]$c.A.VerifyEvidence } elseif ($c.A.Replay) { [string]$c.A.Replay } else { [string]$c.A.Baseline }
            if ($c.text -match 'Unsupported evidence schema') { return @('A newer VSAT made this package. Replay it with the VSAT version that made it, or a newer one.') }
            if ($c.text -match 'Cannot find path|does not exist|path not found') { return @("Check the path from this machine:`nTest-Path -LiteralPath '$($path -replace "'", "''")'", (New-VsatRunStep $c 'Then run the same command again:')) }
            if ($c.text -match 'not a plain evidence\.json') { return @('A receipt or signature checks the evidence package (assessment.vsat.zip), not evidence.json. Ask the customer for the zip file.', (New-VsatRunStep $c 'Then run the command again with the zip file:')) }
            if ($c.p.phase -eq 'verify') {
                return @("Ask the customer to send the package again as files, with its .sig and .sigstatement.json files, and to read you the signer's key fingerprint (it starts with SHA256:). Nothing may open and save the files on the way.",
                    "Then check it again:`n$(Get-VsatRerunCommand -A $c.A)")
            }
            $s = @('Ask the customer to read you the receipt code from the end of their run (it starts with VSAT-) and to send the package again, as a file. Nothing may open and save it again on the way.')
            if ($c.A.Replay) { $s += "Then check and replay it in one step:`n$(Get-VsatRerunCommand -A $c.A -Set @{ Receipt = $(if ($c.A.Receipt) { $c.A.Receipt } else { '<receipt code>' }) })" }
            else { $s += New-VsatRunStep $c 'Then run the same command again:' }
            $s } }
    @{ id = 'signing'; match = { param($c) $c.p.phase -eq 'sign' -or $c.text -match 'ssh-keygen|signing key|signer failed' }
        title = { param($c) 'VSAT could not sign the evidence package' }
        why = { param($c) $c.first }
        steps = { param($c)
            $s = @()
            if ($c.text -match 'was not found on PATH') { $s += 'Install the OpenSSH client (version 8.1 or later). On Windows it is the optional feature OpenSSH Client. Your administrator can add it from local Features on Demand media, without internet.' }
            elseif ($c.text -match 'is not accepted') { $s += "Create an Ed25519 key for signing:`nssh-keygen -t ed25519 -f vsat-signing" }
            else { $s += "Check that the key file exists and that you can read it:`nTest-Path -LiteralPath '<path to your signing key>'" }
            $dir = if ($script:VsatLogFile) { Split-Path -Parent $script:VsatLogFile } else { $null }
            if ($c.p.phase -eq 'sign' -and $dir) {
                # The package was written before signing failed: sign it again without collecting.
                $s += "The package itself is fine. Sign it without collecting again:`n$(Get-VsatRerunCommand -A @{ Replay = (Join-Path $dir 'assessment.vsat.zip'); Cli = $true; Redact = [bool]$c.A.Redact; SignEvidence = $c.A.SignEvidence })"
            }
            else { $s += New-VsatRunStep $c 'Then run the same command again:' }
            $s } }
    @{ id = 'reads'; match = { param($c) $c.reads -and $c.p.status -eq 'error' }
        title = { param($c) "$($c.who): $(($c.p.message -split '\. ')[0])" }
        why = { param($c)
            $err = if ($c.p.message -match 'The first error: (.+)$') { " The first error: $($Matches[1])" } else { '' }
            "VSAT could not read $(Join-VsatWords @($c.f.names)). The checks that need $(if (@($c.f.names).Count -eq 1) { 'it' } else { 'them' }) show UNKNOWN in the report. The other results are complete.$err" }
        steps = { param($c)
            $s = @('In collection.log, search for "read: Read" to see each failed read and its error.')
            if ($c.replay) { $s += 'If the error points at the host (a service that is down, a tool that is missing), ask the customer to fix it there and collect again, if they want these checks assessed.' }
            elseif ($c.ui) { $s += "If the error points at the host (a service that is down, a tool that is missing), fix it there. Then, on the browser page, $($c.again)." }
            else { $s += New-VsatRunStep $c 'If the error points at the host (a service that is down, a tool that is missing), fix it there and run the same command again:' }
            $s += 'If the error does not explain itself, send collection.log and troubleshooting.txt to your VSAT support contact.'
            $s } }
    @{ id = 'role'; match = { param($c) $c.p.status -eq 'denied' -or $c.text -match 'HTTP 403|NoPermission|not authori[sz]ed' }
        title = { param($c) if ($c.reads) { "$($c.who): $($c.p.message)" } else { "$($c.who): the account is missing read rights" } }
        why = { param($c)
            if (-not $c.reads) { return 'the account was refused access to some of the data VSAT reads.' }
            "the account was not allowed to read $(Join-VsatWords @($c.f.names)). The checks that need $(if (@($c.f.names).Count -eq 1) { 'it' } else { 'them' }) show UNKNOWN in the report. The other results are complete." }
        steps = { param($c)
            # Read problems (Add-VsatReadProblems): look up first. The documented role may already be in place,
            # and some reads need rights beyond it that the customer may choose not to give.
            if ($c.reads) {
                $section = @{ nsx = 'NSX'; vcenter = 'vCenter'; esxi = 'ESXi (standalone hosts)'; hyperv = 'Hyper-V'; kvm = 'KVM/libvirt' }[$c.t.type]
                $base = @{ nsx = 'the Auditor role'; vcenter = 'the Read-only role'; esxi = 'the Read-only role' }[$c.t.type]
                $look = "Open docs/privileges.md in the VSAT folder, section $section. It lists the rights by area (for example host configuration or appliance settings), not by the read names above, so find the area each name belongs to."
                if ($base) { $look += " Some areas need more than $base, and leaving those out is allowed: the checks then stay UNKNOWN." }
                if ($c.replay) { return @($look, 'Ask the customer to give the account those rights and collect again, if they want these checks assessed.') }
                $ask = switch ($c.t.type) {
                    'nsx' { 'If the account does not have the Auditor role yet, ask the NSX administrator to add it.' }
                    'vcenter' { 'If the account does not have the Read-only role on the vCenter root object yet, ask the vCenter administrator to add it, with Propagate to children selected.' }
                    'esxi' { 'If the account does not have the Read-only role on the host yet, ask the host administrator to add it.' }
                    default { 'If you want these checks assessed, ask the host administrator to give the account the rights named there.' }
                }
                $then = if ($c.ui) { " Then $($c.again) on the browser page." } else { " Then run:`n$(Get-VsatRerunCommand -A $c.A)" }
                return @($look, "$ask$then")
            }
            $first = switch ($c.t.type) {
                'nsx' { 'Ask the NSX administrator to give this account the Auditor role.' }
                'vcenter' { 'Ask the vCenter administrator to give this account the Read-only role on the vCenter root object, with Propagate to children selected.' }
                'esxi' { 'Ask the host administrator to give this account the Read-only role.' }
                default { 'Ask the administrator to give this account read access.' }
            }
            @($first, (New-VsatRunStep $c 'Then run the same command again:')) } }
    @{ id = 'powercli'; types = @('vcenter', 'esxi'); match = { param($c) $c.text -match 'PowerCLI is required|VMware.VimAutomation.Core not found|PowerCLI .*not available' }
        title = { param($c) 'PowerCLI is missing or too old on this machine' }
        why = { param($c) 'VSAT needs VMware.VimAutomation.Core 13 or later to read vCenter and ESXi.' }
        steps = { param($c)
            @("If this machine can reach the PowerShell Gallery, run:`n$(Get-VsatPowerCliFixCommand)",
                'If it cannot, build the VSAT offline package on a connected machine and copy it here. It includes PowerCLI. The steps are in docs/offline-package.md.',
                "Check the result:`n$(Get-VsatRerunCommand -A @{}) -Doctor",
                # A -Doctor run: the check above already is the same command.
                $(if (-not $c.A.Doctor) { New-VsatRunStep $c $c.restart -Cli })) } }
)
$script:VsatDiagnosisUnknown = @{ id = 'unknown'
    title = { param($c)
        $what = if ($c.p.operation) { [string]$c.p.operation } else { [string]$c.p.phase }
        if ($c.t.target -and $what) { "something failed that VSAT does not recognize ($what on $($c.t.target))" } else { 'something failed that VSAT does not recognize' } }
    why = { param($c) $c.first }
    steps = { param($c)
        $send = 'send collection.log and troubleshooting.txt to your VSAT support contact.'
        if ($c.p.marker) { $send += " The full error is under $($c.p.marker)." }
        $s = @()
        if ($c.retry) { $s += New-VsatRunStep $c 'Run the same command once more. Some failures are temporary:' }
        # R18: something to try before calling support. Not in replay: this machine's setup is not the cause there.
        if (-not $c.replay -and -not $c.ui) { $s += Get-VsatDoctorStep $c "Check this machine's setup. Fix anything marked FAIL:" }
        if ($c.retry) { $s += "If it still fails, $send" }
        elseif ($s.Count) { $s += "Then, if it still fails, $send" }
        else { $s += 'S' + $send.Substring(1) }
        $s } }

function Get-VsatDiagnosis {
    # Problems -> objects { id; title; why; steps; markers; targets }. Problems with the same
    # cause and the same fix collapse into one block that lists every target and marker.
    param([object[]]$Problems = @(), [hashtable]$A = @{})
    $groups = [ordered]@{}
    $items = [System.Collections.Generic.List[object]]::new()
    foreach ($p in @($Problems | Where-Object { $_ })) {
        $type = [string]$p.targetType
        $target = [string]$p.target
        $def = if ($type -eq 'kvm') { 22 } elseif ($type -eq 'hyperv') { if ($target -match '^https://') { 5986 } else { 5985 } } else { 443 }
        $bare = $target -replace '^[A-Za-z][A-Za-z0-9+.-]*://', '' -replace '[/?#].*$', ''
        $sp = if ($bare) { Split-VsatAddress -Address $bare -DefaultPort $def } else { @{ host = ''; port = $def } }
        $label = [string]$script:VsatTypeLabel[$type]
        $t = @{ target = $bare; host = $sp.host; port = $sp.port; type = $type; label = $label
            url = $(if ($sp.port -ne 443) { "https://$($sp.host):$($sp.port)" } else { "https://$($sp.host)" }) }
        $f = if ($p.facts) { $p.facts } else { @{} }
        $text = if ($p.text) { [string]$p.text } else { [string]$p.message }
        $first = (([string]$p.message) -split '\r?\n')[0] -replace '^VSAT stopped: ', ''
        # .NET method wrapper (MethodInvocationException): the quoted inner message is the plain one.
        if ($first -match '^Exception calling "[^"]+" with "\d+" argument\(s\): "(.+)"$') { $first = $Matches[1] }
        if ($first.Length -gt 200) { $first = $first.Substring(0, 200) }
        $pe = [string]$f.policyErrors
        $docKey = $script:VsatTypeParam[$type]
        $docA = if ($docKey -and $bare) { @{ $docKey = @($bare) } } else { @{ Server = $A.Server; NsxServer = $A.NsxServer } }
        $c = @{ p = $p; t = $t; A = $A; f = $f; text = $text; first = $first; pe = $pe; ui = [bool]$script:VsatUiMode
            retry = ($p.phase -in 'connect', 'collector'); doctor = "$(Get-VsatRerunCommand -A $docA) -Doctor"
            chain = $(if ($pe) { $pe -match 'ChainErrors' } else { $text -match $script:VsatChainPattern })
            who = $(if ($label -and $bare) { "$label $bare" } else { $bare })
            reads = ($f -is [System.Collections.IDictionary] -and $f.Contains('count')); replay = [bool]($A.Replay -or $A.VerifyEvidence)
            # Browser labels: an endpoint is fixed in its sign-in form, a failed run starts over.
            again = $(if ($p.phase -eq 'connect') { 'sign in again' } else { 'press Start over, then Start assessment' })
            # Fixes to this machine need a new VSAT process; in the browser UI the old one is still running.
            restart = $(if ($script:VsatUiMode) { 'Then stop VSAT with Ctrl+C in its PowerShell window and run the same command again:' } else { 'Then run the same command again:' }) }
        $entry = $null
        if ($p.id) { $entry = @($script:VsatDiagnosisCatalog | Where-Object { $_.id -eq $p.id })[0] }
        if (-not $entry) {
            foreach ($e in $script:VsatDiagnosisCatalog) {
                if ($e.types -and $type -and $type -notin $e.types) { continue }
                if (& $e.match $c) { $entry = $e; break }
            }
        }
        if (-not $entry) { $entry = $script:VsatDiagnosisUnknown }
        $items.Add(@{ p = $p; c = $c; entry = $entry; bare = $bare })
    }
    # Every TLS certificate a pin would fix goes into one rerun command (Get-VsatPinSteps), so a run
    # with a self-signed vCenter and NSX needs one command, not one per host. Never a pin mismatch.
    $pins = [ordered]@{}
    foreach ($i in $items) {
        $sha = [string]$i.c.f.sha256
        if (-not $i.c.ui -and $sha -and $i.bare -and $i.entry.id -in 'tls-name', 'tls-untrusted', 'tls-expired' -and -not $pins.Contains($i.bare.ToLowerInvariant())) {
            $pins[$i.bare.ToLowerInvariant()] = @{ target = $i.bare; url = $i.c.t.url; who = $i.c.who; sha = $sha.ToLowerInvariant() }
        }
    }
    # The CLI skip step (Get-VsatSkipStep) goes once, in the block that holds the merged pin command.
    $skipAt = if ($pins.Count) { @($pins.Values)[0].target } else { @($items | Where-Object { $_.bare -and $_.entry.id -in 'tls-name', 'tls-untrusted', 'tls-expired' } | ForEach-Object { $_.bare })[0] }
    foreach ($i in $items) {
        $p = $i.p; $c = $i.c; $entry = $i.entry; $bare = $i.bare
        $c.pins = @($pins.Values)
        $c.skipAt = $skipAt
        $why = [string](& $entry.why $c)
        # Sentence case for prose only: a why that starts with a host name or a command keeps its case.
        if ($why -cmatch '^[a-z]+[ ,]') { $why = $why.Substring(0, 1).ToUpperInvariant() + $why.Substring(1) }
        $steps = @(& $entry.steps $c | Where-Object { $_ })
        $key = "$($entry.id)|$why|$($steps -join '|')"
        if (-not $groups.Contains($key)) { $groups[$key] = @{ entry = $entry; c = $c; why = $why; steps = $steps; markers = [System.Collections.Generic.List[string]]::new(); targets = [System.Collections.Generic.List[string]]::new() } }
        $g = $groups[$key]
        if ($p.marker -and -not $g.markers.Contains([string]$p.marker)) { $g.markers.Add([string]$p.marker) }
        if ($bare -and -not $g.targets.Contains($bare)) { $g.targets.Add($bare) }
    }
    foreach ($g in $groups.Values) {
        $c = $g.c
        if ($g.targets.Count -gt 1) { $c.who = "$($c.t.label) $($g.targets -join ', ')".Trim() }
        $title = [string](& $g.entry.title $c)
        if ($title -match '^: ') { $title = $title.Substring(2) }
        if ($title -and $title -cnotmatch '^vCenter\b') { $title = $title.Substring(0, 1).ToUpperInvariant() + $title.Substring(1) }
        # An object, not a dictionary: a single block must still index as [0]. Wrap calls in @() to
        # count: Windows PowerShell 5.1 gives a pscustomobject no .Count (PowerShell issue #3671).
        [pscustomobject][ordered]@{ id = $g.entry.id; title = $title; why = $g.why; steps = $g.steps; markers = $g.markers.ToArray(); targets = $g.targets.ToArray(); reads = [bool]$c.reads }
    }
}

$script:VsatExpectedReadError = '^Host is \S+ in vCenter; configuration not readable|^VM configuration unavailable \(orphaned or inaccessible\)'

function Add-VsatReadProblems {
    # One problem per endpoint for denied reads (catalog 'role') and one for failed reads (matched by
    # the first error text), counted from evidence so replays and capped log lines still add up.
    param([Parameter(Mandatory)]$Evidence)
    $byEp = @{}
    foreach ($a in @($Evidence.assets)) {
        if (-not $a -or -not $a.facts) { continue }
        # Facts are dictionaries in live runs, objects when read from JSON. No pipeline: this runs for every fact.
        $isDict = $a.facts -is [System.Collections.IDictionary]
        foreach ($n in $(if ($isDict) { @($a.facts.Keys) } else { @($a.facts.PSObject.Properties.Name) })) {
            $v = if ($isDict) { $a.facts[$n] } else { $a.facts.$n }
            $st = [string](Get-VsatProp $v 'status')
            if ($st -notin 'denied', 'error') { continue }
            # Normal states, not failures: a host vCenter lists as disconnected (the collector already reports
            # "N of M hosts not connected") and an orphaned VM. Fixed English texts VSAT writes itself.
            if ($st -eq 'error' -and [string](Get-VsatProp $v 'error' '') -match $script:VsatExpectedReadError) { continue }
            $k = [string]$a.endpoint
            if (-not $byEp.ContainsKey($k)) { $byEp[$k] = @{ denied = @{ count = 0; names = [System.Collections.Generic.List[string]]::new() }; error = @{ count = 0; names = [System.Collections.Generic.List[string]]::new() }; firstError = $null } }
            $g = $byEp[$k][$st]
            $g['count']++
            if ($g.names.Count -lt 5 -and -not $g.names.Contains([string]$n)) { $g.names.Add([string]$n) }
            if ($st -eq 'error' -and -not $byEp[$k].firstError) { $byEp[$k].firstError = (([string](Get-VsatProp $v 'error' '')) -split '\r?\n')[0] }
        }
    }
    foreach ($ep in @($Evidence.scope.endpoints)) {
        if (-not $ep -or -not $byEp.ContainsKey([string]$ep.id)) { continue }
        $r = $byEp[[string]$ep.id]
        $nd = $r.denied['count']; $ne = $r.error['count']
        if ($nd) {
            $m = if ($nd -eq 1) { '1 read was refused' } else { "$nd reads were refused" }
            Add-VsatProblem -Phase collector -Id role -Status denied -Message $m -Target $ep.address -TargetType $ep.type -Facts @{ count = $nd; names = $r.denied.names.ToArray() }
        }
        if ($ne) {
            $m = if ($ne -eq 1) { '1 read failed' } else { "$ne reads failed" }
            if ($r.firstError) { $m += ". The first error: $($r.firstError)" }
            Add-VsatProblem -Phase collector -Status error -Message $m -Target $ep.address -TargetType $ep.type -Facts @{ count = $ne; names = $r.error.names.ToArray() }
        }
        Write-VsatLog -Source 'read' -Message "Reads on $($ep.type) $($ep.address): $nd refused, $ne failed"
    }
}

function Format-VsatWrapped {
    # Word wrap at 78 columns; continuation lines start with $Indent.
    param([string]$First, [string]$Indent, [string]$Text)
    $lines = [System.Collections.Generic.List[string]]::new()
    $line = $First; $has = $false
    foreach ($w in @($Text -split '\s+' | Where-Object { $_ })) {
        if ($has -and ($line.Length + 1 + $w.Length) -gt 78) { $lines.Add($line); $line = $Indent }
        $line += ' ' + $w; $has = $true
    }
    $lines.Add($line)
    return $lines.ToArray()
}

function Format-VsatDiagnosis {
    # Blocks -> console lines. In each step, the first line is prose; later lines are commands,
    # printed whole so they can be copied.
    param([object[]]$Blocks = @(), [string]$OutputDir)
    $bar = '=' * 78
    $n = @($Blocks).Count
    $out = [System.Collections.Generic.List[string]]::new()
    $out.Add($bar)
    $out.Add(" WHAT FAILED AND WHAT TO RUN NEXT ($n problem$(if ($n -ne 1) { 's' }))")
    $out.Add($bar)
    $i = 0
    foreach ($b in @($Blocks)) {
        $i++
        $out.AddRange([string[]](Format-VsatWrapped " $i." '   ' $b.title))
        $label = if ($b.id -eq 'unknown') { 'What happened:' } else { 'Why:' }
        $out.AddRange([string[]](Format-VsatWrapped "    $label" (' ' * (4 + $label.Length)) $b.why))
        $out.Add('    Fix:')
        $j = 0
        foreach ($s in @($b.steps)) {
            $j++
            $parts = "$s" -split "`n"
            $out.AddRange([string[]](Format-VsatWrapped "      $j." '        ' $parts[0]))
            foreach ($cmd in @($parts | Select-Object -Skip 1)) { $out.Add("         $cmd") }
        }
        # Every block names where to look; read lines have no marker, they are found by their prefix.
        if ($OutputDir) {
            if (@($b.markers).Count) { $out.Add("    Details: collection.log, search for $(@($b.markers) -join ', ')") }
            elseif ($b.reads) { $out.Add('    Details: collection.log, search for "read: Read"') }
            else { $out.Add('    Details: collection.log') }
        }
        elseif (@($b.markers).Count) { $out.Add("    Log code: $(@($b.markers) -join ', ')") }
    }
    $out.Add('-' * 78)
    if ($OutputDir) {
        $out.Add(' Still stuck? Send these two files to your VSAT support contact.')
        $out.Add(' They contain host names, so never attach them to a public issue:')
        $out.Add('   ' + [IO.Path]::Combine($OutputDir, 'collection.log'))
        $out.Add('   ' + [IO.Path]::Combine($OutputDir, 'troubleshooting.txt'))
    }
    else { $out.Add(' Still stuck? Copy the text above and send it to your VSAT support contact.') }
    $out.Add($bar)
    return $out.ToArray()
}

function Show-VsatDiagnosis {
    # Prints the diagnosis once per run and writes troubleshooting.txt beside collection.log.
    # Silent with no problems or on cancel (exit 4). Write-Host only; never throws.
    param([hashtable]$A = @{}, [int]$ExitCode = -1)
    try {
        if ($ExitCode -eq 4 -or $script:VsatDiagnosisShown) { return }
        if (-not $script:VsatProblems -or -not $script:VsatProblems.Count) { return }
        $script:VsatDiagnosisShown = $true
        $blocks = @(Get-VsatDiagnosis -Problems @($script:VsatProblems) -A $A)
        $dir = $null
        if ($script:VsatLogFile) {
            $d = Split-Path -Parent $script:VsatLogFile
            if ($d -and (Test-Path -LiteralPath $d -PathType Container)) { $dir = $d }
        }
        $lines = Format-VsatDiagnosis -Blocks $blocks -OutputDir $dir
        if ($dir) {
            try {
                $head = @("VSAT $script:VsatVersion troubleshooting", "Written: $(Get-VsatUtcNow)")
                if ($ExitCode -ge 0) { $head += "Exit code: $ExitCode" }
                [IO.File]::WriteAllLines((Join-Path $dir 'troubleshooting.txt'), [string[]]($head + '' + $lines))
            }
            catch { $lines = Format-VsatDiagnosis -Blocks $blocks }
        }
        Write-Host ''
        foreach ($l in $lines) { Write-Host $l }
    }
    catch {
        try { Write-VsatLog -Level debug -Source 'diagnosis' -Message "Diagnosis could not be shown: $($_.Exception.Message)" } catch { }
    }
}

#endregion Diagnosis
