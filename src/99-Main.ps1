#region Orchestration

$script:VsatSessions = [ordered]@{}
$script:VsatProbedHosts = @{}   # hosts whose TLS certificate was already read after a connect failure

function Get-VsatScopeFile {
    param([string]$Path)
    if (-not $Path) { return $null }
    $txt = [System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $Path).ProviderPath)
    $scope = ConvertFrom-VsatJson $txt
    # A scope file is credential-free by contract; refuse anything that looks like a secret.
    if ($txt -match '(?i)"(password|secret|token|apikey|api_key)"\s*:') { throw 'Scope files must not contain credentials. Remove password/secret/token fields.' }
    return $scope
}

function Write-VsatSkipWarning {
    # The run-wide -SkipCertificateCheck warning, once per run and only with a vCenter, ESXi or NSX target: before the first CLI password prompt for an unpinned target, or at the first connect.
    if ($script:VsatSkipWarned) { return }
    $script:VsatSkipWarned = $true
    Write-VsatConsoleLine -Color Red -Text 'Certificate checking is OFF for vCenter, ESXi and NSX in this run (-SkipCertificateCheck). VSAT cannot tell the real server from an impostor, and it is about to send your password to whatever answers at each address. Use -TrustedThumbprint instead when you can check the fingerprint. VSAT does not save this setting.'
}

function Connect-VsatTarget {
    # Connects one endpoint and records the outcome on the evidence endpoint entry.
    # It alone decides how the certificate is checked (pinned, off or trust-store), and warns before any password is sent.
    param([Parameter(Mandatory)]$Evidence, [Parameter(Mandatory)]$Target)
    $ep = Add-VsatEndpoint -Evidence $Evidence -Type $Target.type -Address $Target.address
    $key = "$($Target.type)|$($Target.address)"
    if ($script:VsatSessions.Contains($key) -and $script:VsatSessions[$key].connected) {
        $c = $script:VsatSessions[$key].cert
        if ($c) { $ep.certificateCheck = $c.check; $ep.certificateSha256 = $c.sha256 }
        return $ep
    }
    Update-VsatProgress -Message "Connecting to $($Target.address)"
    if ($Target.credential) { Register-VsatAccountName $Target.credential.UserName }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $rec = @{ check = $null; sha256 = $null }
    $skip = $false
    try {
        # Pins first: Register-VsatPins throws on bad input, and a GUI pin must count before the decision below.
        if ($Target.thumbprint) { Register-VsatPins @("$($Target.address)=$($Target.thumbprint)") }
        $pinned = [bool]$script:VsatPins[$Target.address.ToLowerInvariant()]
        $skip = -not $pinned -and ($script:VsatSkipCertAll -or [bool]$Target.skipCertificateCheck)
        $rec.check = if ($pinned) { 'pinned' } elseif ($skip) { 'off' } else { 'trust-store' }
        if ($skip) {
            Write-VsatLog -Level warn -Source 'tls' -Message "Certificate checking is OFF for $($Target.address) (this run only). Sending the password without checking who answers."
            if ($script:VsatSkipCertAll) { Write-VsatSkipWarning }
            else { Write-VsatConsoleLine -Color Red -Text "Certificate checking is OFF for $($Target.address): you ticked Continue without checking the certificate. VSAT cannot tell the real server from an impostor, and it is about to send your password to whatever answers at that address. Use the Certificate thumbprint field instead when you can check the fingerprint." }
        }
        if ($Target.type -eq 'nsx') { $sess = Connect-VsatNsx -Address $Target.address -Credential $Target.credential -SkipCertificateCheck:$skip -CertRecord $rec; $script:VsatSessions[$key] = @{ connected = $true; kind = 'nsx'; session = $sess; endpointId = $ep.id; cert = $rec } }
        else { $conn = Connect-VsatVSphere -Address $Target.address -Credential $Target.credential -SkipCertificateCheck:$skip -CertRecord $rec; $script:VsatSessions[$key] = @{ connected = $true; kind = 'vsphere'; session = $conn; endpointId = $ep.id; cert = $rec } }
        Write-VsatLog -Source 'session' -Message "Connected to $($Target.type) $($Target.address)"
        Resolve-VsatEndpointAddress -Endpoint $ep
    }
    catch {
        $msg = Protect-VsatText $_.Exception.Message
        $ep.status = 'failed'
        $ep.errors.Add($msg)
        Complete-VsatStep -Status failed
        $facts = $null
        if ($_.Exception.Message -match 'RemoteCertificate|SSL|certificate|trust relationship' -and $Target.type -in @('nsx', 'vcenter', 'esxi') -and -not $script:VsatProbedHosts.ContainsKey($Target.address)) {
            # One read of the presented certificate, so the log and the fix can name the mismatch.
            $script:VsatProbedHosts[$Target.address] = $true
            try { $facts = Get-VsatCertificateInfo -HostName $Target.address } catch { $facts = $null }
        }
        Write-VsatLog -Level error -Source 'session' -Message "Cannot connect to $($Target.type) $($Target.address): $msg" -ErrorRecord $_ -Target $Target.address -TargetType $Target.type -Phase connect -ElapsedMs ([int]$sw.ElapsedMilliseconds) -Facts $facts
    }
    # On success and failure alike: a failed skip connect may already have sent the password.
    $ep.certificateCheck = $rec.check; $ep.certificateSha256 = $rec.sha256
    return $ep
}

function Disconnect-VsatAll {
    foreach ($k in @($script:VsatSessions.Keys)) {
        $s = $script:VsatSessions[$k]
        try {
            if ($s.kind -eq 'nsx') { Close-VsatRestSession $s.session }
            elseif ($s.session) { Disconnect-VIServer -Server $s.session -Force -Confirm:$false -ErrorAction SilentlyContinue | Out-Null }
        }
        catch { }
        $s.connected = $false
    }
    $script:VsatSessions = [ordered]@{}
}

function Invoke-VsatLiveCollection {
    param([Parameter(Mandatory)]$Evidence, [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Targets, [int]$PostSteps = 0)
    $vs = @($Targets | Where-Object { $_.type -in @('vcenter', 'esxi') })
    $nsx = @($Targets | Where-Object { $_.type -eq 'nsx' })
    # 7 collectors per endpoint, see 40-CollectVSphere.ps1 / 50-CollectNsx.ps1; PostSteps: Get-VsatPostStepCount
    $script:VsatProgress.totalSteps = ($vs.Count * 7) + ($nsx.Count * 7) + $PostSteps
    $script:VsatProgress.step = 0
    try {
        foreach ($t in $vs) {
            if (Test-VsatCancel) { break }
            $ep = Connect-VsatTarget -Evidence $Evidence -Target $t
            $s = $script:VsatSessions["$($t.type)|$($t.address)"]
            if (-not $s -or -not $s.connected) { $script:VsatProgress.step += 7; continue }
            Update-VsatProgress -Phase 'collecting'
            Invoke-VsatVSphereCollection -Evidence $Evidence -Endpoint $ep -Connection $s.session
            Set-VsatEndpointStatus -Evidence $Evidence -Endpoint $ep
        }
        foreach ($t in $nsx) {
            if (Test-VsatCancel) { break }
            $ep = Connect-VsatTarget -Evidence $Evidence -Target $t
            $s = $script:VsatSessions["$($t.type)|$($t.address)"]
            if (-not $s -or -not $s.connected) { $script:VsatProgress.step += 7; continue }
            Update-VsatProgress -Phase 'collecting'
            Invoke-VsatNsxCollection -Evidence $Evidence -Endpoint $ep -Session $s.session
            Set-VsatEndpointStatus -Evidence $Evidence -Endpoint $ep
        }
    }
    finally {
        Disconnect-VsatAll
        $Evidence.run.endedUtc = Get-VsatUtcNow
        $Evidence.run.status = if (Test-VsatCancel) { 'canceled' } elseif (@($Evidence.scope.endpoints | Where-Object { $_.status -ne 'collected' }).Count) { 'partial' } else { 'complete' }
    }
}

function Invoke-VsatPlatformCollection {
    # Hyper-V and KVM: live collection or import of offline collector output.
    param([Parameter(Mandatory)]$Evidence, [Parameter(Mandatory)][hashtable]$A)
    Register-VsatAccountName $A.KvmUser
    if ($A.HyperVCredential) { Register-VsatAccountName $A.HyperVCredential.UserName }
    $script:VsatProgress.totalSteps += @($A.HyperVServer + $A.HyperVEvidence + $A.KvmServer + $A.KvmEvidence | Where-Object { $_ }).Count
    foreach ($s in @($A.HyperVServer | Where-Object { $_ })) {
        $ep = Add-VsatEndpoint -Evidence $Evidence -Type hyperv -Address $s.ToLowerInvariant()
        Update-VsatProgress -Phase 'collecting' -Message "Collecting Hyper-V host $s"
        Resolve-VsatEndpointAddress -Endpoint $ep
        Invoke-VsatHyperVCollection -Evidence $Evidence -Endpoint $ep -Credential $A.HyperVCredential
    }
    foreach ($f in @($A.HyperVEvidence | Where-Object { $_ })) {
        $txt = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $f).ProviderPath)
        $name = try { [string](ConvertFrom-VsatJson $txt).host.fqdn } catch { [IO.Path]::GetFileNameWithoutExtension($f) }
        $ep = Add-VsatEndpoint -Evidence $Evidence -Type hyperv -Address $(if ($name) { $name } else { $f })
        Write-VsatLog -Source 'hyperv' -Message "Importing offline Hyper-V collector output $f"
        Invoke-VsatHyperVCollection -Evidence $Evidence -Endpoint $ep -ImportedJson $txt
    }
    if (Get-Command Invoke-VsatKvmCollection -ErrorAction SilentlyContinue) {
        foreach ($s in @($A.KvmServer | Where-Object { $_ })) {
            $ep = Add-VsatEndpoint -Evidence $Evidence -Type kvm -Address $s.ToLowerInvariant()
            Update-VsatProgress -Phase 'collecting' -Message "Collecting KVM host $s"
            Resolve-VsatEndpointAddress -Endpoint $ep
            Invoke-VsatKvmCollection -Evidence $Evidence -Endpoint $ep -User $A.KvmUser
        }
        foreach ($f in @($A.KvmEvidence | Where-Object { $_ })) {
            $txt = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $f).ProviderPath)
            $hn = if ($txt -match '(?m)^hostname=(.+)$') { $Matches[1].Trim() } else { [IO.Path]::GetFileNameWithoutExtension($f) }
            $ep = Add-VsatEndpoint -Evidence $Evidence -Type kvm -Address $hn.ToLowerInvariant()
            Write-VsatLog -Source 'kvm' -Message "Importing offline KVM collector output $f"
            Invoke-VsatKvmCollection -Evidence $Evidence -Endpoint $ep -ImportedText $txt
        }
    }
    if ($Evidence.run.status -ne 'canceled') {
        $Evidence.run.status = if (@($Evidence.scope.endpoints | Where-Object { $_.status -ne 'collected' }).Count) { 'partial' } else { 'complete' }
        $Evidence.run.endedUtc = Get-VsatUtcNow
    }
}

function Set-VsatEndpointStatus {
    param($Evidence, $Endpoint)
    $c = @($Evidence.collection.collectors | Where-Object { $_.endpoint -eq $Endpoint.id })
    $bad = @($c | Where-Object { $_.status -notin @('ok', 'skipped') })
    $Endpoint.status = if ($c.Count -eq 0) { 'failed' } elseif ($bad.Count -eq 0) { 'collected' } elseif ($bad.Count -eq $c.Count) { 'failed' } else { 'partial' }
}

function Get-VsatDemoEvidence {
    $ev = ConvertFrom-VsatJson (Get-VsatEmbeddedText 'fixtures/demo-evidence.json')
    $ev.run.id = [guid]::NewGuid().ToString()
    $ev.run.startedUtc = Get-VsatUtcNow
    $ev.run.endedUtc = Get-VsatUtcNow
    $ev.run.mode = 'demo'
    return (ConvertTo-VsatLiveEvidence $ev)
}

function Resolve-VsatOutputDir {
    param([string]$Path)
    if ($Path) { return [IO.Path]::GetFullPath($Path) }
    return [IO.Path]::GetFullPath((Join-Path (Get-Location).ProviderPath ('vsat-output/' + [DateTime]::Now.ToString('yyyyMMdd-HHmmss'))))
}

function Open-VsatBrowser {
    param([Parameter(Mandatory)][string]$Target)
    try {
        if (Test-VsatIsWindows) { Start-Process $Target | Out-Null }
        elseif ($IsMacOS) { & open $Target }
        else { & xdg-open $Target 2>$null | Out-Null }
    }
    catch { Write-Host "Open this address in a browser: $Target" }
}

function Write-VsatReceiptLine {
    # Always the last line of the CLI output, so it can be read out on the call.
    param([string]$Receipt)
    if (-not $Receipt) { return }
    Write-Host ''
    Write-Host (" Receipt: {0}   (read this code to your auditor)" -f $Receipt) -ForegroundColor Cyan
}

function Write-VsatCollectSummary {
    param([Parameter(Mandatory)]$Evidence, [string]$OutputDir, [string[]]$Files, [string]$Receipt)
    Stop-VsatProgressRenderer
    Write-Host ''
    Write-Host ("=" * 78)
    Write-Host ' EVIDENCE COLLECTED (collect-only: no findings are shown)' -ForegroundColor Green
    foreach ($e in @($Evidence.scope.endpoints)) { Write-Host ("   {0,-8} {1,-40} {2}" -f $e.type, (Protect-VsatText $e.address), $e.status) }
    Write-Host ("=" * 78)
    Write-Host ' Send only assessment.vsat.zip to your auditor. It contains sensitive infrastructure data.' -ForegroundColor Cyan
    foreach ($f in @($Files)) { Write-Host ("   {0}" -f (Join-Path $OutputDir $f)) }
    Write-VsatTimingTable
    Show-VsatDiagnosis -A $script:VsatArgs -ExitCode (Get-VsatCollectOnlyExitCode -Evidence $Evidence)
    Write-VsatReceiptLine $Receipt
}

function Write-VsatSummary {
    param([Parameter(Mandatory)]$Results, [string]$OutputDir, [string[]]$Files, [string]$Receipt)
    Stop-VsatProgressRenderer
    $st = $Results.status
    $color = switch ($st.overall) { 'complete' { if ($st.exitCode -eq 0) { 'Green' } else { 'Yellow' } } default { 'Red' } }
    Write-Host ''
    Write-Host ("=" * 78)
    Write-Host (" STATUS: {0}" -f $st.label) -ForegroundColor $color
    foreach ($r in @($st.reasons | Select-Object -First 6)) { Write-Host ("   - {0}" -f (Protect-VsatText $r)) }
    Write-Host ("=" * 78)
    Write-Host ' Coverage' -ForegroundColor Cyan
    foreach ($d in $Results.coverage.domains) {
        $c = switch ($d.state) { 'ASSESSED' { 'Green' } 'NOT_APPLICABLE' { 'Gray' } 'PARTIAL' { 'Yellow' } default { 'Red' } }
        Write-Host ("   {0,-24} {1,-15} {2}" -f $d.name, $d.state, $(if ($d.mandatory) { 'mandatory' } else { '' })) -ForegroundColor $c
    }
    $ch = Get-VsatProp $Results 'analysis.changes' $null
    if ($ch) {
        Write-Host ' Engagement timeline' -ForegroundColor Cyan
        Write-Host ("   {0} change(s) since {1}; {2} passing check(s) changed during the engagement" -f @($ch.entries).Count, ([string]$ch.windowStartUtc).Substring(0, 10), $ch.summary.changedPassing)
        foreach ($a in @($ch.accountSessions | Where-Object { $_ -and $_.count })) { Write-Host ("   Earlier sessions by the VSAT account {0}: {1} (first {2}, last {3})" -f (Protect-VsatText $a.user), $a.count, $a.firstUtc, $a.lastUtc) -ForegroundColor Yellow }
        foreach ($g in @($ch.gaps)) { Write-Host ("   {0}: {1}" -f (Protect-VsatText $g.address), $g.text) -ForegroundColor Yellow }
    }
    if ($Results.Contains('receiptVerification') -and $Results.receiptVerification.verified) { Write-Host (" Receipt verified: {0}" -f $Results.receiptVerification.code) -ForegroundColor Green }
    $s = $Results.summary
    Write-Host ' Findings (FAIL by severity)' -ForegroundColor Cyan
    Write-Host ("   critical {0}  high {1}  medium {2}  low {3}  info {4}" -f $s.severity.critical, $s.severity.high, $s.severity.medium, $s.severity.low, $s.severity.info)
    Write-Host ("   results: PASS {0}  FAIL {1}  MANUAL {2}  UNKNOWN {3}  ERROR {4}  N/A {5}" -f $s.results.PASS, $s.results.FAIL, $s.results.MANUAL, $s.results.UNKNOWN, $s.results.ERROR, $s.results.NOT_APPLICABLE)
    $top = @($Results.findings | Where-Object { $_.result -eq 'FAIL' -and $_.priority } | Sort-Object { - $_.priority.score } | Select-Object -First 10)
    if ($top.Count) {
        Write-Host ' Top priorities' -ForegroundColor Cyan
        foreach ($f in $top) { Write-Host ("   [{0,3}] {1,-8} {2} - {3}" -f $f.priority.score, $f.severity, (Protect-VsatText $f.assetName), $f.title) }
    }
    Write-Host (" Advisory data snapshot: {0} ({1} days old). Rule pack {2}, profile {3}." -f $Results.advisory.snapshotDate, $Results.advisory.ageDays, $Results.rulePack.version, $Results.rulePack.profile)
    if ($OutputDir) {
        Write-Host ' Output (contains sensitive infrastructure data)' -ForegroundColor Cyan
        foreach ($f in @($Files)) { Write-Host ("   {0}" -f (Join-Path $OutputDir $f)) }
    }
    Write-VsatTimingTable
    foreach ($line in @($script:VsatSummaryLines)) {
        try { $null = & $line $Results } catch { Write-VsatLog -Level warn -Source 'summary' -Message "Summary line failed: $(Protect-VsatText $_.Exception.Message)" }
    }
    Show-VsatDiagnosis -A $script:VsatArgs -ExitCode $st.exitCode
    Write-VsatReceiptLine $Receipt
    Write-Host ''
}

function Complete-VsatRun {
    # Shared tail for CLI, replay and demo: analysis, outputs, summary.
    # -A: the CLI arguments; v3 afterPackage hooks (signing) run after the zip and receipt and
    # before the audit pack, so the pack copies the signature too. stop = a hook's exit code.
    param($Evidence, [string]$ProfileName, [string]$OutputDir, $BaselineEvidence, [switch]$Redact, $ReceiptCheck, [switch]$AuditPack, [hashtable]$A)
    $results = Invoke-VsatAnalysisPipeline -Evidence $Evidence -ProfileName $ProfileName -BaselineEvidence $BaselineEvidence
    if ($ReceiptCheck) { $results.receiptVerification = $ReceiptCheck }
    Update-VsatProgress -Phase 'writing' -Message 'Writing report and evidence package' -Step
    $script:VsatLastReceipt = $null
    $files = Write-VsatOutputs -Evidence $Evidence -Results $results -OutputDir $OutputDir -Redact:$Redact
    $stop = if ($A) { Invoke-VsatModeHook -A $A -Hook afterPackage -HookArgs @($OutputDir, $results) } else { $null }
    if ($null -ne $stop) { return @{ results = $results; files = $files; receipt = $script:VsatLastReceipt; stop = $stop } }
    # The audit pack copies the finished package and repeats its receipt, so it is written last.
    if ($AuditPack) { $files = @($files) + @(Write-VsatAuditPack -Results $results -OutputDir $OutputDir) }
    return @{ results = $results; files = $files; receipt = $script:VsatLastReceipt; stop = $null }
}

# v3 CLI modes, in the order their hooks run. -TrustedSigners is an input of VerifyEvidence/ImportEvidence.
$script:VsatV3Params = @('VerifyEvidence', 'ImportEvidence', 'Scenario', 'Plan', 'SignEvidence')

function Test-VsatV3Arguments {
    # Returns an error message, or $null when the v3 options may run. Called before any
    # collection or output; the caller exits 3 on a message.
    param([Parameter(Mandatory)][hashtable]$A)
    $bound = @(@($script:VsatV3Params) + 'TrustedSigners' | Where-Object { $A[$_] })
    if (-not $bound.Count) { return $null }
    if ($A.Doctor -or $A.ExportCollector) { return "-$($bound[0]) cannot be combined with -Doctor or -ExportCollector." }
    if ($A.VerifyEvidence) {
        # Allow-list: any other option (scope file, profile, engagement window...) would change
        # the replayed result, so the report would no longer match the signed package.
        $other = @($A.Keys | Where-Object { $A[$_] -and $_ -notin @('VerifyEvidence', 'TrustedSigners', 'OutputPath', 'Cli', 'NoBrowser') -and -not ($_ -eq 'Profile' -and $A[$_] -eq 'standard') } | Sort-Object)
        if ($other.Count) { return "-VerifyEvidence runs alone (only -TrustedSigners and -OutputPath go with it); remove -$($other[0])." }
    }
    elseif (-not ($A.Cli -or $A.Replay)) { return "-$($bound[0]) needs -Cli, -Replay or -VerifyEvidence; the local UI does not take it." }
    if ($A.TrustedSigners -and -not ($A.VerifyEvidence -or $A.ImportEvidence)) { return '-TrustedSigners is used only with -VerifyEvidence or -ImportEvidence.' }
    if ($A.ImportEvidence -and $A.Replay) { return '-ImportEvidence cannot be combined with -Replay: a replay must reproduce the package as it was collected.' }
    if (($A.Scenario -or $A.Plan) -and $A.CollectOnly) { return '-Scenario and -Plan need findings and cannot be combined with -CollectOnly.' }
    foreach ($p in $bound) {
        $type = if ($p -eq 'ImportEvidence') { 'Container' } else { 'Leaf' }
        # The message reaches the console and collection.log: never the signing key path.
        if (-not (Test-Path -LiteralPath ([string]$A[$p]) -PathType $type)) { return "-$p path not found: $(if ($p -eq 'SignEvidence') { '<path to your signing key>' } else { $A[$p] })" }
    }
    foreach ($p in @($script:VsatV3Params | Where-Object { $A[$_] })) {
        $h = $script:VsatModeHandlers[$p]
        if (-not $h) { return "-$p is not available in this build." }
        if ($h.validate) { try { $null = & $h.validate $A } catch { return "-${p}: $($_.Exception.Message)" } }
    }
    return $null
}

function Invoke-VsatModeHook {
    # Runs one hook (beforeReplay, beforeAnalysis, afterPackage) of every bound v3 mode, in
    # $script:VsatV3Params order. A hook stops the run only by returning @{ exitCode = <int> };
    # any other output is discarded.
    param([Parameter(Mandatory)][hashtable]$A, [Parameter(Mandatory)][string]$Hook, [object[]]$HookArgs = @())
    foreach ($p in @($script:VsatV3Params | Where-Object { $A[$_] })) {
        $h = $script:VsatModeHandlers[$p]
        if (-not $h -or -not $h[$Hook]) { continue }
        $stop = @(& $h[$Hook] $A @HookArgs | Where-Object { $_ -is [System.Collections.IDictionary] -and $_.Contains('exitCode') })
        if ($stop.Count) { return [int]$stop[-1].exitCode }
    }
}

function Set-VsatEngagementWindow {
    # Stores -EngagementStart on the evidence (run.engagementStartUtc) so collectors read the
    # right window and a replay shows the same timeline.
    param([Parameter(Mandatory)]$Evidence, $Engagement)
    if (-not $Engagement) { return }
    $Evidence.run.engagementStartUtc = $Engagement.utc
    if ($Engagement.clamped) { Write-VsatLog -Level warn -Source 'changes' -Message "-EngagementStart is more than $($script:VsatChangeMaxLookbackDays) days back; the change window starts $($Engagement.utc.Substring(0, 10))" }
}

function Test-VsatReplayReceipt {
    # -Replay <zip> -Receipt <code>: the package must hash to the code read out on the call.
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Code)
    if ($Path -match '\.json$') { throw 'A receipt verifies an evidence package (.vsat.zip), not a plain evidence.json.' }
    $want = ConvertTo-VsatReceiptNormalized $Code
    $full = (Resolve-Path -LiteralPath $Path).ProviderPath
    $got = Get-VsatReceipt -Path $full
    return [ordered]@{ verified = ($got -eq $want); code = $want; actual = $got; package = [IO.Path]::GetFileName($full); sha256 = (Get-VsatSha256 -Path $full); verifiedUtc = (Get-VsatUtcNow) }
}

function Read-VsatBaseline {
    param([string]$Path)
    if (-not $Path) { return $null }
    $b = Read-VsatPackage -Path $Path
    Write-VsatLog -Source 'drift' -Message "Baseline $Path loaded (integrity: $($b.integrity))"
    return (ConvertTo-VsatLiveEvidence $b.evidence)
}

function Get-VsatCliTargets {
    param([string[]]$Servers, [string[]]$NsxServers, $Scope, [pscredential]$Credential, [pscredential]$NsxCred, [switch]$Interactive)
    $targets = [System.Collections.Generic.List[object]]::new()
    $srv = @($Servers) + @(Get-VsatProp $Scope 'endpoints' @() | Where-Object { $_.type -in @('vcenter', 'esxi') } | ForEach-Object { $_.address }) | Where-Object { $_ } | Select-Object -Unique
    $nsx = @($NsxServers) + @(Get-VsatProp $Scope 'endpoints' @() | Where-Object { $_.type -eq 'nsx' } | ForEach-Object { $_.address }) | Where-Object { $_ } | Select-Object -Unique
    if ($Interactive -and @($srv).Count -eq 0) {
        $a = Read-Host 'vCenter or ESXi address'
        if ($a) { $srv = @($a.Trim()) }
    }
    $srv = @(@($srv) -split ',' | Where-Object { $_.Trim() } | ForEach-Object { ConvertTo-VsatEndpointAddress $_ } | Select-Object -Unique)
    # The run-wide -SkipCertificateCheck warning comes before the first password prompt, and only if a target has no pin; Connect-VsatTarget covers passed-in credentials.
    $unpinned = { param($list) $script:VsatSkipCertAll -and @($list | Where-Object { -not $script:VsatPins[$_.ToLowerInvariant()] }).Count }
    if (@($srv).Count -and -not $Credential) { if (& $unpinned $srv) { Write-VsatSkipWarning }; $Credential = Get-Credential -Message 'vCenter/ESXi credentials (read-only role). User: user@ad.example.com, DOMAIN\user or audit@vsphere.local' }
    foreach ($s in $srv) { $targets.Add(@{ type = 'vcenter'; address = $s; credential = $Credential }) }
    $declared = $false
    if ($Interactive -and @($nsx).Count -eq 0 -and -not $script:VsatArgs.NsxDeclaredAbsent -and -not (Get-VsatProp $Scope 'nsxDeclaredAbsent' $false)) {
        Write-Host 'NSX is a mandatory audit domain.' -ForegroundColor Cyan
        $a = Read-Host "NSX Manager address (Enter = unknown, 'none' = NSX is not deployed in this scope)"
        if ($a -eq 'none') { $declared = $true }
        elseif ($a) { $nsx = @($a.Trim()) }
    }
    $nsx = @(@($nsx) -split ',' | Where-Object { $_.Trim() } | ForEach-Object { ConvertTo-VsatEndpointAddress $_ } | Select-Object -Unique)
    if (@($nsx).Count -and -not $NsxCred) { if (& $unpinned $nsx) { Write-VsatSkipWarning }; $NsxCred = Get-Credential -Message 'NSX Manager credentials (Auditor role). User: user@ad.example.com or a local NSX user' }
    foreach ($n in $nsx) { $targets.Add(@{ type = 'nsx'; address = $n; credential = $NsxCred }) }
    return @{ targets = @($targets); declaredAbsent = $declared }
}

function Write-VsatFatalLog {
    # An error-level entry with its detail block, kept off the console: the caller prints the one fatal line.
    param([Parameter(Mandatory)][System.Management.Automation.ErrorRecord]$ErrorRecord, [string]$Phase, [string]$ProblemId, [string]$Target)
    $quiet = $script:VsatQuiet
    $script:VsatQuiet = $true
    try { Write-VsatLog -Level error -Message "VSAT stopped: $($ErrorRecord.Exception.Message)" -ErrorRecord $ErrorRecord -Phase $Phase -ProblemId $ProblemId -Target $Target }
    finally { $script:VsatQuiet = $quiet }
}

function Invoke-VsatMain {
    # The finally also runs on a fatal error or Ctrl+C, so the live line never outlives the run.
    # A fatal error prints one line, then the diagnosis; a run that stopped before its output folder
    # existed saves collection.log first, so troubleshooting.txt has a folder to go to.
    param([hashtable]$A)
    Reset-VsatProblems; $script:VsatDiagnosisShown = $false; $script:VsatLogFile = $null; $script:VsatUiMode = $false; $script:VsatProbedHosts = @{}; $script:VsatStage = $null; $script:VsatSkipCertAll = $false; $script:VsatSkipWarned = $false
    $code = $null; $fatal = $false; $returned = $false
    try { $code = Invoke-VsatMainBody -A $A; $returned = $true; return $code }
    catch {
        $fatal = $true
        $e = $_.Exception
        $phase = if ($e.Data['vsat.phase']) { [string]$e.Data['vsat.phase'] } elseif ($script:VsatStage) { $script:VsatStage } else { 'fatal' }
        if (-not $e.Data['vsat.logged']) { Write-VsatFatalLog -ErrorRecord $_ -Phase $phase }
        Write-Host ("VSAT fatal error: {0}" -f (Protect-VsatText $e.Message)) -ForegroundColor Red
        $e.Data['vsat.reported'] = $true
        throw
    }
    finally {
        Stop-VsatProgressRenderer
        # Ctrl+C stops the pipeline: the catch does not run and $returned stays false. That is a cancel (R1).
        $exit = if ($fatal) { 3 } elseif (-not $returned) { 4 } else { $last = @($code)[-1]; if ($last -is [int]) { $last } else { 0 } }
        if ($exit -notin 0, 4) { [void](Save-VsatEarlyLog -A $A) }
        Show-VsatDiagnosis -A $A -ExitCode $exit
    }
}

function Invoke-VsatMainBody {
    param([hashtable]$A)
    $script:VsatArgs = $A
    $script:VsatStage = 'arguments'
    if ($A.Guided) { $A.Cli = $true }
    $script:VsatRoot = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).ProviderPath }
    $modDir = Join-Path $script:VsatRoot 'modules'
    if (Test-Path -LiteralPath $modDir) {
        # Process-local module resolution; no global installation or profile changes.
        $env:PSModulePath = $modDir + [IO.Path]::PathSeparator + $env:PSModulePath
    }
    if ($A.Version) { [Console]::Out.WriteLine("VSAT $($script:VsatVersion) (rule pack $((Get-VsatRulePack).version), advisory snapshot $((Get-VsatAdvisoryData).snapshotDate), schema $script:VsatSchemaVersion)"); return 0 }
    $v3Error = Test-VsatV3Arguments -A $A
    if ($v3Error) {
        $id = if ($v3Error -match '^-SignEvidence' -and $v3Error -match 'ssh-keygen|signing key|is not accepted|path not found') { 'signing' } else { 'arguments' }
        Write-VsatLog -Level debug -Source 'arguments' -Message $v3Error
        Add-VsatProblem -Phase arguments -Id $id -Message $v3Error
        Write-Host (" {0}" -f (Protect-VsatText $v3Error)) -ForegroundColor Red; return 3
    }
    if ($A.Guided -and $A.SkipCertificateCheck) {
        $m = '-Guided checks each certificate with you and -SkipCertificateCheck turns that check off. Use one of them.'
        Add-VsatProblem -Phase arguments -Id arguments -Message $m
        Write-Host (" {0}" -f $m) -ForegroundColor Red; return 3
    }
    Register-VsatPins $A.TrustedThumbprint
    $script:VsatSkipCertAll = [bool]$A.SkipCertificateCheck
    $profileName = if ($A.Profile) { $A.Profile } else { 'standard' }
    Initialize-VsatProgress
    $script:VsatStage = 'scope'
    $scope = Get-VsatScopeFile $A.ScopeFile
    if ($A.NsxDeclaredAbsent) { if (-not $scope) { $scope = [ordered]@{} }; $scope.nsxDeclaredAbsent = $true }

    if ($A.Doctor) {
        $script:VsatStage = 'doctor'
        $nsxEps = @(@($A.NsxServer) -split ',' | Where-Object { $_.Trim() } | ForEach-Object { ConvertTo-VsatEndpointAddress $_ })
        $checks = Invoke-VsatDoctor -Endpoints ((@($A.Server) + @($A.NsxServer)) -split ',' | Where-Object { $_.Trim() } | ForEach-Object { ConvertTo-VsatEndpointAddress $_ }) -OutputDir (Resolve-VsatOutputDir $A.OutputPath)
        Write-VsatDoctorReport $checks
        $fails = @($checks | Where-Object { $_.status -eq 'fail' })
        foreach ($c in $fails) {
            # The table keeps its one-line texts; the diagnosis after it carries the numbered steps.
            Write-VsatLog -Level debug -Source 'doctor' -Message "FAIL $($c.name): $($c.detail)"
            if ($c.name -like 'Endpoint *') {
                $ep = $c.name.Substring(9)
                Add-VsatProblem -Phase doctor -Message $c.detail -Target $ep -TargetType $(if ($ep -in $nsxEps) { 'nsx' } else { 'vcenter' })
            }
            else {
                $id = @{ 'VMware PowerCLI' = 'powercli'; 'Output folder' = 'output-folder'; 'Language mode' = 'language-mode' }[[string]$c.name]
                Add-VsatProblem -Phase doctor -Message $c.detail -Id $id
            }
        }
        if ($fails.Count) { return 3 }
        return 0
    }
    $script:VsatStage = 'arguments'

    if ($A.ExportCollector) {
        $dir = if ($A.OutputPath) { $A.OutputPath } else { (Get-Location).ProviderPath }
        $p = Export-VsatCollector -Platform $A.ExportCollector -OutputDir $dir
        [Console]::Out.WriteLine("Read-only collector written to $p")
        return 0
    }

    if ($A.Receipt -and -not $A.Replay) { throw 'The -Receipt parameter verifies a package and requires -Replay <assessment.vsat.zip>.' }
    if ($A.AuditPack -and $A.CollectOnly -and -not $A.Replay) { Write-VsatLog -Level warn -Source 'audit-pack' -Message '-AuditPack has no effect with -CollectOnly (no findings); replay the package with -AuditPack' }
    $engagement = if ($A.EngagementStart) { Resolve-VsatEngagementStart -Value $A.EngagementStart -RunStartUtc (Get-VsatUtcNow) } else { $null }

    $outDir = $null
    $script:VsatStage = 'output'
    try {
        $outDir = Resolve-VsatOutputDir $A.OutputPath
        [void](New-Item -ItemType Directory -Path $outDir -Force)
        # On Linux and macOS, New-Item -Force reports no error when a file sits where a parent folder should be.
        if (-not (Test-Path -LiteralPath $outDir -PathType Container)) { throw "Cannot create the output folder $outDir. A file may have the name of one of its folders." }
        [void](Protect-VsatDirectory -Path $outDir)
        # A rerun into the same folder: an old troubleshooting.txt must not sit next to a clean run.
        Remove-Item -LiteralPath (Join-Path $outDir 'troubleshooting.txt') -Force -ErrorAction SilentlyContinue
    }
    catch {
        # The full detail block goes to the log, which Save-VsatEarlyLog then writes to the temp folder.
        Write-VsatFatalLog -ErrorRecord $_ -Phase output -ProblemId output-folder -Target $(if ($outDir) { $outDir } else { [string]$A.OutputPath })
        throw
    }
    $script:VsatLogFile = Join-Path $outDir 'collection.log'
    Write-VsatLog -Message "VSAT $($script:VsatVersion) starting; output: $(Protect-VsatDetailText $outDir)"
    Write-VsatEnvironmentHeader -A $A
    $script:VsatStage = 'run'
    $baseline = Read-VsatBaseline $A.Baseline

    if ($A.Replay -or $A.VerifyEvidence) {
        # -VerifyEvidence checks the package in its beforeReplay hook, then replays it like -Replay.
        $replayPath = if ($A.VerifyEvidence) { [string]$A.VerifyEvidence } else { [string]$A.Replay }
        if ($A.CollectOnly) { Write-VsatLog -Level warn -Source 'replay' -Message '-CollectOnly has no effect with -Replay; the package is evaluated' }
        $receiptCheck = $null
        if ($A.Receipt) {
            # Verified before the package is opened: a mismatch never produces a report.
            try { $receiptCheck = Test-VsatReplayReceipt -Path $A.Replay -Code $A.Receipt }
            catch { Write-VsatLog -Level error -Source 'receipt' -Message $_.Exception.Message; Add-VsatProblem -Phase receipt -Id $(if ($_.Exception.Message -match 'format is invalid') { 'arguments' } else { 'package' }) -Message $_.Exception.Message; Write-Host (" RECEIPT NOT VERIFIED: {0}" -f (Protect-VsatText $_.Exception.Message)) -ForegroundColor Red; return 3 }
            if (-not $receiptCheck.verified) {
                Write-VsatLog -Level error -Source 'receipt' -Message "Receipt mismatch: $($A.Replay) has receipt $($receiptCheck.actual), expected $($receiptCheck.code). This is not the package from that session, or it was changed."
                Add-VsatProblem -Phase receipt -Id receipt -Message "This package has receipt $($receiptCheck.actual), expected $($receiptCheck.code)."
                Write-Host (" RECEIPT MISMATCH: this package has {0}, expected {1}. It is not the package from that session, or it was changed." -f $receiptCheck.actual, $receiptCheck.code) -ForegroundColor Red
                return 3
            }
            Write-VsatLog -Source 'receipt' -Message "Receipt verified: $($receiptCheck.code) matches $($receiptCheck.package)"
        }
        # A local, so PowerCLI's own Write-Progress stays quiet for this run only.
        if ((Start-VsatProgressRenderer) -eq 'live') { $ProgressPreference = 'SilentlyContinue' }
        $stop = Invoke-VsatModeHook -A $A -Hook beforeReplay -HookArgs @($outDir)
        if ($null -ne $stop) { return $stop }
        $pkg = Read-VsatPackage -Path $replayPath
        Write-VsatLog -Source 'replay' -Message "Replaying evidence from $replayPath (integrity: $($pkg.integrity)); no connectivity or credentials used"
        $ev = ConvertTo-VsatLiveEvidence $pkg.evidence
        $ev.run.replayedUtc = Get-VsatUtcNow
        Set-VsatEngagementWindow -Evidence $ev -Engagement $engagement
        # Re-applies the operator's current scope.json overrides onto replayed evidence (see
        # Merge-VsatScopeOverrides in 20-Model.ps1).
        if ($scope) { Merge-VsatScopeOverrides -Scope $scope -EvidenceScope $ev.scope }
        $stop = Invoke-VsatModeHook -A $A -Hook beforeAnalysis -HookArgs @(, $ev)
        if ($null -ne $stop) { return $stop }
        $r = Complete-VsatRun -Evidence $ev -ProfileName $profileName -OutputDir $outDir -BaselineEvidence $baseline -Redact:$A.Redact -ReceiptCheck $receiptCheck -AuditPack:([bool]$A.AuditPack) -A $A
        if ($null -ne $r.stop) { return $r.stop }
        Write-VsatSummary -Results $r.results -OutputDir $outDir -Files $r.files -Receipt $r.receipt
        if (-not $A.Cli -and -not $A.NoBrowser) { Open-VsatBrowser (Join-Path $outDir 'report.html') }
        return $r.results.status.exitCode
    }

    if ($A.Demo -and $A.Cli) {
        Write-VsatLog -Source 'demo' -Message 'Running against the built-in synthetic lab (no connectivity)'
        $ev = Get-VsatDemoEvidence
        if ((Start-VsatProgressRenderer) -eq 'live') { $ProgressPreference = 'SilentlyContinue' }
        Update-VsatProgress -Phase collecting -Message 'Loaded synthetic lab evidence (no collection)'
        Set-VsatEngagementWindow -Evidence $ev -Engagement $engagement
        $stop = Invoke-VsatModeHook -A $A -Hook beforeAnalysis -HookArgs @(, $ev)
        if ($null -ne $stop) { return $stop }
        if ($A.CollectOnly) {
            $c = Write-VsatCollectOnly -Evidence $ev -OutputDir $outDir
            $stop = Invoke-VsatModeHook -A $A -Hook afterPackage -HookArgs @($outDir, $null)
            if ($null -ne $stop) { return $stop }
            Write-VsatCollectSummary -Evidence $ev -OutputDir $outDir -Files $c.files -Receipt $c.receipt
            return 0
        }
        $r = Complete-VsatRun -Evidence $ev -ProfileName $profileName -OutputDir $outDir -BaselineEvidence $baseline -Redact:$A.Redact -AuditPack:([bool]$A.AuditPack) -A $A
        if ($null -ne $r.stop) { return $r.stop }
        Write-VsatSummary -Results $r.results -OutputDir $outDir -Files $r.files -Receipt $r.receipt
        return $r.results.status.exitCode
    }

    if ($A.Cli) {
        $otherPlatforms = @($A.HyperVServer) + @($A.HyperVEvidence) + @($A.KvmServer) + @($A.KvmEvidence) | Where-Object { $_ }
        $interactive = [Environment]::UserInteractive -and -not [Console]::IsInputRedirected -and -not $otherPlatforms.Count
        if ($A.Guided) {
            if ($otherPlatforms.Count) { $m = '-Guided supports vCenter and NSX targets. Use -Cli for Hyper-V and KVM.'; Add-VsatProblem -Phase arguments -Id arguments -Message $m; Write-Host $m -ForegroundColor Red; return 3 }
            # Addresses and certificate approval come before any credential prompt.
            $guided = Invoke-VsatGuidedPins -A $A -Scope $scope -Interactive:$interactive
            if ($null -ne $guided) { return $guided }
            if ($A.NsxDeclaredAbsent) { if (-not $scope) { $scope = [ordered]@{} }; $scope.nsxDeclaredAbsent = $true }
            $interactive = $false
        }
        $t = Get-VsatCliTargets -Servers $A.Server -NsxServers $A.NsxServer -Scope $scope -Credential $A.Credential -NsxCred $A.NsxCredential -Interactive:$interactive
        if ($t.declaredAbsent) { if (-not $scope) { $scope = [ordered]@{} }; $scope.nsxDeclaredAbsent = $true }
        # Start after every prompt: a live line would overwrite Read-Host text.
        if ((Start-VsatProgressRenderer) -eq 'live') { $ProgressPreference = 'SilentlyContinue' }
        $ev = New-VsatEvidence -Mode live -Scope $scope
        Set-VsatEngagementWindow -Evidence $ev -Engagement $engagement
        $cancelHandler = $null
        $ctrlCWas = $null
        try {
            # Ctrl+C must interrupt the run. With no console input handle (redirected stdin, ISE,
            # remote session, launcher) .NET throws "The handle is invalid"; collection still runs.
            try { $ctrlCWas = [Console]::TreatControlCAsInput; [Console]::TreatControlCAsInput = $false }
            catch { $ctrlCWas = $null; Write-VsatLog -Level debug -Source 'console' -Message "Console Ctrl+C mode left unchanged: $($_.Exception.Message)" }
            Invoke-VsatLiveCollection -Evidence $ev -Targets $t.targets -PostSteps (Get-VsatPostStepCount -CollectOnly:([bool]$A.CollectOnly) -Baseline:([bool]$baseline))
            Invoke-VsatPlatformCollection -Evidence $ev -A $A
        }
        catch {
            $abort = "Collection aborted: $($_.Exception.Message)"
            Write-VsatLog -Level error -Message $abort
            # Endpoints are only registered while connecting, so name the targets that were never reached
            # and the cause; otherwise the summary says "No endpoints were supplied".
            foreach ($tg in $t.targets) {
                $ep = Add-VsatEndpoint -Evidence $ev -Type $tg.type -Address $tg.address
                if ($ep.status -eq 'not-attempted') { $ep.status = 'failed'; $ep.errors.Add((Protect-VsatText $abort)) }
            }
        }
        finally { if ($ctrlCWas) { try { [Console]::TreatControlCAsInput = $true } catch { } } }
        $stop = Invoke-VsatModeHook -A $A -Hook beforeAnalysis -HookArgs @(, $ev)
        if ($null -ne $stop) { return $stop }
        if ($A.CollectOnly) {
            $c = Write-VsatCollectOnly -Evidence $ev -OutputDir $outDir
            $stop = Invoke-VsatModeHook -A $A -Hook afterPackage -HookArgs @($outDir, $null)
            if ($null -ne $stop) { return $stop }
            Write-VsatCollectSummary -Evidence $ev -OutputDir $outDir -Files $c.files -Receipt $c.receipt
            return (Get-VsatCollectOnlyExitCode -Evidence $ev)
        }
        $r = Complete-VsatRun -Evidence $ev -ProfileName $profileName -OutputDir $outDir -BaselineEvidence $baseline -Redact:$A.Redact -AuditPack:([bool]$A.AuditPack) -A $A
        if ($null -ne $r.stop) { return $r.stop }
        Write-VsatSummary -Results $r.results -OutputDir $outDir -Files $r.files -Receipt $r.receipt
        return $r.results.status.exitCode
    }

    return (Invoke-VsatUi -A $A -Scope $scope -OutputDir $outDir -ProfileName $profileName -Baseline $baseline)
}

function Get-VsatCollectOnlyExitCode {
    # 0 when the package holds evidence from at least one endpoint, 3 when nothing was collected.
    param([Parameter(Mandatory)]$Evidence)
    if ($Evidence.run.mode -ne 'live') { return 0 }
    if ($Evidence.run.status -eq 'canceled') { return 4 }
    if (@($Evidence.scope.endpoints | Where-Object { $_.status -in @('collected', 'partial') }).Count) { return 0 }
    return 3
}

function Invoke-VsatGuidedPins {
    # -Guided: ask for missing addresses (writes them back into $A), show each certificate, and pin
    # the untrusted ones only after the operator types YES. Returns $null to continue the run,
    # 3 when certificates cannot be checked, or 4 when the operator stops.
    param([Parameter(Mandatory)][hashtable]$A, $Scope, [switch]$Interactive)
    if (-not $Interactive) { $m = '-Guided needs an interactive console. Run it in a PowerShell window, or use -Cli with -TrustedThumbprint.'; Add-VsatProblem -Phase arguments -Id arguments -Message $m; Write-Host $m -ForegroundColor Red; return 3 }
    $inScope = { param([string[]]$Types) @(Get-VsatProp $Scope 'endpoints' @() | Where-Object { $_.type -in $Types } | ForEach-Object { $_.address }) }
    if (-not @(@($A.Server) + (& $inScope 'vcenter', 'esxi') | Where-Object { $_ }).Count) {
        $in = Read-Host 'vCenter or ESXi address (host, IP, host:port or https://host)'
        if ($in) { $A.Server = @($in.Trim()) }
    }
    if (-not @(@($A.NsxServer) + (& $inScope 'nsx') | Where-Object { $_ }).Count -and -not $A.NsxDeclaredAbsent -and -not (Get-VsatProp $Scope 'nsxDeclaredAbsent' $false)) {
        Write-Host 'NSX is a mandatory audit domain.' -ForegroundColor Cyan
        $in = Read-Host "NSX Manager address (Enter = unknown, 'none' = NSX is not deployed in this scope)"
        if ($in -eq 'none') { $A.NsxDeclaredAbsent = $true }
        elseif ($in) { $A.NsxServer = @($in.Trim()) }
    }
    $addresses = @(@($A.Server) + @($A.NsxServer) + (& $inScope 'vcenter', 'esxi', 'nsx') -split ',' | Where-Object { $_.Trim() } | ForEach-Object { ConvertTo-VsatEndpointAddress $_ } | Select-Object -Unique)
    $approve = @()
    foreach ($e in $addresses) {
        try { $c = Get-VsatCertificateInfo -HostName $e }
        catch {
            Write-VsatLog -Level debug -Source 'guided' -Message "Cannot check the TLS certificate on $e" -ErrorRecord $_ -Target $e -Phase guided-probe
            Write-Host ("Cannot reach {0}: {1}" -f $e, (Protect-VsatText $_.Exception.Message)) -ForegroundColor Red; return 3
        }
        if (-not $c) {
            Add-VsatProblem -Phase guided-probe -Id tls-helper -Target $e -Message $(if ($script:VsatTlsError) { $script:VsatTlsError } else { 'TLS helper unavailable.' })
            Write-Host 'Cannot check certificate fingerprints on this machine (TLS helper unavailable). Run .\vsat.ps1 -Doctor, or pass -TrustedThumbprint yourself.' -ForegroundColor Red; return 3
        }
        if ($c.trusted) { Write-Host ("{0}: certificate trusted by this machine ({1}, expires {2})" -f $e, (Protect-VsatText $c.subject), $c.notAfter) -ForegroundColor Green; continue }
        Write-Host ("{0}: certificate NOT trusted by this machine ({1})" -f $e, (Protect-VsatText $c.policyErrors)) -ForegroundColor Yellow
        Write-Host ("  Subject: {0}" -f (Protect-VsatText $c.subject))
        Write-Host ("  Issuer:  {0}" -f (Protect-VsatText $c.issuer))
        Write-Host ("  Expires: {0}" -f $c.notAfter)
        # Colon-separated upper-case hex is how browsers show the fingerprint.
        Write-Host ("  SHA-256: {0}" -f ($c.sha256.ToUpperInvariant() -replace '(..)(?!$)', '$1:'))
        $approve += "$e=$($c.sha256)"
    }
    if (-not $approve.Count) { return $null }
    Write-Host 'Open each address above in a browser, view its certificate and compare the SHA-256 fingerprint.'
    if ("$(Read-Host 'Type YES if these fingerprints match what the vCenter/NSX web UI shows')".Trim() -cne 'YES') {
        Write-VsatLog -Level warn -Source 'guided' -Message 'Certificate fingerprints not confirmed; stopped before collection'
        Write-Host 'Stopped. Nothing was collected.' -ForegroundColor Yellow
        return 4
    }
    Register-VsatPins $approve
    Write-VsatLog -Source 'guided' -Message "Operator confirmed and pinned: $($approve -join ', ')"
    return $null
}

function ConvertTo-VsatUiDiagnosis {
    # Problems -> the blocks the browser shows: { id; title; why; steps; markers }, or $null for none.
    param([object[]]$Problems = @(), [hashtable]$A = @{})
    if (-not @($Problems | Where-Object { $_ }).Count) { return $null }
    # Leading comma: one block must still serialize as a JSON array.
    return , @(Get-VsatDiagnosis -Problems $Problems -A $A | ForEach-Object { [ordered]@{ id = $_.id; title = $_.title; why = $_.why; steps = @($_.steps); markers = @($_.markers) } })
}

function Invoke-VsatUiAddEndpoint {
    # Browser add-endpoint command: sign in once and keep the target, or show why it failed and how to fix it.
    param([Parameter(Mandatory)][hashtable]$State, [Parameter(Mandatory)]$Targets, [Parameter(Mandatory)][hashtable]$Cmd)
    $addr = $Cmd.address
    $existing = @($State.endpoints | Where-Object { $_.address -eq $addr -and $_.type -eq $Cmd.endpointType })
    # The old target goes with its row: a run must not use a sign-in the page no longer shows.
    foreach ($x in $existing) { $State.endpoints.Remove($x); $Targets.Remove($x.id) }
    $entry = @{ id = ('ep-' + [guid]::NewGuid().ToString('N').Substring(0, 8)); type = $Cmd.endpointType; address = $addr; authenticated = $false; status = 'connecting'; error = $null; diagnosis = $null }
    [void]$State.endpoints.Add($entry)
    $target = @{ type = $Cmd.endpointType; address = $addr; credential = $Cmd.credential; thumbprint = $Cmd.thumbprint; skipCertificateCheck = [bool]$Cmd.skipCertificateCheck }
    if ($State.mode -eq 'demo') {
        $entry.authenticated = $true; $entry.status = 'demo (not contacted)'
        $Targets[$entry.id] = $target
        return
    }
    $n = $script:VsatProblems.Count
    $ep = Connect-VsatTarget -Evidence (New-VsatEvidence -Mode live) -Target $target
    if ($ep.status -eq 'failed') {
        $entry.error = $ep.errors[0]
        $entry.diagnosis = ConvertTo-VsatUiDiagnosis -Problems @($script:VsatProblems | Select-Object -Skip $n)
        $entry.status = 'failed'
        # The password was sent without a certificate check: the next run's evidence must say so. No credential is kept.
        if ($ep.certificateCheck -eq 'off') { $State.failedUnchecked["$($Cmd.endpointType)|$addr"] = $ep }
    }
    else {
        $State.failedUnchecked.Remove("$($Cmd.endpointType)|$addr")
        $entry.authenticated = $true; $entry.status = 'authenticated'
        $Targets[$entry.id] = $target
    }
}

function Invoke-VsatUi {
    param([hashtable]$A, $Scope, [string]$OutputDir, [string]$ProfileName, $Baseline)
    $script:VsatUiMode = $true
    $state = [hashtable]::Synchronized(@{})
    $state.version = $script:VsatVersion
    $state.mode = $(if ($A.Demo) { 'demo' } else { 'live' })
    $state.profile = $ProfileName
    $state.collectOnly = [bool]$A.CollectOnly
    $state.skipCertificateCheckAll = [bool]$A.SkipCertificateCheck
    $state.phase = 'setup'
    $state.token = New-VsatToken
    $state.cookieToken = New-VsatToken
    $state.queue = New-Object 'System.Collections.Concurrent.ConcurrentQueue[object]'
    $state.shutdown = $false
    $state.endpoints = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))
    $state.nsx = @{ discovery = @{ status = 'unknown'; evidence = @(); managersDiscovered = @() }; declaredAbsent = [bool](Get-VsatProp $Scope 'nsxDeclaredAbsent' $false); coverageHint = 'Add an NSX Manager or declare that NSX is not deployed.' }
    $state.result = $null
    $state.diagnosis = $null
    # "type|address" -> endpoint record of a failed sign-in with certificate checking off (main loop only).
    $state.failedUnchecked = [ordered]@{}
    # Shown next to the fix steps: they point at collection.log in this folder.
    $state.outputDir = $OutputDir
    $state.reportHtml = $null
    $state.progress = [hashtable]::Synchronized(@{})
    Initialize-VsatProgress -Shared $state.progress
    $state.doctor = @{ checks = @(Invoke-VsatDoctor -OutputDir $OutputDir -OfflineOnly:$A.Demo) }
    $css = Get-VsatEmbeddedText 'assets/ui/app.css'; $js = Get-VsatEmbeddedText 'assets/ui/app.js'
    $state.appHtml = New-VsatHtmlDocument -Template (Get-VsatEmbeddedText 'assets/ui/app.html') -Css $css -Js $js -Title 'VSAT' -ExtraCsp "; connect-src 'self'"
    $state.appCsp = "default-src 'none'; script-src 'sha256-$(Get-VsatSha256Base64 $js)'; style-src 'sha256-$(Get-VsatSha256Base64 $css)'; img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    $rcss = Get-VsatEmbeddedText 'assets/report/report.css'; $rjs = Get-VsatEmbeddedText 'assets/report/report.js'
    $state.reportCsp = "default-src 'none'; script-src 'sha256-$(Get-VsatSha256Base64 $rjs)'; style-src 'sha256-$(Get-VsatSha256Base64 $rcss)'; img-src data: blob:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    $targets = [ordered]@{}
    foreach ($s in @(@($A.Server) -split ',')) { if ($s.Trim()) { [void]$state.endpoints.Add(@{ id = "pending-$($state.endpoints.Count)"; type = 'vcenter'; address = (ConvertTo-VsatEndpointAddress $s); authenticated = $false; status = 'needs credentials'; error = $null }) } }
    foreach ($s in @(@($A.NsxServer) -split ',')) { if ($s.Trim()) { [void]$state.endpoints.Add(@{ id = "pending-$($state.endpoints.Count)"; type = 'nsx'; address = (ConvertTo-VsatEndpointAddress $s); authenticated = $false; status = 'needs credentials'; error = $null }) } }
    $server = Start-VsatServer -State $state -Port $A.Port
    $url = "http://127.0.0.1:$($state.port)/#token=$($state.token)"
    Write-Host ''
    Write-Host 'VSAT is running locally. Open this private link (do not share it):' -ForegroundColor Cyan
    Write-Host "  $url"
    Write-Host 'Press Ctrl+C or use Finish in the browser to stop.'
    Write-Host ''
    if (-not $A.NoBrowser) { Open-VsatBrowser $url }
    $evidenceScope = $Scope
    $lastEvidence = $null; $exit = 2
    $engagement = if ($A.EngagementStart) { Resolve-VsatEngagementStart -Value $A.EngagementStart -RunStartUtc (Get-VsatUtcNow) } else { $null }
    try {
        while (-not $state.shutdown) {
            $cmd = $null
            if (-not $state.queue.TryDequeue([ref]$cmd)) { Start-Sleep -Milliseconds 150; continue }
            switch ($cmd.type) {
                'add-endpoint' { Invoke-VsatUiAddEndpoint -State $state -Targets $targets -Cmd $cmd }
                'remove-endpoint' {
                    $x = @($state.endpoints | Where-Object { $_.id -eq $cmd.id })
                    foreach ($e in $x) { $state.endpoints.Remove($e); $state.failedUnchecked.Remove("$($e.type)|$($e.address)"); if ($targets.Contains($e.id)) { $targets.Remove($e.id) } }
                    Disconnect-VsatAll
                }
                'nsx' { $state.nsx.declaredAbsent = [bool]$cmd.declaredAbsent }
                'discover' {
                    $state.phase = 'discovering'
                    try {
                        if ($state.mode -eq 'demo') { $dev = Get-VsatDemoEvidence; $state.nsx.discovery = Update-VsatNsxDiscovery -Evidence $dev }
                        else {
                            $dev = New-VsatEvidence -Mode live
                            foreach ($t in @($targets.Values | Where-Object { $_.type -eq 'vcenter' -or $_.type -eq 'esxi' })) {
                                $ep = Connect-VsatTarget -Evidence $dev -Target $t
                                $s = $script:VsatSessions["$($t.type)|$($t.address)"]
                                if ($s -and $s.connected) {
                                    $about = $s.session.ExtensionData.Content.About
                                    if ($about.ApiType -eq 'VirtualCenter') {
                                        $root = Add-VsatAsset -Evidence $dev -Id "$($ep.id):root" -Type vcenter -Name $t.address -Endpoint $ep.id
                                        Invoke-VsatFact $root 'extensions' { $em = Get-View -Server $s.session -Id $s.session.ExtensionData.Content.ExtensionManager -Property ExtensionList; @($em.ExtensionList | ForEach-Object { [ordered]@{ key = $_.Key; version = $_.Version; urls = @($_.Server | ForEach-Object { $_.Url }) } }) }
                                    }
                                }
                            }
                            $state.nsx.discovery = Update-VsatNsxDiscovery -Evidence $dev
                        }
                    }
                    catch { Write-VsatLog -Level warn -Source 'discovery' -Message "Discovery failed: $($_.Exception.Message)" -ErrorRecord $_ -Phase discover }
                    $state.nsx.coverageHint = switch ($state.nsx.discovery.status) { 'detected' { 'NSX detected: add every NSX Manager, otherwise the report will be INCOMPLETE: NSX NOT ASSESSED.' } 'not-detected' { 'No NSX found in vCenter. You may declare NSX not deployed; the report records the evidence.' } default { 'NSX presence could not be determined; add an NSX Manager or the report will show NSX coverage UNKNOWN/REVIEW.' } }
                    $state.phase = 'ready'
                }
                'run' {
                    Clear-VsatRunTiming
                    # Each run starts clean: endpoint failures already show on their rows. The marker
                    # sequence carries on, so two runs never share a VSAT-ERR code in one collection.log.
                    $seq = $script:VsatMarkerSeq; Reset-VsatProblems; $script:VsatMarkerSeq = $seq
                    $script:VsatDiagnosisShown = $false; $state.diagnosis = $null
                    $state.phase = 'running'
                    $state.progress.cancel = $false
                    $state.profile = $cmd.profile
                    try {
                        $sc = if ($evidenceScope) { $evidenceScope } else { [ordered]@{} }
                        $sc.nsxDeclaredAbsent = [bool]$state.nsx.declaredAbsent
                        if ($state.mode -eq 'demo') {
                            $ev = Get-VsatDemoEvidence
                            $ev.scope.nsxDeclaredAbsent = $sc.nsxDeclaredAbsent
                            Set-VsatEngagementWindow -Evidence $ev -Engagement $engagement
                            $state.progress.step = 0
                            $state.progress.totalSteps = 3 + (Get-VsatPostStepCount -CollectOnly:([bool]$state.collectOnly) -Baseline:([bool]$Baseline))
                            foreach ($i in 1..3) { Update-VsatProgress -Phase 'collecting' -Message "Loading synthetic lab ($i/3)" -Step; Start-Sleep -Milliseconds 300 }
                        }
                        else {
                            $ev = New-VsatEvidence -Mode live -Scope $sc
                            Set-VsatEngagementWindow -Evidence $ev -Engagement $engagement
                            foreach ($f in @($state.failedUnchecked.Values)) {
                                $ep = Add-VsatEndpoint -Evidence $ev -Type $f.type -Address $f.address
                                foreach ($k in 'status', 'certificateCheck', 'certificateSha256') { $ep[$k] = $f[$k] }
                                $ep.errors.AddRange($f.errors)
                            }
                            Invoke-VsatLiveCollection -Evidence $ev -Targets @($targets.Values) -PostSteps (Get-VsatPostStepCount -CollectOnly:([bool]$state.collectOnly) -Baseline:([bool]$Baseline))
                        }
                        if ($state.collectOnly) {
                            # Collect-only: the browser shows the receipt, never findings or the report.
                            $c = Write-VsatCollectOnly -Evidence $ev -OutputDir $OutputDir
                            $state.result = @{ collectOnly = $true; receipt = $c.receipt; outputDir = $OutputDir; runId = [string]$ev.run.id; files = @($c.files) }
                            $exit = Get-VsatCollectOnlyExitCode -Evidence $ev
                            $ph = $(if ($ev.run.status -eq 'canceled') { 'canceled' } else { 'done' })
                            # The diagnosis is set before the phase: the page stops polling once the run is over.
                            if ($ph -ne 'canceled') { $state.diagnosis = ConvertTo-VsatUiDiagnosis -Problems @($script:VsatProblems) -A $A }
                            $state.phase = $ph
                            Write-VsatCollectSummary -Evidence $ev -OutputDir $OutputDir -Files $c.files -Receipt $c.receipt
                            break
                        }
                        $r = Complete-VsatRun -Evidence $ev -ProfileName $cmd.profile -OutputDir $OutputDir -BaselineEvidence $Baseline -Redact:$A.Redact -AuditPack:([bool]$A.AuditPack)
                        $state.reportHtml = [System.IO.File]::ReadAllText((Join-Path $OutputDir 'report.html'))
                        $state.result = @{ status = $r.results.status; summary = $r.results.summary; outputDir = $OutputDir; runId = [string]$r.results.run.id; reportUrl = '/report'; files = @($r.files); receipt = $r.receipt; blastRadius = $r.results.analysis.blastRadius; workPackageCatalog = @($r.results.analysis.workPackageCatalog); workPackages = @($r.results.analysis.workPackages | ForEach-Object { [ordered]@{ id = $_.id; title = $_.title } }); ransomware = (Get-VsatRansomwareSummary $r.results.analysis.ransomware) }
                        $ph = $(if ($r.results.status.overall -eq 'canceled') { 'canceled' } else { 'done' })
                        if ($ph -ne 'canceled') { $state.diagnosis = ConvertTo-VsatUiDiagnosis -Problems @($script:VsatProblems) -A $A }
                        $state.phase = $ph
                        $exit = $r.results.status.exitCode
                        Write-VsatSummary -Results $r.results -OutputDir $OutputDir -Files $r.files -Receipt $r.receipt
                    }
                    catch {
                        Write-VsatLog -Level error -Message "Assessment failed: $($_.Exception.Message)" -ErrorRecord $_ -Phase run
                        $state.diagnosis = ConvertTo-VsatUiDiagnosis -Problems @($script:VsatProblems) -A $A
                        $state.phase = 'failed'; $exit = 3
                        Show-VsatDiagnosis -A $A -ExitCode 3
                    }
                }
                'server-error' { Write-VsatLog -Level warn -Source 'ui' -Message (Protect-VsatDetailText "Request $($cmd.path) failed: $($cmd.error)") }
                'shutdown' { $state.shutdown = $true }
            }
        }
    }
    finally {
        # Each run's diagnosis was already shown on the page, the console and in troubleshooting.txt;
        # the session end (Finish or Ctrl+C) must not print it again.
        $script:VsatDiagnosisShown = $true
        $state.shutdown = $true
        Disconnect-VsatAll
        Stop-VsatServer $server
        foreach ($k in @($targets.Keys)) { $targets[$k].credential = $null }
    }
    return $exit
}

#endregion Orchestration
