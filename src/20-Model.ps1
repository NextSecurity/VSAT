#region Model

$script:VsatSchemaVersion = '3.1'

# v3 extension seams. Modules register here at load time (this file loads before them); the
# pipeline, Write-VsatOutputs, Write-VsatSummary and Invoke-VsatMainBody call what is registered.
# Analyzers: @{ name; order; run = { param($Evidence, $Results, $Eval, $Graph, $Blast) } }
$script:VsatAnalyzers = [System.Collections.Generic.List[object]]::new()
# Output files: @{ name = 'file.json'; order; write = { param($Evidence, $Results) <string> } }
$script:VsatOutputWriters = [System.Collections.Generic.List[object]]::new()
# Summary lines printed before the receipt line: { param($Results) }
$script:VsatSummaryLines = [System.Collections.Generic.List[object]]::new()
# CLI modes, keyed by parameter name: @{ validate = { param($A) }; beforeReplay = { param($A, $OutputDir) }?;
# beforeAnalysis = { param($A, $Evidence) }?; afterPackage = { param($A, $OutputDir, $Results) }? }
# A hook stops the run only by returning @{ exitCode = <int> }; other output is discarded.
# Summary lines print with Write-Host; their output is discarded too.
$script:VsatModeHandlers = @{}

function New-VsatEvidence {
    param([ValidateSet('live', 'fixture', 'replay', 'demo')][string]$Mode = 'live', $Scope)
    $ev = [ordered]@{
        schemaVersion = $script:VsatSchemaVersion
        tool          = [ordered]@{ name = 'VSAT'; version = $script:VsatVersion }
        run           = [ordered]@{ id = [guid]::NewGuid().ToString(); startedUtc = (Get-VsatUtcNow); endedUtc = $null; mode = $Mode; status = 'partial' }
        scope         = (New-VsatScope $Scope)
        assets        = [System.Collections.Generic.List[object]]::new()
        relationships = [System.Collections.Generic.List[object]]::new()
        collection    = [ordered]@{ collectors = [System.Collections.Generic.List[object]]::new(); log = @() }
        nsx           = [ordered]@{ discovery = [ordered]@{ status = 'unknown'; evidence = @(); managersDiscovered = @() } }
    }
    $script:VsatAssetIndex = @{}
    return $ev
}

# The 2.3 Blast Radius scope keys (controller ruling P51) that get light type validation.
# Kept as one script-scope list so New-VsatScope and the -Replay scope merge (99-Main.ps1)
# agree on exactly which keys are validated. Later array-shaped keys join the same list
# (2.5 Ransomware readiness: backupSystems).
$script:VsatNewScopeArrayKeys = @('entryPoints', 'credentialStores', 'identityGroups', 'identityDomains', 'aiWorkloads', 'signoffs', 'backupSystems')

function Read-VsatScopeArrayKey {
    # Reads one array-shaped scope key and reports whether it was present, so a caller can tell
    # "operator explicitly set an empty array" (present=true, value=@()) apart from "key absent,
    # keep the current/default value" (present=false). Deliberately does NOT use Get-VsatProp:
    # that helper returns through a function `return`, and PowerShell's pipeline collapses an
    # array it doesn't enumerate to more than one object down to that one object - a single-
    # element array unwraps to its bare element, and a zero-element (empty) array unwraps to
    # $null, indistinguishable from "absent". Direct indexing avoids both.
    # On a bad shape (string or a single dictionary, i.e. not wrapped in an array), warns and
    # reports not-present so the caller keeps its current/default value.
    param([Parameter(Mandatory)]$Scope, [Parameter(Mandatory)][string]$Key)
    $absent = [ordered]@{ present = $false; value = $null }
    if ($null -eq $Scope) { return $absent }
    $has = $false; $v = $null
    if ($Scope -is [System.Collections.IDictionary]) {
        if ($Scope.Contains($Key)) { $v = $Scope[$Key]; $has = $true }
    }
    else {
        $p = $Scope.PSObject.Properties[$Key]
        if ($p) { $v = $p.Value; $has = $true }
    }
    if (-not $has -or $null -eq $v) { return $absent }
    if ($v -is [string] -or $v -is [System.Collections.IDictionary]) {
        Write-VsatLog -Level warn -Source 'scope' -Message "Scope key '$Key' must be an array; ignoring and using the default"
        return $absent
    }
    return [ordered]@{ present = $true; value = @($v) }
}

function New-VsatScope {
    param($Scope)
    $s = [ordered]@{
        endpoints                   = @()
        exclusions                  = @()
        nativeVlans                 = @()
        authorizedNetflowCollectors = @()
        authorizedSyslogTargets     = @()
        criticalAssets              = @()
        zones                       = @()
        exceptions                  = @()
        nsxDeclaredAbsent           = $false
        # 2.3 Blast Radius scope keys (controller ruling P51): array-shaped, safe defaults.
        entryPoints                 = @()
        credentialStores            = @()
        identityGroups              = @()
        identityDomains             = @()
        aiWorkloads                 = @()
        signoffs                    = @()
        # 2.5 Ransomware readiness: [{ match }] assets that hold the backups.
        backupSystems               = @()
    }
    # Pre-existing keys (including `exceptions`, which may now also carry optional
    # `approver`/`compensatingControl`/`ticket` fields per element) keep their original,
    # unvalidated pass-through so already-deployed scope files behave exactly as before.
    if ($Scope) {
        foreach ($k in @($s.Keys)) {
            if ($script:VsatNewScopeArrayKeys -contains $k) {
                $r = Read-VsatScopeArrayKey -Scope $Scope -Key $k
                if ($r.present) { $s[$k] = $r.value }
            }
            else {
                $v = Get-VsatProp $Scope $k
                if ($null -ne $v) { $s[$k] = $v }
            }
        }
    }
    # v3: who owns ATT&CK coverage gaps (D10); absent means the default 'assessment operator'.
    $g = if ($Scope) { ([string](Get-VsatProp $Scope 'gapOwner' '')).Trim() } else { '' }
    if ($g) { $s.gapOwner = $g.Substring(0, [Math]::Min(200, $g.Length)) }
    $s.endpoints = New-VsatList $s.endpoints
    return $s
}

function Merge-VsatScopeOverrides {
    # Re-applies -ScopeFile overrides onto evidence that already has a scope (used by -Replay,
    # where the evidence's own scope was captured at the original run and the operator may have
    # since updated scope.json). Pre-existing keys keep their original, unvalidated assignment
    # for backward compatibility; the 2.3 Blast Radius keys (controller ruling P51) go through
    # Read-VsatScopeArrayKey so a bad shape warns instead of being silently applied, and so an
    # explicit empty-array override (e.g. `"identityDomains": []`) is honoured rather than
    # ignored as if the key were absent.
    param([Parameter(Mandatory)]$Scope, [Parameter(Mandatory)][System.Collections.IDictionary]$EvidenceScope)
    if (-not $Scope) { return }
    foreach ($k in @('exclusions', 'nativeVlans', 'authorizedNetflowCollectors', 'authorizedSyslogTargets', 'criticalAssets', 'zones', 'exceptions', 'gapOwner')) {
        $v = Get-VsatProp $Scope $k
        if ($null -ne $v) { $EvidenceScope[$k] = $v }
    }
    foreach ($k in $script:VsatNewScopeArrayKeys) {
        $r = Read-VsatScopeArrayKey -Scope $Scope -Key $k
        if ($r.present) { $EvidenceScope[$k] = $r.value }
    }
}

function Add-VsatEndpoint {
    param([Parameter(Mandatory)]$Evidence, [Parameter(Mandatory)][ValidateSet('vcenter', 'esxi', 'nsx', 'hyperv', 'kvm')][string]$Type, [Parameter(Mandatory)][string]$Address)
    $existing = $Evidence.scope.endpoints | Where-Object { $_.address -eq $Address -and $_.type -eq $Type } | Select-Object -First 1
    if ($existing) { return $existing }
    $prefix = switch ($Type) { 'nsx' { 'ep-nsx' } 'hyperv' { 'ep-hv' } 'kvm' { 'ep-kvm' } default { 'ep-vc' } }
    $n = @($Evidence.scope.endpoints | Where-Object { $_.id -like "$prefix*" }).Count + 1
    $ep = [ordered]@{ id = ('{0}{1:d2}' -f $prefix, $n); type = $Type; address = $Address; status = 'not-attempted'; product = $null; version = $null; build = $null; instanceUuid = $null; apiVersion = $null; certificateCheck = $null; certificateSha256 = $null; errors = [System.Collections.Generic.List[string]]::new() }
    $Evidence.scope.endpoints.Add($ep)
    return $ep
}

function Add-VsatAsset {
    param(
        [Parameter(Mandatory)]$Evidence,
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)][string]$Type,
        [AllowNull()][string]$Name,
        [Parameter(Mandatory)][string]$Endpoint,
        [string]$Version, [string]$Build, [string]$Site,
        [string[]]$Tags = @(),
        [System.Collections.IDictionary]$Props
    )
    if ($script:VsatAssetIndex.ContainsKey($Id)) { return $script:VsatAssetIndex[$Id] }
    $a = [ordered]@{
        id = $Id; type = $Type; name = $(if ($Name) { $Name } else { $Id }); endpoint = $Endpoint
        version = $Version; build = $Build; site = $Site; zone = $null; tags = @($Tags)
        criticality = $null; criticalitySource = $null; observedUtc = (Get-VsatUtcNow)
        props = $(if ($Props) { $Props } else { [ordered]@{} })
        facts = [ordered]@{}
    }
    $Evidence.assets.Add($a)
    $script:VsatAssetIndex[$Id] = $a
    return $a
}

function Get-VsatAsset {
    param([Parameter(Mandatory)][string]$Id)
    if ($script:VsatAssetIndex -and $script:VsatAssetIndex.ContainsKey($Id)) { return $script:VsatAssetIndex[$Id] }
    return $null
}

function Set-VsatFact {
    param(
        [Parameter(Mandatory)]$Asset,
        [Parameter(Mandatory)][string]$Name,
        [ValidateSet('ok', 'absent', 'denied', 'error', 'unsupported')][string]$Status = 'ok',
        [AllowNull()]$Value,
        [string]$ErrorMessage,
        [System.Management.Automation.ErrorRecord]$ErrorRecord
    )
    $f = [ordered]@{ status = $Status; value = $Value }
    if ($ErrorMessage) { $f.error = (Protect-VsatText $ErrorMessage) }
    $Asset.facts[$Name] = $f
    if ($Status -notin 'denied', 'error') { return }
    # One debug line per failed read (collection.log only), capped; Add-VsatReadProblems counts them all from evidence.
    # No -ErrorRecord to Write-VsatLog: that would add a problem and a detail block per read.
    try {
        $script:VsatFactLogCount++
        if ($script:VsatFactLogCount -gt 201) { return }
        if ($script:VsatFactLogCount -eq 201) { Write-VsatLog -Level debug -Source 'read' -Message 'Further failed reads are counted, not listed. The diagnosis at the end gives the totals.'; return }
        $op = $null
        if ($ErrorRecord) {
            for ($e = $ErrorRecord.Exception; $e -and -not $op; $e = $e.InnerException) { if ($e.Data['vsat.operation']) { $op = [string]$e.Data['vsat.operation'] } }
            if (-not $op -and $ErrorRecord.InvocationInfo -and $ErrorRecord.InvocationInfo.MyCommand) { $op = [string]$ErrorRecord.InvocationInfo.MyCommand.Name }
        }
        $op = if ($op) { "${op}: " } else { '' }
        $msg = (([string]$ErrorMessage) -split '\r?\n')[0]
        Write-VsatLog -Level debug -Source 'read' -Message (Protect-VsatDetailText ("Read $Name on $($Asset.id) ${Status}: $op$msg").TrimEnd(' ', ':'))
    }
    catch { }
}

function Invoke-VsatFact {
    # Runs a collection scriptblock and records its value or a classified failure as a fact.
    # Parameter names are deliberately unusual: script blocks run in this function's scope
    # (dynamic scoping), so common names like $Asset or $Name would shadow the caller's.
    param([Parameter(Mandatory)][Alias('Asset')]$VsatFactAsset, [Parameter(Mandatory)][Alias('Name')][string]$VsatFactName, [Parameter(Mandatory)][Alias('Script')][scriptblock]$VsatFactScript)
    try {
        $vsatFactValue = & $VsatFactScript
        if ($null -eq $vsatFactValue) { Set-VsatFact -Asset $VsatFactAsset -Name $VsatFactName -Status absent -Value $null }
        else { Set-VsatFact -Asset $VsatFactAsset -Name $VsatFactName -Status ok -Value $vsatFactValue }
    }
    catch {
        Set-VsatFact -Asset $VsatFactAsset -Name $VsatFactName -Status (Get-VsatErrorClass $_) -Value $null -ErrorMessage $_.Exception.Message -ErrorRecord $_
    }
}

function Get-VsatErrorClass {
    param($ErrorRecord)
    $msg = [string]$ErrorRecord.Exception.Message
    $type = $ErrorRecord.Exception.GetType().Name
    if ($msg -match '(?i)NoPermission|permission to perform|not authori[sz]ed|access denied|forbidden|\b403\b|\b401\b' -or $type -match 'NoPermission|ViSecurity') { return 'denied' }
    if ($msg -match "(?i)not supported|NotSupported|not implemented|\b404\b|no such (method|property)|method not found|specified path is not correct|Element '[^']+' doesn't exist|InvalidProperty") { return 'unsupported' }
    return 'error'
}

function Add-VsatRelationship {
    param(
        [Parameter(Mandatory)]$Evidence,
        [Parameter(Mandatory)][string]$Source,
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][ValidateSet('contains', 'runs-on', 'connects', 'uplink', 'neighbor', 'member-of', 'enforces', 'applies-to', 'routes', 'depends', 'manages', 'stores', 'feeds-power', 'cools', 'backed-up-by', 'authorized-for', 'observed-flow')][string]$Type,
        [string]$Provenance = 'vsat',
        [ValidateSet('observed', 'inferred')][string]$Confidence = 'observed',
        [System.Collections.IDictionary]$Props
    )
    $r = [ordered]@{ source = $Source; target = $Target; type = $Type; provenance = $Provenance; confidence = $Confidence; props = $(if ($Props) { $Props } else { [ordered]@{} }) }
    $Evidence.relationships.Add($r)
}

function Invoke-VsatCollector {
    # Wraps one collector: timing, object count, classified errors, never aborts the run.
    # Parameter/local names are prefixed because the collector script block runs in this
    # function's scope and must see the caller's $Evidence/$Endpoint objects, not ours.
    param(
        [Parameter(Mandatory)][Alias('Evidence')]$VsatCollEvidence,
        [Parameter(Mandatory)][Alias('Name')][string]$VsatCollName,
        [Parameter(Mandatory)][Alias('Endpoint')][string]$VsatCollEndpoint,
        [Parameter(Mandatory)][Alias('Script')][scriptblock]$VsatCollScript,
        [Alias('Affects')][string[]]$VsatCollAffects = @()
    )
    $vsatCollRec = [ordered]@{ name = $VsatCollName; endpoint = $VsatCollEndpoint; status = 'ok'; startedUtc = (Get-VsatUtcNow); endedUtc = $null; objectCount = 0; error = $null; affects = $VsatCollAffects }
    Update-VsatProgress -Message "Collecting $VsatCollName ($VsatCollEndpoint)" -Step
    if (Test-VsatCancel) {
        $vsatCollRec.status = 'skipped'; $vsatCollRec.error = 'Run canceled'; $vsatCollRec.endedUtc = (Get-VsatUtcNow)
        $VsatCollEvidence.collection.collectors.Add($vsatCollRec)
        Complete-VsatStep -Status skipped
        return
    }
    try {
        # Collector warnings go through the log: a raw warning would land on the live progress line.
        $vsatCollOut = @(& $VsatCollScript 3>&1 | Where-Object {
                if ($_ -isnot [System.Management.Automation.WarningRecord]) { return $true }
                Write-VsatLog -Level warn -Source $VsatCollName -Message $_.Message
            })
        $vsatCollCount = $(if ($vsatCollOut.Count) { $vsatCollOut[-1] })
        if ($vsatCollCount -is [int]) { $vsatCollRec.objectCount = $vsatCollCount }
        elseif ($vsatCollCount -is [System.Collections.IDictionary]) {
            $vsatCollRec.objectCount = [int](Get-VsatProp $vsatCollCount 'count' 0)
            if ($vsatCollCount.Contains('status')) { $vsatCollRec.status = $vsatCollCount.status }
            if ($vsatCollCount.Contains('error')) { $vsatCollRec.error = Protect-VsatText $vsatCollCount.error }
        }
    }
    catch {
        $vsatCollRec.status = Get-VsatErrorClass $_
        $vsatCollRec.error = Protect-VsatText $_.Exception.Message
        $vsatCollMsg = "Collector $VsatCollName on $VsatCollEndpoint failed ($($vsatCollRec.status)): $($vsatCollRec.error)"
        if ($vsatCollRec.status -in @('error', 'denied')) {
            $vsatCollEp = @($VsatCollEvidence.scope.endpoints | Where-Object { $_.id -eq $VsatCollEndpoint })[0]
            Write-VsatLog -Level warn -Source $VsatCollName -Message $vsatCollMsg -ErrorRecord $_ -Target $vsatCollEp.address -TargetType $vsatCollEp.type -Operation "collector $VsatCollName" -Phase collector
        }
        else { Write-VsatLog -Level warn -Source $VsatCollName -Message $vsatCollMsg }
    }
    $vsatCollRec.endedUtc = (Get-VsatUtcNow)
    $VsatCollEvidence.collection.collectors.Add($vsatCollRec)
    Complete-VsatStep -Status $vsatCollRec.status -Count $vsatCollRec.objectCount
}

#endregion Model

#region Progress

$script:VsatProgress = $null

function Initialize-VsatProgress {
    param([hashtable]$Shared)
    if ($Shared) { $script:VsatProgress = $Shared }
    else { $script:VsatProgress = [hashtable]::Synchronized(@{}) }
    $script:VsatProgress.phase = 'setup'
    $script:VsatProgress.message = ''
    $script:VsatProgress.step = 0
    $script:VsatProgress.totalSteps = 0
    $script:VsatProgress.counts = @{}
    $script:VsatProgress.cancel = $false
    if (-not $script:VsatProgress.ContainsKey('log')) { $script:VsatProgress.log = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList)) }
    # Step timing for the console (never persisted). steps: finished step records; current: the open one.
    $script:VsatProgress.steps = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))
    $script:VsatProgress.current = $null
    $script:VsatProgress.stepWatch = $null
    $script:VsatProgress.runWatch = [System.Diagnostics.Stopwatch]::StartNew()
    $script:VsatProgress.item = 0
    $script:VsatProgress.items = 0
    $script:VsatProgress.mode = 'off'
    $script:VsatProgress.ascii = $false
    # Held while a frame or a console line is written, so the renderer never draws mid-line.
    $script:VsatProgress.gate = [System.Threading.SemaphoreSlim]::new(1, 1)
    $script:VsatProgress.renderer = $null
    $script:VsatProgress.rendererStop = $false
}

function Clear-VsatRunTiming {
    # Drops steps recorded before the run (credential prompts, idle time in the browser).
    if (-not $script:VsatProgress) { return }
    $script:VsatProgress.steps.Clear()
    $script:VsatProgress.current = $null
    $script:VsatProgress.stepWatch = $null
    $script:VsatProgress.runWatch = [System.Diagnostics.Stopwatch]::StartNew()
}

function Update-VsatProgress {
    param([string]$Phase, [string]$Message, [switch]$Step, [int]$Item, [int]$Items)
    $P = $script:VsatProgress
    if (-not $P) { return }
    if ($Phase) { $P.phase = $Phase }
    if ($Message) {
        $P.message = (Protect-VsatText $Message)
        if (-not $P.current -or $P.current.label -ne $P.message) {
            Complete-VsatStep
            $P.current = @{ label = $P.message; phase = $P.phase; status = 'ok'; count = $null; ms = 0; item = 0; items = 0 }
            $P.stepWatch = [System.Diagnostics.Stopwatch]::StartNew()
            $P.item = 0; $P.items = 0
        }
    }
    if ($Step) { $P.step = [int]$P.step + 1 }
    if ($PSBoundParameters.ContainsKey('Item')) {
        $P.item = $Item
        if ($P.current) {
            $P.current.item = $Item
            # The ETA clock starts once the first item is done: setup before the loop and the first
            # item's warm-up (about 4 s of an 8 s host step in the vcsim lab) would inflate the rate.
            if ($Item -gt 1 -and -not $P.current.itemWatch) { $P.current.itemWatch = [System.Diagnostics.Stopwatch]::StartNew(); $P.current.itemBase = $Item - 1 }
        }
    }
    if ($PSBoundParameters.ContainsKey('Items')) { $P.items = $Items; if ($P.current) { $P.current.items = $Items } }
}

function Complete-VsatStep {
    param([string]$Status = 'ok', [AllowNull()]$Count = $null)
    $P = $script:VsatProgress
    if (-not $P -or -not $P.current) { return }
    $s = $P.current
    $s.status = $Status
    if ($null -ne $Count) { $s.count = [int]$Count }
    $s.ms = $(if ($P.stepWatch) { $P.stepWatch.ElapsedMilliseconds } else { 0 })
    [void]$P.steps.Add($s)
    $P.current = $null
    $P.stepWatch = $null
    if ($P.mode -ne 'live' -and $P.mode -ne 'plain') { return }
    $tag = $(if ($Status -eq 'ok') { 'ok' } else { $Status.ToUpperInvariant() })
    $objects = $(if ($null -ne $s.count) { "$($s.count) objects" } else { '' })
    # Lines stream before later labels exist, so the column is the fixed cap, not the longest label.
    $text = '   {0,-6} {1,-48} {2,12} {3,7}' -f $tag, (Format-VsatLabel -Label ($s.label -replace '^Collecting ', '') -Width 48), $objects, (Format-VsatDuration -Span ([TimeSpan]::FromMilliseconds($s.ms)))
    $color = switch ($Status) { 'ok' { 'Green' } 'denied' { 'Yellow' } 'error' { 'Yellow' } 'failed' { 'Red' } default { 'Gray' } }
    if (-not $script:VsatQuiet) { Write-VsatConsoleLine -Text $text -Color $color }
}

function Format-VsatLabel {
    param([string]$Label, [int]$Width)
    if ($Label.Length -le $Width) { return $Label }
    return $Label.Substring(0, $Width - 3) + '...'
}

function Write-VsatConsoleLine {
    # Step and log lines are printed here, on the main thread, with Write-Host, so *> and
    # Start-Transcript capture them. The live line is cleared first; the renderer redraws it.
    # The clear goes to [Console]::Out, which those captures never see.
    param([string]$Text, [string]$Color = 'Gray')
    $P = $script:VsatProgress
    if (-not $P -or -not $P.renderer) { Write-Host $Text -ForegroundColor $Color; return }
    $P.gate.Wait()
    try { [Console]::Out.Write("`r" + [char]27 + '[2K'); [Console]::Out.Flush(); Write-Host $Text -ForegroundColor $Color }
    finally { [void]$P.gate.Release() }
}

function Test-VsatCancel {
    return [bool]($script:VsatProgress -and $script:VsatProgress.cancel)
}

function Get-VsatConsoleMode {
    # live: one redrawn line (PowerShell 7+ on a real terminal). plain: one line per finished step,
    # no ESC or CR (redirected, NO_COLOR, TERM=dumb, other hosts, Windows PowerShell 5.1). off: quiet.
    param(
        [bool]$Redirected = [Console]::IsOutputRedirected,
        [string]$HostName = $Host.Name,
        [string]$NoColor = $env:NO_COLOR,
        [string]$Term = $env:TERM,
        [bool]$Quiet = $script:VsatQuiet,
        [bool]$Vt = ($PSVersionTable.PSVersion.Major -ge 7 -and $PSStyle.OutputRendering -ne 'PlainText')
    )
    if ($Quiet) { return 'off' }
    if ($Redirected -or $HostName -ne 'ConsoleHost' -or $NoColor -or $Term -eq 'dumb' -or -not $Vt) { return 'plain' }
    return 'live'
}

function Get-VsatEta {
    # Item: items finished in Elapsed. No guess before 3 items or 1 s: early rates swing wildly.
    param([TimeSpan]$Elapsed, [int]$Item, [int]$Items)
    if ($Items -le 0 -or $Item -le 0 -or ($Item -lt 3 -and $Elapsed.TotalSeconds -lt 1)) { return $null }
    return [TimeSpan]::FromMilliseconds($Elapsed.TotalMilliseconds / $Item * [Math]::Max(0, $Items - $Item))
}

function Format-VsatDuration {
    param([TimeSpan]$Span)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    if ($Span.TotalSeconds -lt 1) { return ('{0}ms' -f [int]$Span.TotalMilliseconds) }
    if ($Span.TotalSeconds -lt 60) { return ($Span.TotalSeconds.ToString('0.0', $inv) + 's') }
    if ($Span.TotalMinutes -lt 60) { return ('{0}m {1:00}s' -f [int][Math]::Floor($Span.TotalMinutes), $Span.Seconds) }
    return ('{0}h {1:00}m' -f [int][Math]::Floor($Span.TotalHours), $Span.Minutes)
}

function Format-VsatProgressLine {
    # One live frame as plain text; the renderer adds color. Labels are already Protect-VsatText'd.
    # Elapsed: time in this step. ItemElapsed: time on the ETA clock (started once the first item was done).
    param([hashtable]$Step, [int]$Done, [int]$Total, [TimeSpan]$Elapsed, [TimeSpan]$ItemElapsed = [TimeSpan]::Zero, [int]$Width = 80, [switch]$Ascii, [int]$Frame)
    $clock = { param($t) '{0}:{1:00}' -f [int][Math]::Floor($t.TotalMinutes), $t.Seconds }
    $spin = $(if ($Ascii) { '|/-\'[$Frame % 4] } else { [char](0x2800 + @(0x0B, 0x19, 0x39, 0x38, 0x3C, 0x34, 0x26, 0x27, 0x07, 0x0F)[$Frame % 10]) })
    # Same short label as the finished-step lines; it leaves room for the bar at 80 columns.
    $head = " $spin $($Step.label -replace '^Collecting ', '')"
    $bar = ''; $tail = ''
    $items = [int]$Step.items; $item = [int]$Step.item
    if ($items -gt 0) {
        $fill = [Math]::Min(10, [int][Math]::Floor(10 * $item / $items))
        $full = $(if ($Ascii) { '#' } else { [string][char]0x2588 }); $empty = $(if ($Ascii) { '-' } else { [string][char]0x2591 })
        $bar = "  [$($full * $fill)$($empty * (10 - $fill))]"
        $tail = "  $item/$items"
    }
    # Callers report item k before working on it, so k-1 items are finished, itemBase of them
    # before the ETA clock started.
    $base = [int]$Step.itemBase
    $eta = Get-VsatEta -Elapsed $ItemElapsed -Item ($item - 1 - $base) -Items ($items - $base)
    if ($null -ne $eta) { $tail += "  $(& $clock $Elapsed)  ETA $(& $clock $eta)" } else { $tail += "  $(& $clock $Elapsed) elapsed" }
    if ($Total -gt 0) { $tail += "  step $Done/$Total" }
    # Too wide: drop the bar first, then shorten the label. Counts, ETA and step stay visible.
    $max = [Math]::Max(1, $Width - 1)
    if (($head + $bar + $tail).Length -le $max) { return ($head + $bar + $tail) }
    if ($head.Length + $tail.Length -gt $max) { $head = $head.Substring(0, [Math]::Max(0, $max - $tail.Length)) }
    $line = $head + $tail
    if ($line.Length -gt $max) { $line = $line.Substring(0, $max) }
    return $line
}

function Start-VsatProgressRenderer {
    # Returns the mode in use. Idempotent: a second call keeps the running renderer and the steps.
    $P = $script:VsatProgress
    if (-not $P) { return 'off' }
    if ($P.mode -ne 'off' -or $P.renderer) { return $P.mode }
    Clear-VsatRunTiming
    $mode = Get-VsatConsoleMode
    if ($mode -eq 'live') {
        $P.ascii = ([Console]::OutputEncoding.CodePage -ne 65001)
        $P.rendererStop = $false
        # A new runspace has none of this script's functions: send the frame helpers as text.
        $code = (@('Get-VsatEta', 'Format-VsatProgressLine') | ForEach-Object { "function $_ {$((Get-Item "function:$_").Definition)}" }) -join "`n"
        $rs = [runspacefactory]::CreateRunspace()
        $rs.ApartmentState = 'MTA'
        $rs.Open()
        $rs.SessionStateProxy.SetVariable('P', $P)
        $ps = [powershell]::Create()
        $ps.Runspace = $rs
        [void]$ps.AddScript($code + "`n" + $script:VsatProgressScript.ToString())
        $P.renderer = @{ ps = $ps; rs = $rs; handle = $ps.BeginInvoke() }
    }
    $P.mode = $mode
    return $mode
}

function Stop-VsatProgressRenderer {
    # Closes the open step, stops the live line and prints anything still queued. Safe to repeat.
    $P = $script:VsatProgress
    if (-not $P) { return }
    Complete-VsatStep
    $P.mode = 'off'
    $r = $P.renderer
    if ($r) {
        $P.rendererStop = $true
        try { if (-not $r.handle.AsyncWaitHandle.WaitOne(2000)) { $r.ps.Stop() }; [void]$r.ps.EndInvoke($r.handle) } catch { }
        try { $r.ps.Dispose() } catch { }
        try { $r.rs.Close(); $r.rs.Dispose() } catch { }
        $P.renderer = $null
        try { [Console]::Out.Write("`r" + [char]27 + '[2K'); [Console]::Out.Flush() } catch { }
    }
}

function Write-VsatTimingTable {
    $P = $script:VsatProgress
    if ($script:VsatQuiet -or -not $P -or $P.steps.Count -eq 0) { return }
    $w = [Math]::Min(48, (@($P.steps | ForEach-Object { $_.label.Length }) + 5 | Measure-Object -Maximum).Maximum)
    $fmt = "   {0,-$w} {1,12} {2,7}"
    Write-Host ''
    Write-Host ' Step timings'
    foreach ($s in @($P.steps)) {
        $objects = $(if ($null -ne $s.count) { "$($s.count) objects" } else { '' })
        Write-Host ($fmt -f (Format-VsatLabel -Label $s.label -Width $w), $objects, (Format-VsatDuration -Span ([TimeSpan]::FromMilliseconds($s.ms))))
    }
    Write-Host ($fmt -f 'Total', '', (Format-VsatDuration -Span $P.runWatch.Elapsed))
}

# Live renderer loop. Runs in its own runspace, reads only $P and draws only the transient live line;
# step and log lines come from the main thread (Write-VsatConsoleLine).
$script:VsatProgressScript = {
    $esc = [char]27
    $out = [Console]::Out
    $frame = 0
    while (-not $P.rendererStop) {
        try {
            $cur = $P.current
            $watch = $P.stepWatch
            if ($cur) {
                $w = 80
                try { $w = [Console]::WindowWidth } catch { }
                if ($w -le 0) { $w = 80 }
                $el = $(if ($watch) { $watch.Elapsed } else { [TimeSpan]::Zero })
                $iel = $(if ($cur.itemWatch) { $cur.itemWatch.Elapsed } else { [TimeSpan]::Zero })
                $line = Format-VsatProgressLine -Step $cur -Done $P.step -Total $P.totalSteps -Elapsed $el -ItemElapsed $iel -Width $w -Ascii:$P.ascii -Frame $frame
                # The closing CR parks the cursor at column 0 (a blank), so output we do not control
                # (a module warning) overwrites the bar instead of being glued after it.
                $P.gate.Wait()
                try { $out.Write("`r$esc[2K$esc[36m$line$esc[0m`r"); $out.Flush() } finally { [void]$P.gate.Release() }
            }
        }
        catch { }
        $frame++
        [System.Threading.Thread]::Sleep(100)
    }
}

#endregion Progress
