#region Error detail

# Failures logged with -ErrorRecord get a marker (VSAT-ERR-0001...) and a detail block in
# collection.log, and a problem record that the end-of-run diagnosis reads.
$script:VsatProblems = [System.Collections.Generic.List[object]]::new()
$script:VsatMarkerSeq = 0
$script:VsatDetailCount = 0
$script:VsatAccountNames = [System.Collections.Generic.List[string]]::new()
$script:VsatFactLogCount = 0
$script:VsatRuleErrorIds = [System.Collections.Generic.HashSet[string]]::new()

function Reset-VsatProblems {
    $script:VsatProblems.Clear()
    $script:VsatMarkerSeq = 0
    $script:VsatDetailCount = 0
    $script:VsatFactLogCount = 0
    $script:VsatRuleErrorIds.Clear()
}

function Register-VsatAccountName {
    # collection.log leaves the site inside the zip, so account names are replaced in detail,
    # header and problem text. DOMAIN\user and user@domain also register the bare user part,
    # because NSX login converts one form to the other.
    param([AllowNull()][string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return }
    $names = @($Name.Trim())
    $user = $null
    if ($Name -match '\\') { $user = ($Name.Trim() -split '\\')[-1] } elseif ($Name -match '@') { $user = ($Name.Trim() -split '@')[0] }
    if ($user -and $user.Length -ge 3) { $names += $user }
    foreach ($n in $names) { if (-not $script:VsatAccountNames.Contains($n)) { $script:VsatAccountNames.Add($n) } }
}

function Protect-VsatDetailText {
    # Protect-VsatText plus account names and user folder paths. Not in Protect-VsatText itself,
    # because console lines and the start line keep their paths.
    param([AllowNull()][string]$Text)
    if ($null -eq $Text) { return $null }
    $out = Protect-VsatText $Text
    # Whole tokens only: an account 'vsat' must not turn 'vsat.ps1' into '<account>.ps1', and 'root' must not
    # hit the asset id 'ep-1:root'. A sentence's closing period still ends the token. -replace ignores case, as account names do.
    foreach ($n in @($script:VsatAccountNames | Sort-Object Length -Descending)) { $out = $out -replace ('(?<![\w.:-])' + [regex]::Escape($n) + '(?![\w-]|\.\w)'), '<account>' }
    # This machine and its domain (R11): only when set, so an empty domain never becomes a bare '\\' pattern.
    $dom = [string]$env:USERDOMAIN
    if ($dom.Trim()) { $out = $out -replace ('(?i)\b' + [regex]::Escape($dom.Trim()) + '\\'), '<domain>\' }
    $me = [string][Environment]::MachineName
    if ($me.Trim() -and $me -ne 'localhost') { $out = $out -replace ('(?i)(?<![\w.-])' + [regex]::Escape($me.Trim()) + '(?![\w-])'), '<this-machine>' }
    $out = [regex]::Replace($out, '(?i)([a-z]:\\(?:users|documents and settings)\\|/users/|/home/)[^\\/\s"'']+', '$1<user>')
    return $out
}

function ConvertTo-VsatSanList {
    # Windows: "DNS Name=a, IP Address=1.2.3.4"; OpenSSL (Linux, macOS): "DNS:a, IP Address:1.2.3.4".
    param([AllowNull()][string]$Raw)
    $parts = @(([string]$Raw) -split '[,\r\n]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $out = @(); $dns = @()
    foreach ($p in $parts) {
        if ($p -match '^(?i:DNS(?: Name)?)\s*[=:]\s*(\S+)$') { $out += "DNS:$($Matches[1])"; $dns += $Matches[1] }
        elseif ($p -match '^(?i:IP(?: Address)?)\s*[=:]\s*(\S+)$') { $out += "IP:$($Matches[1])" }
        else { return @{ text = [string]$Raw; dns = @(); parsed = $false } }
    }
    if (-not $out.Count) { return @{ text = [string]$Raw; dns = @(); parsed = $false } }
    return @{ text = ($out -join ', '); dns = $dns; parsed = $true }
}

function Add-VsatProblem {
    param(
        [Parameter(Mandatory)][string]$Phase,
        [Parameter(Mandatory)][string]$Message,
        [string]$Target, [string]$TargetType, [string]$Id, [string]$Operation, [string]$Marker,
        [string]$Text, [string]$Status, [hashtable]$Facts
    )
    $msg = Protect-VsatDetailText (([string]$Message -split '\r?\n')[0])
    if ($msg.Length -gt 200) { $msg = $msg.Substring(0, 200) }
    $txt = if ($Text) { Protect-VsatDetailText $Text } else { $msg }
    $script:VsatProblems.Add([ordered]@{
            marker = $(if ($Marker) { $Marker } else { $null }); phase = $Phase
            target = $(if ($Target) { $Target } else { $null }); targetType = $(if ($TargetType) { $TargetType } else { $null })
            operation = $(if ($Operation) { Protect-VsatDetailText $Operation } else { $null })
            message = $msg; text = $txt
            status = $(if ($Status) { $Status } else { $null }); id = $(if ($Id) { $Id } else { $null })
            facts = $(if ($Facts) { $Facts } else { @{} })
        })
}

function Get-VsatErrorDetail {
    # Builds the detail block from the error record and the facts the caller already has.
    # No network calls; never InvocationInfo.Line, TargetObject or Out-String (they can hold
    # typed arguments). Text here is raw: Write-VsatLog masks it.
    param(
        [Parameter(Mandatory)][System.Management.Automation.ErrorRecord]$ErrorRecord,
        [string]$Target, [string]$TargetType, [string]$Operation, [string]$Phase, [int]$ElapsedMs = -1, [hashtable]$Facts
    )
    $lines = [System.Collections.Generic.List[string]]::new()
    $now = [DateTimeOffset]::Now
    $lines.Add(('time: {0} (local {1})' -f $now.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'), $now.ToString('yyyy-MM-dd HH:mm:ss.fff zzz', [Globalization.CultureInfo]::InvariantCulture)))
    $where = @()
    if ($Phase) { $where += "phase: $Phase" }
    if ($Target) { $where += 'target: ' + ((@($TargetType, $Target) | Where-Object { $_ }) -join ' ') }
    if ($ElapsedMs -ge 0) { $where += "elapsed: $ElapsedMs ms" }
    if ($where.Count) { $lines.Add($where -join '   ') }

    $chain = @(); $ex = $ErrorRecord.Exception
    while ($ex -and $chain.Count -lt 8) { $chain += $ex; $ex = $ex.InnerException }
    if (-not $Operation) { foreach ($e in $chain) { if ($e.Data -and $e.Data['vsat.operation']) { $Operation = [string]$e.Data['vsat.operation']; break } } }
    if ($Operation) { $lines.Add("operation: $Operation") }
    if ($Target -and $script:VsatRestOperations) {
        # Entries are "<METHOD> <host><path>" (src/30-Transport.ps1); newest last, so scan back for the last 5 to this host.
        $recent = @(); $ops = $script:VsatRestOperations
        for ($i = $ops.Count - 1; $i -ge 0 -and $recent.Count -lt 5; $i--) {
            $h = (($ops[$i] -split ' ', 2)[-1] -split '/', 2)[0]
            if ($h -eq $Target) { $recent = @($ops[$i]) + $recent }
        }
        if ($recent.Count) { $lines.Add('recent calls: ' + ($recent -join ', ')) }
    }
    $cmd = $null; if ($ErrorRecord.InvocationInfo -and $ErrorRecord.InvocationInfo.MyCommand) { $cmd = $ErrorRecord.InvocationInfo.MyCommand.Name }
    $fqid = [string]$ErrorRecord.FullyQualifiedErrorId
    # A bare 'throw <exception>' sets the id to the message: name the type instead.
    if ($fqid -eq [string]$ErrorRecord.Exception.Message) { $fqid = $ErrorRecord.Exception.GetType().FullName }
    $lines.Add(('command: {0}   errorId: {1}' -f $(if ($cmd) { $cmd } else { '-' }), $fqid))

    $codes = @(); $msgs = @(); $types = @()
    for ($i = 0; $i -lt $chain.Count; $i++) {
        $e = $chain[$i]
        $msgs += [string]$e.Message
        $label = if ($i -eq 0) { 'exception: ' } else { '  inner: ' }
        $lines.Add(('{0}{1}: {2} (HResult 0x{3:X8})' -f $label, $e.GetType().FullName, $e.Message, $e.HResult))
        if ($e -is [System.Net.Sockets.SocketException]) { $codes += "socket=$($e.SocketErrorCode)" }
        if ($e -is [System.Net.WebException]) { $codes += "webStatus=$($e.Status)" }
        # Type and HResult match on any UI language (disk full, access denied); messages are localized.
        $types += $e.GetType().Name
        if ($e -is [System.IO.IOException]) { $types += ('0x{0:X8}' -f $e.HResult) }
        $sc = $e.PSObject.Properties['StatusCode']
        if ($sc -and $null -ne $sc.Value) { $codes += "httpStatus=$([int]$sc.Value) $($sc.Value)" }
    }
    if ($codes.Count) { $lines.Add('codes: ' + ($codes -join '   ')) }
    if ($TargetType -in @('vcenter', 'esxi')) {
        $m = @(Get-Module -Name VMware.VimAutomation.Core | Sort-Object Version -Descending)[0]
        $lines.Add('powercli: ' + $(if ($m) { "VMware.VimAutomation.Core $($m.Version)" } else { 'VMware.VimAutomation.Core not loaded' }))
    }

    $f = [ordered]@{}
    if ($Facts) { foreach ($k in $Facts.Keys) { $f[$k] = $Facts[$k] } }
    if ($f.Count) {
        if (-not $f['sans'] -and $f['sansRaw']) { $f['sans'] = (ConvertTo-VsatSanList -Raw $f['sansRaw']).text }
        if ($null -eq $f['expired'] -and $f['notAfter']) {
            $na = [datetime]::MinValue
            if ([datetime]::TryParse([string]$f['notAfter'], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$na)) { $f['expired'] = ($na -lt [datetime]::UtcNow) }
        }
        if ($f['policyErrors']) { $lines.Add("tls: policyErrors=$($f['policyErrors'])") }
        if ($f['subject'] -or $f['issuer']) { $lines.Add("tls certificate: subject=$($f['subject'])  issuer=$($f['issuer'])") }
        if ($f['sans'] -or $f['notAfter']) {
            $exp = if ($null -eq $f['expired']) { 'unknown' } elseif ($f['expired']) { 'yes' } else { 'no' }
            $lines.Add("tls certificate: sans=$($f['sans'])  notAfter=$($f['notAfter']) (expired: $exp)")
        }
        if ($f['sha256']) { $lines.Add("tls certificate: sha256=$($f['sha256'])") }
    }

    # Script positions with the file name only: full paths can hold the user's folder name.
    # Not [IO.Path]::GetFileName: on .NET Framework (5.1) it throws on the '<No file>' frame.
    $stack = @(([string]$ErrorRecord.ScriptStackTrace) -split '\r?\n' | Where-Object { $_ } | Select-Object -First 25)
    for ($i = 0; $i -lt $stack.Count; $i++) {
        $s = [regex]::Replace(($stack[$i] -replace '^at ', ''), '(?<=, )(.+?)(?=: line \d+)', { param($m) ($m.Value -split '[\\/]')[-1] })
        $lines.Add($(if ($i -eq 0) { "at: $s" } else { "    $s" }))
    }

    $text = @($msgs | Where-Object { $_ }) -join ' | '
    $extra = @($codes) + @($fqid) + @($f['policyErrors']) + @($types | Select-Object -Unique) | Where-Object { $_ }
    if ($extra) { $text = $text + ' | ' + (@($extra) -join ' | ') }
    return @{ detail = ($lines -join "`n"); text = $text; facts = $f }
}

function Format-VsatLogEntry {
    param([Parameter(Mandatory)]$Entry)
    $line = "{0} [{1}] {2}: {3}" -f $Entry.t, $Entry.level, $Entry.source, $Entry.message
    if ($Entry.Contains('marker') -and $Entry.marker) { $line += " [$($Entry.marker)]" }
    if ($Entry.Contains('detail') -and $Entry.detail) {
        $line += [Environment]::NewLine + ((@($Entry.detail -split '\r?\n') | ForEach-Object { "    $_" }) -join [Environment]::NewLine)
    }
    return $line
}

function Get-VsatLogCopy {
    # evidence.json and results.json keep the 3.0 log entry shape: no marker, no detail. Entries go
    # out one by one (no leading comma): callers wrap the call in @(), and a list must not nest.
    return @($script:VsatLog | ForEach-Object { [ordered]@{ t = $_.t; level = $_.level; source = $_.source; message = $_.message } })
}

function Write-VsatEnvironmentHeader {
    # One debug entry per run: enough to reproduce the environment, nothing that identifies a person.
    param([Parameter(Mandatory)][hashtable]$A)
    $lines = @()
    $launcher = if ($env:VSAT_HOME) { 'VSAT.cmd' } elseif ($PSCommandPath -and (Test-Path -LiteralPath (Join-Path (Split-Path -Parent $PSCommandPath) 'VSAT.psd1'))) { 'vsat (module)' } else { 'vsat.ps1' }
    $lines += "vsat: $script:VsatVersion ($script:VsatBuildCommit)  schema $script:VsatSchemaVersion   launcher: $launcher"
    $rt = 'System.Runtime.InteropServices.RuntimeInformation' -as [type]
    $clr = if ($rt) { $rt::FrameworkDescription } else { "CLR $($PSVersionTable.CLRVersion)" }
    $os = if ($rt) { $rt::OSDescription } else { [string][Environment]::OSVersion }
    $lines += "powershell: $($PSVersionTable.PSVersion) $($PSVersionTable.PSEdition)   clr: $clr   os: $os"
    $lines += ('culture: {0} / ui {1}   language mode: {2}   64-bit process: {3}' -f [Globalization.CultureInfo]::CurrentCulture.Name, [Globalization.CultureInfo]::CurrentUICulture.Name, $ExecutionContext.SessionState.LanguageMode, $(if ([Environment]::Is64BitProcess) { 'yes' } else { 'no' }))
    $proxy = @('HTTPS_PROXY', 'HTTP_PROXY', 'ALL_PROXY', 'https_proxy', 'http_proxy', 'all_proxy') | Where-Object { [Environment]::GetEnvironmentVariable($_) }
    $lines += "proxy env vars present: $(if ($proxy) { 'yes' } else { 'no' })   (VSAT REST calls never use a proxy)"
    $params = @()
    foreach ($n in @($script:VsatSafeParams | Where-Object { $_ -and $_ -ne 'KvmUser' })) {
        if (-not $A.ContainsKey($n)) { continue }
        $v = $A[$n]
        if ($v -is [System.Management.Automation.SwitchParameter] -or $v -is [bool]) { if ([bool]$v) { $params += "-$n" }; continue }
        $s = (@($v) | Where-Object { $null -ne $_ -and "$_" -ne '' }) -join ','
        # collection.log goes into the zip: never the location or name of a signing key.
        if ($s -and $n -eq 'SignEvidence') { $params += '-SignEvidence <key file>'; continue }
        if ($s) { $params += "-$n $(if ($s -match '\s') { '"' + $s + '"' } else { $s })" }
    }
    $lines += "parameters: $(if ($params) { $params -join ' ' } else { 'none' })"
    $creds = @(@{ k = 'Credential'; n = 'vCenter' }, @{ k = 'NsxCredential'; n = 'NSX' }, @{ k = 'HyperVCredential'; n = 'Hyper-V' }) | Where-Object { $A[$_.k] } | ForEach-Object { $_.n }
    $lines += "credentials supplied: $(if ($creds) { @($creds) -join ', ' } else { 'none' })"
    $pins = @($A['TrustedThumbprint'] | Where-Object { $_ })
    $lines += "pins: $(if ($pins.Count) { "$($pins.Count) supplied" } else { 'none' })"
    $entry = [ordered]@{ t = (Get-VsatUtcNow); level = 'debug'; source = 'env'; message = 'Environment'; detail = (Protect-VsatDetailText ($lines -join "`n")) }
    Add-VsatLogEntry $entry
}

function Save-VsatEarlyLog {
    # A run that stops before its output folder exists (bad parameter, scope file, Doctor FAIL, fatal
    # error) still leaves collection.log, so troubleshooting.txt can go beside it. The default output
    # folder first, the temp folder when that cannot be created. Returns the folder or $null; never throws.
    param([hashtable]$A = @{})
    try {
        if ($script:VsatLogFile -or -not $script:VsatProblems.Count) { return $null }
        $dirs = @()
        if (-not @($script:VsatProblems | Where-Object { $_.phase -eq 'output' -or $_.id -eq 'output-folder' }).Count) {
            try { $dirs += Resolve-VsatOutputDir $A.OutputPath } catch { }
        }
        $dirs += Join-Path ([IO.Path]::GetTempPath()) ('vsat-' + [DateTime]::Now.ToString('yyyyMMdd-HHmmss'))
        foreach ($d in $dirs) {
            try {
                [void](New-Item -ItemType Directory -Path $d -Force -ErrorAction Stop)
                [void](Protect-VsatDirectory -Path $d)
                Write-VsatEnvironmentHeader -A $A
                Write-VsatFile -Path (Join-Path $d 'collection.log') -Content ((Get-VsatLogText) + [Environment]::NewLine)
                $script:VsatLogFile = Join-Path $d 'collection.log'
                return $d
            }
            catch { }
        }
    }
    catch { }
    return $null
}

#endregion Error detail
