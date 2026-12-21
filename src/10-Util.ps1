#region Util

$script:VsatSecrets = [System.Collections.Generic.List[string]]::new()
$script:VsatLog = [System.Collections.Generic.List[object]]::new()
$script:VsatLogFile = $null
$script:VsatQuiet = $false

function Register-VsatSecret {
    # Values registered here are masked in every log line and console message.
    param([string]$Value)
    if ($Value -and $Value.Length -ge 4 -and -not $script:VsatSecrets.Contains($Value)) {
        $script:VsatSecrets.Add($Value)
    }
}

function Protect-VsatText {
    param([AllowNull()][string]$Text)
    if ($null -eq $Text) { return $null }
    $out = $Text
    foreach ($s in $script:VsatSecrets) { $out = $out.Replace($s, '********') }
    # Generic token/credential shapes that can appear in exception text.
    $out = [regex]::Replace($out, '(?i)(authorization|proxy-authorization)(\s*[:=]\s*)(?:(?:basic|bearer|negotiate|ntlm|digest)\s+)?[^\s";,&]+', '$1$2********')
    $out = [regex]::Replace($out, '(?i)(x-xsrf-token|vmware-api-session-id|cookie|set-cookie|password|passwd|j_password|secret|token)(\s*[:=]\s*)("?)[^\s";,&]+', '$1$2$3********')
    $out = [regex]::Replace($out, '(?i)(jsessionid|x-api-key|api[-_]?key)(\s*[:=]\s*)("?)[^\s";,&]+', '$1$2$3********')
    $out = [regex]::Replace($out, '(?i)\b(bearer)\s+[^\s";,&]+', '$1 ********')
    $out = [regex]::Replace($out, '(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]*@', '$1********@')
    # Terminal control characters from untrusted content must not reach the console.
    $out = [regex]::Replace($out, '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F\x9B]', '?')
    return $out
}

function Get-VsatUtcNow { [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ') }

function Write-VsatLog {
    # With -ErrorRecord the entry also gets a marker, a detail block for collection.log and a
    # problem record (src/11-ErrorDetail.ps1). Building those never throws: on any error the
    # plain entry is logged with the reason appended, so a broken detail path is never silent.
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('info', 'warn', 'error', 'debug')][string]$Level = 'info',
        [string]$Source = 'vsat',
        [System.Management.Automation.ErrorRecord]$ErrorRecord,
        [string]$Target, [string]$TargetType, [string]$Operation, [string]$Phase,
        [int]$ElapsedMs = -1, [hashtable]$Facts, [string]$ProblemId
    )
    $safe = Protect-VsatText $Message
    $entry = [ordered]@{ t = (Get-VsatUtcNow); level = $Level; source = $Source; message = $safe }
    if ($ErrorRecord) {
        try {
            $d = Get-VsatErrorDetail -ErrorRecord $ErrorRecord -Target $Target -TargetType $TargetType -Operation $Operation -Phase $Phase -ElapsedMs $ElapsedMs -Facts $Facts
            $script:VsatMarkerSeq++
            $marker = 'VSAT-ERR-{0:D4}' -f $script:VsatMarkerSeq
            $script:VsatDetailCount++
            $detail = if ($script:VsatDetailCount -le 50) { Protect-VsatDetailText $d.detail }
            elseif ($script:VsatDetailCount -eq 51) { '(detail limit reached; the first 50 failures are detailed above)' }
            else { $null }
            if ($detail -and $detail.Length -gt 8000) { $detail = $detail.Substring(0, 8000) }
            Add-VsatProblem -Phase $(if ($Phase) { $Phase } else { 'run' }) -Message $Message -Target $Target -TargetType $TargetType -Id $ProblemId -Operation $Operation -Marker $marker -Text $d.text -Status (Get-VsatErrorClass $ErrorRecord) -Facts $d.facts
            # The failure message often quotes the account name; the console keeps it, the log does not.
            $entry.message = Protect-VsatDetailText $Message
            $entry.marker = $marker
            if ($detail) { $entry.detail = $detail }
            $ErrorRecord.Exception.Data['vsat.logged'] = $true
        }
        catch { $entry = [ordered]@{ t = $entry.t; level = $Level; source = $Source; message = "$safe (detail unavailable: $($_.Exception.GetType().FullName): $(Protect-VsatText $_.Exception.Message))" } }
    }
    Add-VsatLogEntry $entry
    if (-not $script:VsatQuiet -and $Level -ne 'debug') {
        $color = switch ($Level) { 'warn' { 'Yellow' } 'error' { 'Red' } default { 'Gray' } }
        Write-VsatConsoleLine -Text ("[{0}] {1}" -f $Source, $safe) -Color $color
    }
}

function Add-VsatLogEntry {
    # Memory, progress feed (served to the browser, so no detail and no debug lines) and the live collection.log.
    param([Parameter(Mandatory)]$Entry)
    $script:VsatLog.Add($Entry)
    if ($script:VsatProgress -and $Entry.level -ne 'debug') {
        $feed = $Entry
        if ($Entry.Contains('detail') -or $Entry.Contains('marker')) { $feed = [ordered]@{ t = $Entry.t; level = $Entry.level; source = $Entry.source; message = $Entry.message } }
        [void]$script:VsatProgress.log.Add($feed)
        while ($script:VsatProgress.log.Count -gt 200) { $script:VsatProgress.log.RemoveAt(0) }
    }
    if ($script:VsatLogFile) {
        try { Add-Content -LiteralPath $script:VsatLogFile -Value (Format-VsatLogEntry $Entry) -Encoding UTF8 } catch { }
    }
}

function ConvertTo-VsatJson {
    param([Parameter(Mandatory)][AllowNull()]$InputObject, [switch]$Compress)
    if ($Compress) { return (ConvertTo-Json -InputObject $InputObject -Depth 40 -Compress) }
    return (ConvertTo-Json -InputObject $InputObject -Depth 40)
}

function ConvertFrom-VsatJson {
    # Returns nested hashtables/arrays on both Windows PowerShell 5.1 and PowerShell 7.
    param([Parameter(Mandatory)][string]$Json)
    $obj = $Json | ConvertFrom-Json
    return (ConvertTo-VsatHashtable $obj)
}

function ConvertTo-VsatHashtable {
    # Scalar leaves (null, string, number, bool; not DateTime) are copied inline: they come back unchanged
    # from the recursive call anyway, and one call per leaf made the ATT&CK catalog load several seconds slower.
    param([AllowNull()]$InputObject)
    if ($null -eq $InputObject) { return $null }
    if ($InputObject -is [System.Collections.IDictionary]) {
        $h = [ordered]@{}
        foreach ($k in $InputObject.Keys) { $v = $InputObject[$k]; $h[[string]$k] = if ($null -eq $v -or $v -is [string] -or ($v -is [ValueType] -and $v -isnot [datetime])) { $v } else { ConvertTo-VsatHashtable $v } }
        return $h
    }
    if ($InputObject -is [System.Management.Automation.PSCustomObject]) {
        $h = [ordered]@{}
        foreach ($p in $InputObject.PSObject.Properties) { $v = $p.Value; $h[$p.Name] = if ($null -eq $v -or $v -is [string] -or ($v -is [ValueType] -and $v -isnot [datetime])) { $v } else { ConvertTo-VsatHashtable $v } }
        return $h
    }
    if ($InputObject -is [string]) { return $InputObject }
    # PowerShell 7 ConvertFrom-Json turns ISO-8601 strings into DateTime; keep them as UTC strings.
    if ($InputObject -is [datetime]) { return $InputObject.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
    if ($InputObject -is [System.Collections.IEnumerable]) {
        $list = [System.Collections.Generic.List[object]]::new()
        foreach ($i in $InputObject) { if ($null -eq $i -or $i -is [string] -or ($i -is [ValueType] -and $i -isnot [datetime])) { $list.Add($i) } else { $list.Add((ConvertTo-VsatHashtable $i)) } }
        return , $list.ToArray()
    }
    return $InputObject
}

function Get-VsatProp {
    # Safe nested property lookup on hashtables/objects: Get-VsatProp $o 'a.b.c'
    param([AllowNull()]$Object, [Parameter(Mandatory)][string]$Path, $Default = $null)
    $cur = $Object
    foreach ($part in $Path.Split('.')) {
        if ($null -eq $cur) { return $Default }
        if ($cur -is [System.Collections.IDictionary]) {
            if ($cur.Contains($part)) { $cur = $cur[$part] } else { return $Default }
        }
        else {
            $p = $cur.PSObject.Properties[$part]
            if ($null -eq $p) { return $Default }
            $cur = $p.Value
        }
    }
    if ($null -eq $cur) { return $Default }
    return $cur
}

function Get-VsatSha256 {
    param([Parameter(Mandatory, ParameterSetName = 'Bytes')][AllowEmptyCollection()][byte[]]$Bytes,
          [Parameter(Mandatory, ParameterSetName = 'Text')][AllowEmptyString()][string]$Text,
          [Parameter(Mandatory, ParameterSetName = 'Path')][string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        if ($PSCmdlet.ParameterSetName -eq 'Text') { $Bytes = [System.Text.Encoding]::UTF8.GetBytes($Text) }
        if ($PSCmdlet.ParameterSetName -eq 'Path') {
            $fs = [System.IO.File]::OpenRead($Path)
            try { $hash = $sha.ComputeHash($fs) } finally { $fs.Dispose() }
        }
        else { $hash = $sha.ComputeHash($Bytes) }
        return (($hash | ForEach-Object { $_.ToString('x2') }) -join '')
    }
    finally { $sha.Dispose() }
}

function Get-VsatSha256Base64 {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return [Convert]::ToBase64String($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text))) }
    finally { $sha.Dispose() }
}

function ConvertTo-VsatCsvCell {
    # Neutralizes spreadsheet formula injection (CWE-1236) and quotes the value.
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return '""' }
    if ($Value -is [System.Collections.IEnumerable] -and -not ($Value -is [string])) { $Value = (@($Value) -join '; ') }
    $s = [string]$Value
    if ($s.Length -gt 0 -and @('=', '+', '-', '@', "`t", "`r") -contains [string]$s[0]) { $s = "'" + $s }
    return '"' + $s.Replace('"', '""') + '"'
}

function Export-VsatCsv {
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rows, [Parameter(Mandatory)][string[]]$Columns, [Parameter(Mandatory)][string]$Path)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine((($Columns | ForEach-Object { ConvertTo-VsatCsvCell $_ }) -join ','))
    foreach ($r in $Rows) {
        $cells = foreach ($c in $Columns) { ConvertTo-VsatCsvCell (Get-VsatProp $r $c) }
        [void]$sb.AppendLine(($cells -join ','))
    }
    Write-VsatFile -Path $Path -Content $sb.ToString()
}

function Write-VsatFile {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][AllowEmptyString()][string]$Content)
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $enc)
}

function Test-VsatIsWindows {
    if ($PSVersionTable.PSVersion.Major -lt 6) { return $true }
    return [bool]$IsWindows
}

function Protect-VsatDirectory {
    # Restrict output folder to the current user where the platform supports it.
    param([Parameter(Mandatory)][string]$Path)
    try {
        if (Test-VsatIsWindows) {
            $acl = New-Object System.Security.AccessControl.DirectorySecurity
            $acl.SetAccessRuleProtection($true, $false)
            $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
            $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($me, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
            $acl.AddAccessRule($rule)
            $sys = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sys, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
            Set-Acl -LiteralPath $Path -AclObject $acl
        }
        else {
            & chmod 700 -- $Path 2>$null
        }
        return $true
    }
    catch {
        Write-VsatLog -Level warn -Message "Could not restrict permissions on output folder: $($_.Exception.Message)"
        return $false
    }
}

function Compare-VsatVersion {
    # Returns -1/0/1 comparing dotted numeric versions; non-numeric parts compare as 0.
    param([string]$A, [string]$B)
    $pa = @(([string]$A).Split('.') | ForEach-Object { $n = 0; [void][int]::TryParse(($_ -replace '[^0-9].*$', ''), [ref]$n); $n })
    $pb = @(([string]$B).Split('.') | ForEach-Object { $n = 0; [void][int]::TryParse(($_ -replace '[^0-9].*$', ''), [ref]$n); $n })
    $len = [Math]::Max($pa.Count, $pb.Count)
    for ($i = 0; $i -lt $len; $i++) {
        $x = if ($i -lt $pa.Count) { $pa[$i] } else { 0 }
        $y = if ($i -lt $pb.Count) { $pb[$i] } else { 0 }
        if ($x -lt $y) { return -1 }
        if ($x -gt $y) { return 1 }
    }
    return 0
}

function Test-VsatWildcard {
    param([AllowNull()][string]$Value, [Parameter(Mandatory)][string]$Pattern)
    if ($null -eq $Value) { return $false }
    return ($Value -like $Pattern)
}

function New-VsatList {
    # Mutable list from any enumerable; returned unwrapped so callers get List[object].
    param([AllowNull()]$Items)
    $l = [System.Collections.Generic.List[object]]::new()
    if ($null -ne $Items) { foreach ($i in $Items) { $l.Add($i) } }
    return , $l
}

#endregion Util
