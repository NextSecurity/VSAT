#region Facility and inventory import (v3, vsat-import/1)

# -ImportEvidence <dir>: operator-supplied inventory exports (facility, network, identity, backup),
# read from files only. No network, no target contact. A file that breaks a limit, cannot be parsed
# or holds a secret is rejected whole: zero records from it, collector status error, and the
# facility-import coverage domain turns INCOMPLETE so the run exits 2 (plan D8, threat model T15).
# Records are never merged on IP address or name; reconcile pairs are only stored for the twin.

$script:VsatImportLimits = @{ maxFiles = 64; maxBytes = 32MB; maxRows = 200000; maxDepth = 32; maxField = 4096; maxManifestBytes = 1MB }
$script:VsatImportSecretField = '^(?i:password|passwd|secret|token|apikey|api_key|private_key|community|authorization)$'
$script:VsatImportSecretText = @(
    @{ name = 'a PEM private key'; rx = [regex]'-----BEGIN [A-Z ]*PRIVATE KEY-----' }
    @{ name = 'an Authorization value'; rx = [regex]'(?i)\bauthorization"?\s*:\s*"?[^\s",}]' }
    @{ name = 'an AWS access key'; rx = [regex]'AKIA[0-9A-Z]{16}' }
)
# Record readers by source format: { param([string]$Text) <record hashtables> }. Task 6 adds netbox and redfish.
$script:VsatImportReaders = @{
    json = { param([string]$Text) ConvertFrom-VsatImportJson -Text $Text }
    csv  = { param([string]$Text) ConvertFrom-VsatImportCsv -Text $Text }
}
# Record kinds that are edges, not things: they become evidence relationships.
$script:VsatImportEdgeKinds = @('dependency', 'observed-flow')

function Get-VsatImportSchema {
    if (-not $script:VsatImportSchemaCache) { $script:VsatImportSchemaCache = ConvertFrom-VsatJson (Get-VsatEmbeddedText 'data/import-schemas/vsat-import-1.json') }
    return $script:VsatImportSchemaCache
}

function Test-VsatImportJsonDepth {
    # Bracket nesting outside strings, checked before ConvertFrom-Json: Windows PowerShell 5.1 and
    # PowerShell 7 have different recursion limits, so both must reject at the same point.
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text, [int]$Max = $script:VsatImportLimits.maxDepth)
    $brackets = [regex]::Replace([regex]::Replace($Text, '"(?:[^"\\]|\\.)*"', ''), '[^\[\]{}]', '')
    $d = 0
    foreach ($c in $brackets.ToCharArray()) {
        if ($c -eq '[' -or $c -eq '{') { if (++$d -gt $Max) { return $false } }
        else { $d-- }
    }
    return $true
}

function ConvertFrom-VsatImportJson {
    # A JSON file is an array of record objects.
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    if (-not (Test-VsatImportJsonDepth $Text)) { throw "JSON nesting is deeper than $($script:VsatImportLimits.maxDepth) levels" }
    if ($Text.TrimStart([char]0xFEFF, ' ', "`t", "`r", "`n") -notmatch '^\[') { throw 'a JSON source must be an array of record objects' }
    try { $obj = $Text | ConvertFrom-Json -ErrorAction Stop }
    catch { throw 'the file is not valid JSON' }
    # 5.1 returns the array as one object, 7 enumerates it (one element arrives bare, none as $null).
    $items = @(foreach ($o in $obj) { $o })
    # Count before converting: the conversion is the slow part.
    if ($items.Count -gt $script:VsatImportLimits.maxRows) { throw "more than $($script:VsatImportLimits.maxRows) rows" }
    foreach ($o in $items) {
        if ($o -isnot [System.Management.Automation.PSCustomObject]) { throw 'a JSON source must be an array of record objects' }
        # Flat fields inline; ConvertTo-VsatHashtable per field costs minutes on a 30 MiB file.
        $h = [ordered]@{}
        foreach ($p in $o.PSObject.Properties) {
            $v = $p.Value
            $h[$p.Name] = if ($null -eq $v -or $v -is [string]) { $v } elseif ($v -is [datetime]) { $v.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } elseif ($v -is [ValueType]) { $v } else { ConvertTo-VsatHashtable $v }
        }
        $h
    }
}

function Split-VsatImportCsv {
    # RFC 4180 rows as string[]: comma separator, double-quoted fields with "" escapes and line
    # breaks. Blank lines are skipped. Throws on a quote out of place.
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    if ($Text.Length -and $Text[0] -eq [char]0xFEFF) { $Text = $Text.Substring(1) }
    if ($Text.IndexOf('"') -lt 0) {
        # No quotes, so no quoted separators or line breaks: split directly (the common, fast case).
        foreach ($l in $Text.Split([string[]]@("`r`n", "`n", "`r"), [StringSplitOptions]::None)) { if ($l) { , $l.Split(',') } }
        return
    }
    $rx = [regex]'\G(?:"((?:[^"]|"")*)"|([^,"\r\n]*))(,|\r\n|\n|\r|\z)'
    $row = [System.Collections.Generic.List[string]]::new()
    $pos = 0; $line = 1
    while ($pos -lt $Text.Length) {
        $m = $rx.Match($Text, $pos)
        if (-not $m.Success -or $m.Length -eq 0) { throw "malformed CSV near line $line" }
        $row.Add($(if ($m.Groups[1].Success) { $m.Groups[1].Value.Replace('""', '"') } else { $m.Groups[2].Value }))
        $pos = $m.Index + $m.Length
        if ($m.Groups[3].Value -eq ',') { if ($pos -ge $Text.Length) { $row.Add('') } else { continue } }
        if ($m.Groups[1].Success) { $line += ([regex]::Matches($m.Groups[1].Value, '\r\n|\n|\r')).Count }
        $line++
        if (-not ($row.Count -eq 1 -and $row[0] -eq '' -and $m.Groups[3].Value -ne ',')) { , $row.ToArray() }
        $row = [System.Collections.Generic.List[string]]::new()
    }
}

function ConvertFrom-VsatImportCsv {
    # Header row plus records; every row must have exactly the header's field count. Values stay
    # text, never evaluated.
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    $rows = [System.Collections.Generic.List[object]]::new()
    $header = $null
    foreach ($row in @(Split-VsatImportCsv $Text)) {
        if ($null -eq $header) {
            $header = @($row | ForEach-Object { $_.Trim() })
            if (@($header | Where-Object { -not $_ }).Count) { throw 'the CSV header has an empty column name' }
            if (@($header | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique).Count -ne $header.Count) { throw 'the CSV header repeats a column name' }
            continue
        }
        if ($row.Count -ne $header.Count) { throw "CSV row $($rows.Count + 1) has $($row.Count) fields, the header has $($header.Count)" }
        if ($rows.Count -ge $script:VsatImportLimits.maxRows) { throw "more than $($script:VsatImportLimits.maxRows) rows" }
        $r = [ordered]@{}
        for ($i = 0; $i -lt $header.Count; $i++) { $r[$header[$i]] = $row[$i] }
        $rows.Add($r)
    }
    if ($null -eq $header) { throw 'the CSV file is empty' }
    return $rows.ToArray()
}

function Test-VsatImportRecordValue {
    # Returns the first problem in a record value (secret-named field with a value, field too
    # long), or $null. Walks nested objects and arrays.
    param($Value, [string]$Name)
    if ($null -eq $Value) { return $null }
    if ($Value -is [string]) {
        if ($Value.Length -gt $script:VsatImportLimits.maxField) { return "field '$Name' is longer than $($script:VsatImportLimits.maxField) characters" }
        if ($Value -and $Name -match $script:VsatImportSecretField) { return "field '$Name' holds a value (secrets are never imported)" }
        return $null
    }
    if ($Value -is [System.Collections.IDictionary]) {
        foreach ($k in $Value.Keys) { $p = Test-VsatImportRecordValue -Value $Value[$k] -Name ([string]$k); if ($p) { return $p } }
        return $null
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        foreach ($i in $Value) { $p = Test-VsatImportRecordValue -Value $i -Name $Name; if ($p) { return $p } }
        return $null
    }
    if ($Name -match $script:VsatImportSecretField) { return "field '$Name' holds a value (secrets are never imported)" }
    return $null
}

function ConvertTo-VsatImportUtc {
    param([AllowNull()]$Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    $d = [datetime]::MinValue
    $styles = [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal
    if (-not [datetime]::TryParse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$d)) { throw "'$Value' is not a date and time" }
    return $d.ToString('yyyy-MM-ddTHH:mm:ssZ')
}

function Read-VsatImportManifest {
    # Loads and checks <dir>/import.json. Throws on any problem; the -ImportEvidence validate hook
    # turns that into exit 3 before any output. Data files are checked later, one by one.
    param([Parameter(Mandatory)][string]$Path)
    $dir = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).ProviderPath
    $mp = Join-Path $dir 'import.json'
    if (-not (Test-Path -LiteralPath $mp -PathType Leaf)) { throw "import.json not found in $Path" }
    if ((Get-Item -LiteralPath $mp).Length -gt $script:VsatImportLimits.maxManifestBytes) { throw 'import.json is larger than 1 MiB' }
    $text = [IO.File]::ReadAllText($mp)
    if (-not (Test-VsatImportJsonDepth $text)) { throw 'import.json is nested too deeply' }
    try { $m = ConvertFrom-VsatJson $text } catch { throw 'import.json is not valid JSON' }
    if ($m -isnot [System.Collections.IDictionary] -or $m.format -ne 'vsat-import/1') { throw "import.json format must be 'vsat-import/1'" }
    $schema = Get-VsatImportSchema
    $kinds = @($schema['$defs'].kind.enum)
    $formats = @($schema.properties.sources.items.properties.format.enum)
    $sources = @(Get-VsatProp $m 'sources' @())
    if (-not $sources.Count) { throw 'import.json lists no sources' }
    if ($sources.Count -gt $script:VsatImportLimits.maxFiles) { throw "import.json lists more than $($script:VsatImportLimits.maxFiles) sources" }
    $seen = @{}
    $out = foreach ($s in $sources) {
        if ($s -isnot [System.Collections.IDictionary]) { throw 'each source must be an object' }
        $id = [string]$s.id
        if ($id -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$') { throw "source id '$id' must be 1-64 letters, digits, dot, dash or underscore" }
        if ($seen.ContainsKey($id)) { throw "source id '$id' is listed twice" }
        $seen[$id] = $true
        if ([string]$s.kind -notin $kinds) { throw "source ${id}: unknown kind '$($s.kind)'" }
        if ([string]$s.format -notin $formats) { throw "source ${id}: unknown format '$($s.format)'" }
        if (-not ([string]$s.file).Trim()) { throw "source ${id}: file is missing" }
        try { $collected = ConvertTo-VsatImportUtc $s.collectedUtc } catch { throw "source ${id}: collectedUtc $($_.Exception.Message)" }
        if (-not $collected) { throw "source ${id}: collectedUtc is missing" }
        [ordered]@{ id = $id; kind = [string]$s.kind; format = [string]$s.format; file = [string]$s.file; collectedUtc = $collected; owner = $(if ($s.owner) { [string]$s.owner } else { $null }); approvedBy = $(if ($s.approvedBy) { [string]$s.approvedBy } else { $null }) }
    }
    $reconcile = foreach ($r in @(Get-VsatProp $m 'reconcile' @())) {
        if ($r -isnot [System.Collections.IDictionary] -or -not $r.a -or -not $r.b) { throw 'each reconcile entry needs a and b' }
        if ([string]$r.basis -notin @('uuid', 'serial')) { throw "reconcile $($r.a) / $($r.b): basis must be uuid or serial, never IP address or name" }
        if (-not ([string]$r.approvedBy).Trim()) { throw "reconcile $($r.a) / $($r.b): approvedBy is required" }
        [ordered]@{ a = [string]$r.a; b = [string]$r.b; basis = [string]$r.basis; approvedBy = [string]$r.approvedBy }
    }
    return [ordered]@{ format = 'vsat-import/1'; dir = $dir; sources = @($out); reconcile = @($reconcile) }
}

function Resolve-VsatImportFile {
    # The source file must sit inside the import folder: relative path, no '..', no link anywhere
    # between the folder and the file. Returns the full path or throws.
    param([Parameter(Mandatory)][string]$Dir, [Parameter(Mandatory)][string]$File)
    if ([IO.Path]::IsPathRooted($File) -or $File -match '^[A-Za-z]:|^[\\/]') { throw 'the file path is absolute; give a path relative to the import folder' }
    if (@($File -split '[\\/]' | Where-Object { $_ -eq '..' }).Count) { throw "the file path contains '..'" }
    $root = [IO.Path]::GetFullPath($Dir).TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)
    $full = [IO.Path]::GetFullPath((Join-Path $root $File))
    if (-not $full.StartsWith($root + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { throw 'the file path leaves the import folder' }
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { throw 'the file was not found' }
    $p = $full
    while ($p.Length -gt $root.Length) {
        if (([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint)) { throw 'the file path goes through a link' }
        $p = [IO.Path]::GetDirectoryName($p)
    }
    return $full
}

function Read-VsatImportSource {
    # Reads and checks one source file. Returns @{ records } or @{ error }; nothing is added to the
    # evidence here, so a rejected file contributes zero records.
    param([Parameter(Mandatory)]$Source, [Parameter(Mandatory)][string]$Dir)
    try {
        $full = Resolve-VsatImportFile -Dir $Dir -File $Source.file
        if ((Get-Item -LiteralPath $full).Length -gt $script:VsatImportLimits.maxBytes) { throw 'the file is larger than 32 MiB' }
        $reader = $script:VsatImportReaders[$Source.format]
        if (-not $reader) { throw "format $($Source.format) has no reader in this build" }
        $text = [IO.File]::ReadAllText($full)
        # The matched text is never echoed: it may be the secret itself.
        foreach ($s in $script:VsatImportSecretText) { if ($s.rx.IsMatch($text)) { throw "the file holds $($s.name) (secrets are never imported)" } }
        $records = @(& $reader $text)
        $text = $null
        if ($records.Count -gt $script:VsatImportLimits.maxRows) { throw "more than $($script:VsatImportLimits.maxRows) rows" }
        $relTypes = @((Get-VsatImportSchema)['$defs'].record.properties.type.enum)
        $ids = @{}
        $secretKey = @{}
        $n = 0
        foreach ($r in $records) {
            $n++
            $id = [string]$r['id']
            if (-not $id.Trim()) { throw "record $n has no id" }
            if ($ids.ContainsKey($id)) { throw "record id '$id' appears twice" }
            $ids[$id] = $true
            # Flat string fields are checked inline (the hot path on large files); nested values walk.
            foreach ($k in @($r.Keys)) {
                $v = $r[$k]
                if (-not $secretKey.ContainsKey($k)) { $secretKey[$k] = [string]$k -match $script:VsatImportSecretField }
                if ($v -is [string]) {
                    if ($v.Length -gt $script:VsatImportLimits.maxField) { throw "record ${n}: field '$k' is longer than $($script:VsatImportLimits.maxField) characters" }
                    if ($v -and $secretKey[$k]) { throw "record ${n}: field '$k' holds a value (secrets are never imported)" }
                }
                elseif ($null -ne $v) { $problem = Test-VsatImportRecordValue -Value $v -Name ([string]$k); if ($problem) { throw "record ${n}: $problem" } }
            }
            if ($r['validUntil']) { try { $null = ConvertTo-VsatImportUtc $r['validUntil'] } catch { throw "record ${n}: validUntil $($_.Exception.Message)" } }
            if ($Source.kind -eq 'redundancy-group') {
                # Read by Get-VsatImpact (Task 9a) and the twin: facts.import.value.mode 'all'|'any' and
                # .members, an array of component IDs (a CSV cell lists them separated by ';').
                $r['mode'] = ([string]$r['mode']).Trim().ToLowerInvariant()
                if ($r['mode'] -notin @('all', 'any')) { throw "record ${n}: a redundancy-group needs mode all or any" }
                if ($r['members'] -is [string]) { $r['members'] = @(([string]$r['members']).Split(';') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
                $r['members'] = @(@($r['members']) | Where-Object { $_ -is [string] -and $_ })
                if (-not $r['members'].Count) { throw "record ${n}: a redundancy-group needs members" }
            }
            if ($Source.kind -in $script:VsatImportEdgeKinds) {
                if (-not $r['from'] -or -not $r['to']) { throw "record ${n}: a $($Source.kind) needs from and to" }
                if ($Source.kind -eq 'dependency' -and $r['type'] -and [string]$r['type'] -notin $relTypes) { throw "record ${n}: unknown dependency type '$($r['type'])'" }
            }
        }
        return @{ records = $records }
    }
    catch { return @{ error = $_.Exception.Message } }
}

function Add-VsatImportRecords {
    # Adds the checked records of one source: things become assets import:<sourceId>:<id> of type
    # <kind>; dependency and observed-flow records become relationships. Returns the count added.
    param([Parameter(Mandatory)]$Evidence, [Parameter(Mandatory)]$Source, [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Records)
    $ns = "import:$($Source.id)"
    $now = Get-VsatUtcNow
    foreach ($r in $Records) {
        $prov = [ordered]@{
            sourceId = $Source.id; recordId = [string]$r['id']; collectedUtc = $Source.collectedUtc
            validUntil = $(if ($r['validUntil']) { ConvertTo-VsatImportUtc $r['validUntil'] } else { $null })
            confidence = $(if ($Source.kind -eq 'attestation') { 'declared' } else { 'imported' })
            owner = $(if ($r['owner']) { [string]$r['owner'] } else { $Source.owner }); approvedBy = $Source.approvedBy
        }
        if ($Source.kind -in $script:VsatImportEdgeKinds) {
            $type = if ($Source.kind -eq 'observed-flow') { 'observed-flow' } elseif ($r['type']) { [string]$r['type'] } else { 'depends' }
            $props = [ordered]@{}
            foreach ($k in $prov.Keys) { $props[$k] = $prov[$k] }
            $props.record = $r
            # from/to are evidence asset IDs as written (import:<sourceId>:<recordId> or a collected asset);
            # an ID that matches nothing stays as it is, for the twin to show as unknown.
            Add-VsatRelationship -Evidence $Evidence -Source ([string]$r['from']) -Target ([string]$r['to']) -Type $type -Provenance $ns -Props $props
            continue
        }
        # The Add-VsatAsset shape, built inline: its parameter binding alone costs about a minute per
        # 100 000 records (tests/Import.Tests.ps1 checks the keys match).
        $id = "${ns}:$($r['id'])"
        $a = [ordered]@{
            id = $id; type = $Source.kind; name = $(if ($r['name']) { [string]$r['name'] } else { $id }); endpoint = $ns
            version = ''; build = ''; site = [string]$r['site']; zone = $null; tags = @()
            criticality = $null; criticalitySource = $null; observedUtc = $now
            props = [ordered]@{}; facts = [ordered]@{ import = [ordered]@{ status = 'ok'; value = $r } }; provenance = $prov
        }
        $Evidence.assets.Add($a)
        $script:VsatAssetIndex[$id] = $a
    }
    return $Records.Count
}

function Import-VsatFacilityEvidence {
    # Reads <Path>/import.json and every source it lists, each through Invoke-VsatCollector as
    # import:<sourceId>. Records evidence.import (sources with status, reconcile pairs).
    param([Parameter(Mandatory)]$Evidence, [Parameter(Mandatory)][string]$Path)
    $manifest = Read-VsatImportManifest -Path $Path
    # Add-VsatAsset dedupes on this index; rebuild it so it matches this evidence.
    $script:VsatAssetIndex = @{}; foreach ($x in $Evidence.assets) { $script:VsatAssetIndex[$x.id] = $x }
    if ($script:VsatProgress) { $script:VsatProgress.totalSteps += $manifest.sources.Count }
    $sources = [System.Collections.Generic.List[object]]::new()
    foreach ($vsatImpSrc in $manifest.sources) {
        Write-VsatLog -Source 'import' -Message "Importing $($vsatImpSrc.kind) records from $($vsatImpSrc.file) (source $($vsatImpSrc.id))"
        Invoke-VsatCollector -Evidence $Evidence -Name "import:$($vsatImpSrc.id)" -Endpoint $vsatImpSrc.file -Affects @($vsatImpSrc.kind) -Script {
            $vsatImpRead = Read-VsatImportSource -Source $vsatImpSrc -Dir $manifest.dir
            if ($vsatImpRead.error) { return @{ count = 0; status = 'error'; error = "file rejected: $($vsatImpRead.error)" } }
            return @{ count = (Add-VsatImportRecords -Evidence $Evidence -Source $vsatImpSrc -Records $vsatImpRead.records) }
        }
        $rec = $Evidence.collection.collectors[$Evidence.collection.collectors.Count - 1]
        $s = [ordered]@{}
        foreach ($k in $vsatImpSrc.Keys) { $s[$k] = $vsatImpSrc[$k] }
        $s.status = $rec.status; $s.records = $rec.objectCount; $s.error = $rec.error
        $sources.Add($s)
    }
    $Evidence.import = [ordered]@{ format = $manifest.format; sources = $sources.ToArray(); reconcile = @($manifest.reconcile) }
}

function Get-VsatImportCoverage {
    # facility-import domain: not applicable without imports; mandatory once the operator asked for
    # one, so a rejected file makes the run INCOMPLETE (exit 2), never a silent drop. Read from the
    # evidence, so a replay of the package gives the same state.
    param([Parameter(Mandatory)]$Evidence)
    $colls = @($Evidence.collection.collectors | Where-Object { ([string]$_.name).StartsWith('import:') })
    if (-not $colls.Count) {
        return [ordered]@{ state = 'NOT_APPLICABLE'; mandatory = $false; label = 'NOT APPLICABLE: NO IMPORTS'; detail = 'No -ImportEvidence folder was given.'; evidence = @(); missing = @() }
    }
    $bad = @($colls | Where-Object { $_.status -ne 'ok' })
    $count = 0; foreach ($c in $colls) { $count += [int]$c.objectCount }
    $ev = @(foreach ($c in $colls) { "$($c.name) ($($c.endpoint)): $($c.status), $($c.objectCount) record(s)" })
    $detail = "$($colls.Count) file(s), $count record(s) imported. Imported records are the customer's declaration, not observed by VSAT."
    if ($bad.Count) {
        return [ordered]@{ state = 'INCOMPLETE'; mandatory = $true; label = 'INCOMPLETE: IMPORT FILE REJECTED'; detail = $detail; evidence = $ev; missing = @(foreach ($c in $bad) { "$($c.name) ($($c.endpoint)): $($c.error)" }) }
    }
    return [ordered]@{ state = 'ASSESSED'; mandatory = $true; label = 'IMPORTS READ'; detail = $detail; evidence = $ev; missing = @() }
}

$script:VsatModeHandlers['ImportEvidence'] = @{
    validate       = { param($A) $null = Read-VsatImportManifest -Path ([string]$A.ImportEvidence) }
    beforeAnalysis = { param($A, $Evidence) Import-VsatFacilityEvidence -Evidence $Evidence -Path ([string]$A.ImportEvidence) }
}

#endregion Facility and inventory import
