#region Facility and inventory import (v3, vsat-import/1)

# -ImportEvidence <dir>: operator-supplied inventory exports (facility, network, identity, backup),
# read from files only. No network, no target contact. A file that breaks a limit, cannot be parsed
# or holds a secret is rejected whole: zero records from it, collector status error, and the
# facility-import coverage domain turns INCOMPLETE so the run exits 2 (plan D8, threat model T15).
# Records are never merged on IP address or name; reconcile pairs are only stored for the twin.

$script:VsatImportLimits = @{ maxFiles = 64; maxBytes = 32MB; maxRows = 200000; maxDepth = 32; maxField = 4096; maxManifestBytes = 1MB }
# A field is secret when its name ends in a secret word (bmc_password, snmpCommunity, apiToken,
# community_string), not when the word only qualifies it (password_policy, tokenUrl).
$script:VsatImportSecretField = '(?i)(?:password|passwd|pwd|passphrase|secret|token|api[-_]?key|private[-_]?key|secret[-_]?(?:access[-_]?)?key|community|authorization|credential)s?(?:[-_]?(?:string|value|hash))?$'
$script:VsatImportSecretText = @(
    @{ name = 'a PEM private key'; rx = [regex]'-----BEGIN [A-Z ]*PRIVATE KEY-----' }
    @{ name = 'an Authorization value'; rx = [regex]'(?i)\bauthorization"?\s*:\s*"?[^\s",}]' }
    @{ name = 'an AWS access key'; rx = [regex]'AKIA[0-9A-Z]{16}' }
)
# Record readers by source format: { param([string]$Text, $Source) <record hashtables> }.
$script:VsatImportReaders = @{
    json    = { param([string]$Text) ConvertFrom-VsatImportJson -Text $Text }
    csv     = { param([string]$Text) ConvertFrom-VsatImportCsv -Text $Text }
    netbox  = { param([string]$Text, $Source) ConvertFrom-VsatNetBoxExport -Json $Text -SourceId $Source.id }
    redfish = { param([string]$Text, $Source) ConvertFrom-VsatRedfishExport -Json $Text -SourceId $Source.id }
}
# Native exports hold several kinds: each record carries its own kind and the source kind is not
# used. In csv and json a 'kind' column is plain data and never changes the type.
$script:VsatImportNativeFormats = @('netbox', 'redfish')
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

function ConvertFrom-VsatImportNativeJson {
    # A NetBox or Redfish export is one JSON object, kept as ConvertFrom-Json objects (a hashtable
    # copy of a 30 MiB export costs minutes). Checked whole for secrets first, so a password in a
    # field the adapter drops (custom fields, Oem) still rejects the file.
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text, [Parameter(Mandatory)][string]$Format, [Parameter(Mandatory)][string[]]$Keys)
    if (-not (Test-VsatImportJsonDepth $Text)) { throw "JSON nesting is deeper than $($script:VsatImportLimits.maxDepth) levels" }
    $o = $null
    if ($Text.TrimStart([char]0xFEFF, ' ', "`t", "`r", "`n").StartsWith('{')) { try { $o = $Text | ConvertFrom-Json -ErrorAction Stop } catch { $o = $null } }
    if ($o -isnot [System.Management.Automation.PSCustomObject]) { throw "not a $Format export: expected one JSON object keyed by $($Keys -join ', ')" }
    $names = @($o.PSObject.Properties | ForEach-Object { $_.Name })
    $other = @($names | Where-Object { $_ -notin $Keys })
    if ($other.Count) { throw "the $Format export holds $($other[0]), which this build does not read (it reads $($Keys -join ', '))" }
    if (-not $names.Count) { throw "not a $Format export: none of $($Keys -join ', ') is present" }
    # Same rule as Test-VsatImportRecordValue (a secret-named field with a value), as a loop: one
    # function call per value is the slow part on large files. Walked only when the text could hold
    # such a key: a key with a secret word in it, or any \u escape (a key can be spelled with escapes).
    $keyRx = '(?i)(?:passw|pwd|passphrase|secret|token|key|community|authorization|credential)(?:[^"\\]|\\.)*"\s*:'
    if ($Text -notmatch $keyRx -and $Text.IndexOf('\u') -lt 0) { return $o }
    $secretKey = @{}
    $stack = [System.Collections.Generic.Stack[object]]::new()
    $stack.Push(@('', $o))
    while ($stack.Count) {
        $e = $stack.Pop()
        $name = $e[0]; $v = $e[1]
        if ($null -eq $v) { continue }
        if ($v -is [System.Management.Automation.PSCustomObject]) { foreach ($p in $v.PSObject.Properties) { $stack.Push(@($p.Name, $p.Value)) }; continue }
        if (-not $secretKey.ContainsKey($name)) { $secretKey[$name] = $name -match $script:VsatImportSecretField }
        if ($v -is [string]) { if ($v -and $secretKey[$name]) { throw "field '$name' holds a value (secrets are never imported)" }; continue }
        if ($v -is [System.Collections.IList]) { foreach ($i in $v) { $stack.Push(@($name, $i)) }; continue }
        if ($secretKey[$name]) { throw "field '$name' holds a value (secrets are never imported)" }
    }
    return $o
}

# NetBox: the export is one object keyed by API list path, each value the list response as NetBox
# returns it (GET /api/<path>/?limit=0). Record IDs are <type>-<NetBox id>; references use them.
# Only the fields below are kept: URLs name the NetBox server, and comments and custom fields are
# free text. A device role whose slug is a VSAT kind types the device; any other role is dcim-device.
$script:VsatNetBoxLists = @('dcim/sites', 'dcim/racks', 'dcim/devices', 'dcim/power-feeds', 'dcim/power-ports', 'ipam/prefixes')
$script:VsatNetBoxRoleKinds = @('switch', 'firewall', 'ups', 'pdu', 'generator', 'hvac', 'bms')

function ConvertFrom-VsatNetBoxExport {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Json, [string]$SourceId = 'netbox')
    $x = ConvertFrom-VsatImportNativeJson -Text $Json -Format 'netbox' -Keys $script:VsatNetBoxLists
    $obj = [System.Management.Automation.PSCustomObject]
    $list = {
        param([string]$Path)
        $l = $x.$Path
        if ($null -eq $l) { return }
        if ($l -isnot $obj -or $null -eq $l.PSObject.Properties['results']) { throw "$Path is not a NetBox list response (no results array)" }
        $items = @(foreach ($i in $l.results) { $i })
        if ($l.next) { throw "$Path is one page of a longer list (next is set); export it with ?limit=0" }
        if ($null -ne $l.PSObject.Properties['count'] -and [string]$l.count -ne [string]$items.Count) { throw "$Path holds $($items.Count) of $($l.count) objects; export it with ?limit=0" }
        foreach ($i in $items) { if ($i -isnot $obj -or $null -eq $i.id) { throw "$Path holds an entry without id" } }
        $items
    }
    # Plain property chains (null when a level is missing; no strict mode), no helper calls: this
    # loop runs once per object of a file of up to 32 MiB. References {id, ...} become
    # '<type>-<id>'; choice fields {value, label} become value.
    foreach ($o in (& $list 'dcim/sites')) { [ordered]@{ kind = 'site'; id = "site-$($o.id)"; name = $o.name; status = $o.status.value } }
    foreach ($o in (& $list 'dcim/racks')) {
        [ordered]@{ kind = 'rack'; id = "rack-$($o.id)"; name = $o.name; site = $(if ($null -ne $o.site.id) { "site-$($o.site.id)" }); status = $o.status.value; serial = $o.serial; uHeight = $o.u_height }
    }
    foreach ($o in (& $list 'dcim/devices')) {
        # NetBox 4 names it role, NetBox 3 device_role.
        $slug = if ($o.role) { [string]$o.role.slug } else { [string]$o.device_role.slug }
        [ordered]@{
            kind = $(if ($slug -in $script:VsatNetBoxRoleKinds) { $slug } else { 'dcim-device' }); id = "device-$($o.id)"; name = $o.name
            site = $(if ($null -ne $o.site.id) { "site-$($o.site.id)" }); rack = $(if ($null -ne $o.rack.id) { "rack-$($o.rack.id)" }); position = $o.position; status = $o.status.value; role = $(if ($slug) { $slug })
            manufacturer = $o.device_type.manufacturer.name; model = $o.device_type.model; platform = $o.platform.name; serial = $o.serial; primaryIp = $o.primary_ip.address
        }
    }
    foreach ($o in (& $list 'dcim/power-feeds')) {
        [ordered]@{
            kind = 'power-feed'; id = "power-feed-$($o.id)"; name = $o.name; powerPanel = $(if ($null -ne $o.power_panel.id) { "power-panel-$($o.power_panel.id)" }); rack = $(if ($null -ne $o.rack.id) { "rack-$($o.rack.id)" })
            status = $o.status.value; feedType = $o.type.value; supply = $o.supply.value; phase = $o.phase.value; voltage = $o.voltage; amperage = $o.amperage
        }
    }
    foreach ($o in (& $list 'dcim/power-ports')) {
        # A connected port is a feeds-power edge from the feed, or from the PDU that owns the outlet,
        # to the port's device. NetBox 3.3+ lists connected_endpoints, older versions one endpoint.
        $many = $null -ne $o.PSObject.Properties['connected_endpoints']
        $eps = @(if ($many) { foreach ($e in $o.connected_endpoints) { if ($null -ne $e) { $e } } } elseif ($o.connected_endpoint) { $o.connected_endpoint })
        if (-not $eps.Count) { continue }
        $type = if ($many) { [string]$o.connected_endpoints_type } else { [string]$o.connected_endpoint_type }
        if ($null -eq $o.device.id) { throw "dcim/power-ports: port $($o.id) names no device" }
        for ($i = 0; $i -lt $eps.Count; $i++) {
            $fromId = switch ($type) { 'dcim.powerfeed' { "power-feed-$($eps[$i].id)" } 'dcim.poweroutlet' { "device-$($eps[$i].device.id)" } default { throw "dcim/power-ports: port $($o.id) is connected to '$type', not a power feed or outlet" } }
            if ($fromId -match '-$') { throw "dcim/power-ports: port $($o.id) has an endpoint without id" }
            [ordered]@{ kind = 'dependency'; id = "power-port-$($o.id)$(if ($eps.Count -gt 1) { "-$($i + 1)" })"; from = "import:${SourceId}:$fromId"; to = "import:${SourceId}:device-$($o.device.id)"; type = 'feeds-power'; port = $o.name }
        }
    }
    foreach ($o in (& $list 'ipam/prefixes')) {
        # NetBox 4.2 replaced prefix.site with a scope.
        $site = if ($null -ne $o.site.id) { "site-$($o.site.id)" } elseif ($o.scope_type -eq 'dcim.site' -and $null -ne $o.scope_id) { "site-$($o.scope_id)" } else { $null }
        [ordered]@{ kind = 'prefix'; id = "prefix-$($o.id)"; name = $o.prefix; site = $site; vlan = $o.vlan.vid; status = $o.status.value; role = $o.role.slug }
    }
}

# Redfish: the export is one object with the Managers, Systems and Chassis collections, members
# expanded (GET /redfish/v1/<collection>?$expand=.($levels=2) on the BMC, so manager Ethernet
# interfaces are included). Record IDs are manager-|system-|chassis-<last @odata.id segment>.
$script:VsatRedfishCollections = [ordered]@{ Managers = 'manager'; Systems = 'system'; Chassis = 'chassis' }

function Get-VsatRedfishRecordId {
    # '/redfish/v1/Systems/1' -> 'system-1'; $null for anything that is not a member of the three collections.
    param([string]$ODataId)
    $seg = @($ODataId.TrimEnd('/').Split('/'))
    if ($seg.Count -lt 2 -or -not $script:VsatRedfishCollections.Contains($seg[-2])) { return $null }
    return "$($script:VsatRedfishCollections[$seg[-2]])-$($seg[-1])"
}

function ConvertFrom-VsatRedfishExport {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Json, [string]$SourceId = 'redfish')
    $x = ConvertFrom-VsatImportNativeJson -Text $Json -Format 'redfish' -Keys @($script:VsatRedfishCollections.Keys)
    $obj = [System.Management.Automation.PSCustomObject]
    $members = @{}
    foreach ($c in @($script:VsatRedfishCollections.Keys)) {
        $col = $x.$c
        if ($null -eq $col) { $members[$c] = @(); continue }
        if ($col -isnot $obj -or $null -eq $col.PSObject.Properties['Members']) { throw "$c is not a Redfish collection (no Members)" }
        $m = @(foreach ($i in $col.Members) { $i })
        $count = $col.PSObject.Properties['Members@odata.count']
        if ($null -ne $count -and [string]$count.Value -ne [string]$m.Count) { throw "$c holds $($m.Count) of $($count.Value) members; export the whole collection" }
        foreach ($i in $m) {
            if ($i -isnot $obj -or -not $i.'@odata.id') { throw "$c holds a member without @odata.id" }
            if (@($i.PSObject.Properties).Count -lt 2) { throw "$c is not expanded (members are links only); export it with `$expand" }
            if ((Get-VsatRedfishRecordId $i.'@odata.id') -notlike "$($script:VsatRedfishCollections[$c])-*") { throw "$c holds $($i.'@odata.id'), which is not one of its members" }
        }
        $members[$c] = $m
    }
    $links = { param($o, [string]$Name) @(foreach ($l in @(Get-VsatProp $o "Links.$Name" @())) { if ($l -is $obj -and $l.'@odata.id') { Get-VsatRedfishRecordId $l.'@odata.id' } }) | Where-Object { $_ } }
    # Name is left out: it is a fixed label ('System', 'Manager') that -Redact would then replace
    # everywhere in the report. Without a host name the asset is named by its ID.
    $status = { param($o) [ordered]@{ health = (Get-VsatProp $o 'Status.Health'); state = (Get-VsatProp $o 'Status.State') } }
    # manages edges, deduplicated: a manager lists what it manages, and each system or chassis lists its managers.
    $edges = [ordered]@{}
    foreach ($o in $members['Managers']) {
        $id = Get-VsatRedfishRecordId $o.'@odata.id'
        foreach ($t in @(@(& $links $o 'ManagerForServers') + @(& $links $o 'ManagerForChassis'))) { $edges["$id>$t"] = @($id, $t) }
        # Host name, MAC and IPv4 of the manager's own interfaces (FQDN is left out: redaction maps
        # names, not domains).
        $nics = @(foreach ($n in @(Get-VsatProp $o 'EthernetInterfaces.Members' @())) { if ($n -is $obj -and @($n.PSObject.Properties).Count -gt 1) { $n } })
        $hostName = @($nics | ForEach-Object { [string]$_.HostName } | Where-Object { $_ })[0]
        [ordered]@{
            kind = 'bmc'; id = $id; name = $hostName; managerType = $o.ManagerType; model = $o.Model
            firmwareVersion = $o.FirmwareVersion; uuid = $o.UUID; serial = $o.SerialNumber; status = (& $status $o)
            network = @(foreach ($n in $nics) { [ordered]@{ macAddress = $n.MACAddress; ipv4 = @(foreach ($a in @($n.IPv4Addresses)) { if ($a -is $obj -and $a.Address) { [string]$a.Address } }) } })
        }
    }
    foreach ($o in $members['Systems']) {
        $id = Get-VsatRedfishRecordId $o.'@odata.id'
        foreach ($m in (& $links $o 'ManagedBy')) { $edges["$m>$id"] = @($m, $id) }
        [ordered]@{
            kind = 'dcim-device'; id = $id; name = $o.HostName; redfishType = 'ComputerSystem'
            manufacturer = $o.Manufacturer; model = $o.Model; serial = $o.SerialNumber; uuid = $o.UUID; biosVersion = $o.BiosVersion; powerState = $o.PowerState; status = (& $status $o)
        }
    }
    foreach ($o in $members['Chassis']) {
        $id = Get-VsatRedfishRecordId $o.'@odata.id'
        foreach ($m in (& $links $o 'ManagedBy')) { $edges["$m>$id"] = @($m, $id) }
        [ordered]@{ kind = 'dcim-device'; id = $id; redfishType = 'Chassis'; chassisType = $o.ChassisType; manufacturer = $o.Manufacturer; model = $o.Model; serial = $o.SerialNumber; status = (& $status $o) }
    }
    # Evidence keeps the 2.x relationship name: manages, BMC -> system (the twin reads it as managed-by).
    foreach ($e in $edges.Values) { [ordered]@{ kind = 'dependency'; id = "manages-$($e[0])-$($e[1])"; from = "import:${SourceId}:$($e[0])"; to = "import:${SourceId}:$($e[1])"; type = 'manages' } }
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
    param([Parameter(Mandatory)]$Source, [Parameter(Mandatory)][string]$Dir, [string]$TrustedSigners)
    try {
        $full = Resolve-VsatImportFile -Dir $Dir -File $Source.file
        if ((Get-Item -LiteralPath $full).Length -gt $script:VsatImportLimits.maxBytes) { throw 'the file is larger than 32 MiB' }
        # D6: an attestation may carry <file>.sig; a signature that does not verify rejects the file.
        $signature = if ($Source.kind -eq 'attestation') { Test-VsatAttestationSignature -Path $full -TrustedSigners $TrustedSigners } else { $null }
        $reader = $script:VsatImportReaders[$Source.format]
        if (-not $reader) { throw "format $($Source.format) has no reader in this build" }
        $text = [IO.File]::ReadAllText($full)
        # The matched text is never echoed: it may be the secret itself.
        foreach ($s in $script:VsatImportSecretText) { if ($s.rx.IsMatch($text)) { throw "the file holds $($s.name) (secrets are never imported)" } }
        $records = @(& $reader $text $Source)
        $text = $null
        if ($records.Count -gt $script:VsatImportLimits.maxRows) { throw "more than $($script:VsatImportLimits.maxRows) rows" }
        $relTypes = @((Get-VsatImportSchema)['$defs'].record.properties.type.enum)
        $ids = @{}
        $secretKey = @{}
        $n = 0
        $native = $Source.format -in $script:VsatImportNativeFormats
        foreach ($r in $records) {
            $n++
            $kind = if ($native) { [string]$r['kind'] } else { $Source.kind }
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
            if ($kind -eq 'redundancy-group') {
                # Read by Get-VsatImpact (Task 9a) and the twin: facts.import.value.mode 'all'|'any' and
                # .members, an array of component IDs (a CSV cell lists them separated by ';').
                $r['mode'] = ([string]$r['mode']).Trim().ToLowerInvariant()
                if ($r['mode'] -notin @('all', 'any')) { throw "record ${n}: a redundancy-group needs mode all or any" }
                if ($r['members'] -is [string]) { $r['members'] = @(([string]$r['members']).Split(';') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
                $r['members'] = @(@($r['members']) | Where-Object { $_ -is [string] -and $_ })
                if (-not $r['members'].Count) { throw "record ${n}: a redundancy-group needs members" }
            }
            if ($kind -in $script:VsatImportEdgeKinds) {
                if (-not $r['from'] -or -not $r['to']) { throw "record ${n}: a $kind needs from and to" }
                if ($kind -eq 'dependency' -and $r['type'] -and [string]$r['type'] -notin $relTypes) { throw "record ${n}: unknown dependency type '$($r['type'])'" }
            }
        }
        return @{ records = $records; signature = $signature }
    }
    catch { return @{ error = $_.Exception.Message } }
}

function Add-VsatImportRecords {
    # Adds the checked records of one source: things become assets import:<sourceId>:<id> of type
    # <kind>; dependency and observed-flow records become relationships. Returns the count added.
    param([Parameter(Mandatory)]$Evidence, [Parameter(Mandatory)]$Source, [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Records, [string]$Signature)
    $ns = "import:$($Source.id)"
    $now = Get-VsatUtcNow
    $native = $Source.format -in $script:VsatImportNativeFormats
    foreach ($r in $Records) {
        $kind = if ($native) { [string]$r['kind'] } else { $Source.kind }
        $prov = [ordered]@{
            sourceId = $Source.id; recordId = [string]$r['id']; collectedUtc = $Source.collectedUtc
            validUntil = $(if ($r['validUntil']) { ConvertTo-VsatImportUtc $r['validUntil'] } else { $null })
            confidence = $(if ($kind -eq 'attestation') { 'declared' } else { 'imported' })
            owner = $(if ($r['owner']) { [string]$r['owner'] } else { $Source.owner }); approvedBy = $Source.approvedBy
        }
        if ($kind -eq 'attestation') { $prov.signature = $(if ($Signature) { $Signature } else { 'unsigned' }) }
        if ($kind -in $script:VsatImportEdgeKinds) {
            $type = if ($kind -eq 'observed-flow') { 'observed-flow' } elseif ($r['type']) { [string]$r['type'] } else { 'depends' }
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
            id = $id; type = $kind; name = $(if ($r['name']) { [string]$r['name'] } else { $id }); endpoint = $ns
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
    param([Parameter(Mandatory)]$Evidence, [Parameter(Mandatory)][string]$Path, [string]$TrustedSigners)
    $manifest = Read-VsatImportManifest -Path $Path
    $vsatImpSigners = $TrustedSigners
    # Add-VsatAsset dedupes on this index; rebuild it so it matches this evidence.
    $script:VsatAssetIndex = @{}; foreach ($x in $Evidence.assets) { $script:VsatAssetIndex[$x.id] = $x }
    if ($script:VsatProgress) { $script:VsatProgress.totalSteps += $manifest.sources.Count }
    $sources = [System.Collections.Generic.List[object]]::new()
    foreach ($vsatImpSrc in $manifest.sources) {
        Write-VsatLog -Source 'import' -Message "Importing $($vsatImpSrc.kind) records from $($vsatImpSrc.file) (source $($vsatImpSrc.id))"
        Invoke-VsatCollector -Evidence $Evidence -Name "import:$($vsatImpSrc.id)" -Endpoint $vsatImpSrc.file -Affects @($vsatImpSrc.kind) -Script {
            $vsatImpRead = Read-VsatImportSource -Source $vsatImpSrc -Dir $manifest.dir -TrustedSigners $vsatImpSigners
            if ($vsatImpRead.error) { return @{ count = 0; status = 'error'; error = "file rejected: $($vsatImpRead.error)" } }
            return @{ count = (Add-VsatImportRecords -Evidence $Evidence -Source $vsatImpSrc -Records $vsatImpRead.records -Signature $vsatImpRead.signature) }
        }
        $rec = $Evidence.collection.collectors[$Evidence.collection.collectors.Count - 1]
        $s = [ordered]@{}
        foreach ($k in $vsatImpSrc.Keys) { $s[$k] = $vsatImpSrc[$k] }
        $s.status = $rec.status; $s.records = $rec.objectCount; $s.error = $rec.error
        $sources.Add($s)
    }
    $Evidence.import = [ordered]@{ format = $manifest.format; sources = $sources.ToArray(); reconcile = @($manifest.reconcile) }
    $Evidence.importCandidates = @(Get-VsatImportCandidates -Evidence $Evidence)
}

function Get-VsatImportCandidates {
    # Imported records from different sources with the same serial number or UUID may be one thing.
    # They are listed for the operator to approve in import.json reconcile, never merged (R36), and
    # never matched on IP address or name. A value shared by more than 8 records (a placeholder such
    # as 'Not Specified') is no identity and is skipped.
    param([Parameter(Mandatory)]$Evidence)
    $approved = @{}
    foreach ($r in @(Get-VsatProp $Evidence 'import.reconcile' @())) { $approved["$($r.a)|$($r.b)"] = $true; $approved["$($r.b)|$($r.a)"] = $true }
    $groups = [ordered]@{}
    foreach ($a in $Evidence.assets) {
        if (-not ([string]$a.id).StartsWith('import:') -or -not $a.Contains('provenance')) { continue }
        $v = Get-VsatProp $a 'facts.import.value' $null
        if ($v -isnot [System.Collections.IDictionary]) { continue }
        foreach ($b in @(@{ basis = 'uuid'; value = $v['uuid'] }, @{ basis = 'serial'; value = $(if ($v['serial']) { $v['serial'] } else { $v['serialNumber'] }) })) {
            $norm = ([string]$b.value).Trim().ToUpperInvariant()
            $bare = $norm -replace '[^A-Z0-9]', ''
            if ($bare.Length -lt 4 -or $bare -match '^(.)\1*$' -or $bare -in @('NOTSPECIFIED', 'TOBEFILLEDBYOEM', 'DEFAULTSTRING', 'UNKNOWN', 'NONE', 'NOTAVAILABLE', '0123456789')) { continue }
            $k = "$($b.basis)|$norm"
            if (-not $groups.Contains($k)) { $groups[$k] = [System.Collections.Generic.List[object]]::new() }
            $groups[$k].Add(@{ id = [string]$a.id; source = [string]$a.provenance.sourceId; basis = $b.basis })
        }
    }
    $seen = @{}
    foreach ($k in @($groups.Keys | Sort-Object)) {
        $g = @($groups[$k] | Sort-Object { $_.id })
        if ($g.Count -lt 2 -or $g.Count -gt 8) { continue }
        for ($i = 0; $i -lt $g.Count; $i++) {
            for ($j = $i + 1; $j -lt $g.Count; $j++) {
                if ($g[$i].source -eq $g[$j].source -or $seen.ContainsKey("$($g[$i].id)|$($g[$j].id)")) { continue }
                $seen["$($g[$i].id)|$($g[$j].id)"] = $true
                [ordered]@{ a = $g[$i].id; b = $g[$j].id; basis = $g[$i].basis; status = $(if ($approved.ContainsKey("$($g[$i].id)|$($g[$j].id)")) { 'approved' } else { 'proposed' }) }
            }
        }
    }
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
    beforeAnalysis = { param($A, $Evidence) Import-VsatFacilityEvidence -Evidence $Evidence -Path ([string]$A.ImportEvidence) -TrustedSigners ([string]$A.TrustedSigners) }
}

#endregion Facility and inventory import
