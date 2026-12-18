#region Dependency twin (v3)

# A separate layer over the evidence: collected virtual estate plus imported facility, network,
# identity and backup records, joined by typed dependency edges. It shares node IDs with the
# blast-radius graph (evidence asset IDs) but never enters it (plan C5). Read-only: it reads the
# evidence and builds new objects. Nothing is merged on IP address or name; two records merge only
# on an approved reconcile entry whose uuid or serial values match (R36).
#
# Edges read as English, source <kind> target: "vm runs-on host", "service depends-on vm",
# "pdu feeds-power host", "crac cools host", "host managed-by bmc", "vm backed-up-by vault",
# "identity-group authorized-for bms". For feeds-power and cools the provider is the source;
# for every other dependency kind the provider is the target.

# Evidence relationship type -> twin edge kind (plan C4). 'manages A->B' becomes 'managed-by B->A'.
# contains, uplink, neighbor, member-of and applies-to are not twin edges.
$script:VsatTwinEdgeKinds = @{
    'runs-on' = 'runs-on'; 'depends' = 'depends-on'; 'stores' = 'depends-on'; 'connects' = 'depends-on'
    'manages' = 'managed-by'; 'routes' = 'routes'; 'enforces' = 'enforces'
    'feeds-power' = 'feeds-power'; 'cools' = 'cools'; 'backed-up-by' = 'backed-up-by'
    'authorized-for' = 'authorized-for'; 'observed-flow' = 'observed-flow'
}
# authorized-for only from identity records, never from connectivity (R34).
$script:VsatTwinIdentityKinds = @('identity-group', 'identity-member')
$script:VsatTwinCriticalityRank = @{ critical = 0; high = 1; medium = 2; low = 3 }

function New-VsatTwin {
    # Returns @{ nodes; edges; sites; redundancyGroups; services; gaps; conflicts; truncated; totals }.
    # Nodes and edges are sorted by id, so the same evidence gives the same twin in any order.
    param([Parameter(Mandatory)]$Evidence, [hashtable]$Bounds = @{ maxNodes = 200000; maxEdges = 1000000 })
    $maxNodes = [int]$Bounds.maxNodes; $maxEdges = [int]$Bounds.maxEdges
    $truncated = $false
    $nodes = @{}
    $assetOf = @{}
    $basisOf = @{}
    $gaps = [System.Collections.Generic.List[object]]::new()
    $runUtc = Get-VsatProp $Evidence 'run.startedUtc' $null
    foreach ($a in $Evidence.assets) {
        if ($nodes.Count -ge $maxNodes) { $truncated = $true; break }
        $id = [string]$a['id']
        if ($nodes.ContainsKey($id)) { continue }
        $prov = $a['provenance']
        $rec = $null
        if ($prov) {
            $f = $a['facts']; if ($f -and $f['import']) { $rec = $f['import']['value'] }
            $status = if ($prov['confidence'] -eq 'declared') { 'declared' } else { 'imported' }
        }
        else { $status = 'observed' }
        $zone = $a['zone']; if (-not $zone -and $rec) { $zone = $rec['zone'] }
        $crit = $a['criticality']; if (-not $crit -and $rec) { $crit = $rec['criticality'] }
        $site = $a['site']; if (-not $site -and $rec) { $site = $rec['site'] }
        $n = [ordered]@{
            id = $id; kind = [string]$a['type']; name = [string]$a['name']
            site = $(if ($site) { [string]$site } else { $null }); zone = $(if ($zone) { [string]$zone } else { $null })
            criticality = $(if ($crit) { ([string]$crit).ToLowerInvariant() } else { $null })
            status = $status; confidence = $(if ($prov) { [string]$prov['confidence'] } else { 'observed' })
            sourceRecordId = $(if ($prov) { $prov['recordId'] } else { $null })
            collectedUtc = $(if ($prov) { $prov['collectedUtc'] } else { $a['observedUtc'] })
            validUntil = $(if ($prov) { $prov['validUntil'] } else { $null })
            owner = $(if ($prov) { $prov['owner'] } else { $null })
        }
        $nodes[$id] = $n
        $assetOf[$id] = $a
        # Stable identity values for reconcile and conflicts. biosUuid is left out: clones share it.
        $u = ''; $sn = ''
        foreach ($src in $rec, $a['props']) {
            if ($src -isnot [System.Collections.IDictionary]) { continue }
            foreach ($k in 'uuid', 'instanceUuid') { if (-not $u -and $src[$k]) { $u = ([string]$src[$k]).Trim().ToLowerInvariant() } }
            foreach ($k in 'serial', 'serialNumber') { if (-not $sn -and $src[$k]) { $sn = ([string]$src[$k]).Trim() } }
        }
        if ($u -or $sn) { $basisOf[$id] = @{ uuid = $u; serial = $sn } }
    }

    # Approved reconcile pairs merge only when both records carry the same basis value.
    $alias = @{}
    foreach ($r in @(Get-VsatProp $Evidence 'import.reconcile' @())) {
        $a = [string]$r['a']; $b = [string]$r['b']; $basis = [string]$r['basis']
        while ($alias.ContainsKey($a)) { $a = $alias[$a] }
        while ($alias.ContainsKey($b)) { $b = $alias[$b] }
        if ($a -eq $b) { continue }
        if (-not $nodes.ContainsKey($a) -or -not $nodes.ContainsKey($b)) { $gaps.Add([ordered]@{ kind = 'reconcile-not-applied'; nodeId = $(if ($nodes.ContainsKey($a)) { $b } else { $a }); reason = "reconcile $($r['a']) / $($r['b']): a record is not in the evidence" }); continue }
        $va = if ($basisOf.ContainsKey($a)) { $basisOf[$a][$basis] } else { '' }
        $vb = if ($basisOf.ContainsKey($b)) { $basisOf[$b][$basis] } else { '' }
        if (-not $va -or $va -ne $vb) { $gaps.Add([ordered]@{ kind = 'reconcile-not-applied'; nodeId = $b; reason = "reconcile $($r['a']) / $($r['b']): the $basis values are missing or differ, so the records stay separate" }); continue }
        $alias[$b] = $a
        $na = $nodes[$a]
        $na.merged = @(@($na['merged'] | Where-Object { $_ }) + $b + @($nodes[$b]['merged'] | Where-Object { $_ }))
        $na.mergeBasis = $basis
        $nodes.Remove($b)
    }

    # Same uuid or serial without an approved reconcile: separate nodes, flagged as a conflict.
    $conflicts = [System.Collections.Generic.List[object]]::new()
    $byValue = @{}
    foreach ($id in @($basisOf.Keys)) {
        if (-not $nodes.ContainsKey($id)) { continue }
        foreach ($field in 'uuid', 'serial') {
            $v = $basisOf[$id][$field]
            if (-not $v) { continue }
            $k = "$field|$v"
            if (-not $byValue.ContainsKey($k)) { $byValue[$k] = [System.Collections.Generic.List[string]]::new() }
            $byValue[$k].Add($id)
        }
    }
    $valueKeys = [string[]]@($byValue.Keys)
    [Array]::Sort($valueKeys, [StringComparer]::Ordinal)
    foreach ($k in $valueKeys) {
        $ids = [string[]]$byValue[$k].ToArray()
        if ($ids.Count -lt 2) { continue }
        [Array]::Sort($ids, [StringComparer]::Ordinal)
        $field = $k.Split('|')[0]
        foreach ($id in $ids) { $nodes[$id].conflict = [ordered]@{ with = @($ids | Where-Object { $_ -ne $id }); field = $field } }
        for ($i = 1; $i -lt $ids.Count; $i++) { $conflicts.Add([ordered]@{ a = $ids[0]; b = $ids[$i]; field = $field }) }
    }

    # Edges. IDs equal Get-VsatGraphEdgeId; inlined with one hash object (100k calls cost minutes).
    $edges = @{}
    $tie = @{}
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $utf8 = [System.Text.Encoding]::UTF8
    $plain = [regex]'^[\x20\x21\x23-\x5B\x5D-\x7E]*$'
    try {
        foreach ($r in $Evidence.relationships) {
            $type = [string]$r['type']
            $kind = $script:VsatTwinEdgeKinds[$type]
            if (-not $kind) { continue }
            if ($type -eq 'manages') { $src = [string]$r['target']; $tgt = [string]$r['source'] } else { $src = [string]$r['source']; $tgt = [string]$r['target'] }
            while ($alias.ContainsKey($src)) { $src = $alias[$src] }
            while ($alias.ContainsKey($tgt)) { $tgt = $alias[$tgt] }
            $props = $r['props']
            $imported = ([string]$r['provenance']).StartsWith('import:')
            $recId = if ($imported -and $props) { $props['recordId'] } else { $null }
            $relText = "$type|$($r['source'])|$($r['target'])"
            if ($kind -eq 'authorized-for' -and -not ($nodes.ContainsKey($src) -and $nodes[$src].kind -in $script:VsatTwinIdentityKinds)) {
                $gaps.Add([ordered]@{ kind = 'authorization-not-from-identity'; nodeId = $src; reason = "authorized-for from $src dropped: only identity-group or identity-member records grant authorization"; sourceRecordId = $recId })
                continue
            }
            if ($src -eq $tgt) { continue }
            $unknown = $false
            if (-not $nodes.ContainsKey($src)) { $unknown = $true; $src = Add-VsatTwinUnknownNode -Nodes $nodes -Name $src -Via $relText -RecordId $recId -MaxNodes $maxNodes }
            if (-not $nodes.ContainsKey($tgt)) { $unknown = $true; $tgt = Add-VsatTwinUnknownNode -Nodes $nodes -Name $tgt -Via $relText -RecordId $recId -MaxNodes $maxNodes }
            if (-not $src -or -not $tgt) { $truncated = $true; continue }
            if ($unknown) { $status = 'unknown' }
            elseif ($imported) { $status = if (($props -and $props['confidence'] -eq 'declared') -or ($props -and $props['record'] -and $props['record']['confidence'] -eq 'declared')) { 'declared' } else { 'imported' } }
            elseif ($r['confidence'] -eq 'inferred') { $status = 'unknown' }
            else { $status = 'observed' }
            $s = "$src|$kind|$tgt"
            $j = if ($plain.IsMatch($s)) { '"' + $s + '"' } else { ConvertTo-VsatJsonString $s }
            $id = 'E-' + [BitConverter]::ToString($sha.ComputeHash($utf8.GetBytes($j)), 0, 8).Replace('-', '').ToLowerInvariant()
            $tk = "$relText|$recId"
            if ($edges.ContainsKey($id)) {
                # Two relationships with the same source, kind and target: keep one, chosen by content.
                if ([string]::CompareOrdinal($tk, $tie[$id]) -ge 0) { continue }
            }
            elseif ($edges.Count -ge $maxEdges) { $truncated = $true; continue }
            $edges[$id] = [ordered]@{
                id = $id; source = $src; target = $tgt; kind = $kind; status = $status
                confidence = $(if ($imported -and $props) { [string]$props['confidence'] } else { [string]$r['confidence'] })
                sourceRecordId = $recId
                collectedUtc = $(if ($imported -and $props) { $props['collectedUtc'] } else { $runUtc })
                validUntil = $(if ($imported -and $props) { $props['validUntil'] } else { $null })
                owner = $(if ($imported -and $props) { $props['owner'] } else { $null })
                relationship = $relText
            }
            $tie[$id] = $tk
        }
    }
    finally { $sha.Dispose() }

    $groups = [System.Collections.Generic.List[object]]::new()
    $services = [System.Collections.Generic.List[object]]::new()
    $siteCount = @{}
    $nodeIds = [string[]]@($nodes.Keys)
    [Array]::Sort($nodeIds, [StringComparer]::Ordinal)
    foreach ($id in $nodeIds) {
        $n = $nodes[$id]
        if ($n.site) { $siteCount[$n.site] = [int]$siteCount[$n.site] + 1 }
        if ($n.kind -eq 'unknown') { $gaps.Add([ordered]@{ kind = 'missing-dependency'; nodeId = $id; reason = "'$($n.name)' is named by a relationship but is not in the evidence"; sourceRecordId = $n.sourceRecordId }) }
        if ($n.kind -eq 'site' -and $n.sourceRecordId -and -not $siteCount.ContainsKey([string]$n.sourceRecordId)) { $siteCount[[string]$n.sourceRecordId] = 0 }
        if ($n.kind -notin @('redundancy-group', 'service') -or -not $assetOf.ContainsKey($id)) { continue }
        $rec = Get-VsatProp $assetOf[$id] 'facts.import.value' $null
        if ($n.kind -eq 'redundancy-group' -and $rec) {
            $members = @(foreach ($m in @($rec['members'])) {
                    $m = [string]$m
                    while ($alias.ContainsKey($m)) { $m = $alias[$m] }
                    if (-not $nodes.ContainsKey($m)) { $gaps.Add([ordered]@{ kind = 'unknown-member'; nodeId = $id; reason = "redundancy group member '$m' is not in the evidence" }) }
                    $m
                })
            $groups.Add([ordered]@{ id = $id; mode = [string]$rec['mode']; members = $members })
        }
        if ($n.kind -eq 'service') {
            $services.Add([ordered]@{ id = $id; name = $n.name; criticality = $n.criticality; owner = $n.owner; rto = $(if ($rec -and $rec['rto']) { [string]$rec['rto'] } else { $null }); rpo = $(if ($rec -and $rec['rpo']) { [string]$rec['rpo'] } else { $null }) })
        }
    }
    $siteNames = [string[]]@($siteCount.Keys)
    [Array]::Sort($siteNames, [StringComparer]::Ordinal)
    $edgeIds = [string[]]@($edges.Keys)
    [Array]::Sort($edgeIds, [StringComparer]::Ordinal)
    $gapList = @($gaps | Sort-Object -Property @{ e = { [string]$_.kind } }, @{ e = { [string]$_.nodeId } }, @{ e = { [string]$_.reason } })
    return [ordered]@{
        nodes            = @(foreach ($id in $nodeIds) { $nodes[$id] })
        edges            = @(foreach ($id in $edgeIds) { $edges[$id] })
        sites            = @(foreach ($s in $siteNames) { [ordered]@{ name = $s; nodes = $siteCount[$s] } })
        redundancyGroups = $groups.ToArray()
        services         = $services.ToArray()
        gaps             = $gapList
        conflicts        = $conflicts.ToArray()
        truncated        = $truncated
        totals           = [ordered]@{ nodes = $nodeIds.Count; edges = $edgeIds.Count }
        bounds           = [ordered]@{ maxNodes = $maxNodes; maxEdges = $maxEdges }
    }
}

function Add-VsatTwinUnknownNode {
    # A relationship end that matches no evidence asset: node unknown:<name>. Returns the node id, or
    # $null when maxNodes is reached. When several relationships name it, via is the ordinal first,
    # so evidence order never changes the twin.
    param($Nodes, [string]$Name, [string]$Via, $RecordId, [int]$MaxNodes)
    $uid = "unknown:$Name"
    if ($Nodes.ContainsKey($uid)) {
        $n = $Nodes[$uid]
        if ([string]::CompareOrdinal("$Via|$RecordId", "$($n.via)|$($n.sourceRecordId)") -lt 0) { $n.via = $Via; $n.sourceRecordId = $RecordId }
        return $uid
    }
    if ($Nodes.Count -ge $MaxNodes) { return $null }
    $Nodes[$uid] = [ordered]@{ id = $uid; kind = 'unknown'; name = $Name; site = $null; zone = $null; criticality = $null; status = 'unknown'; confidence = 'unknown'; sourceRecordId = $RecordId; collectedUtc = $null; validUntil = $null; owner = $null; via = $Via }
    return $uid
}

function Get-VsatTwinProjection {
    # The report view's share of the twin (Task 8): at most MaxNodes nodes and MaxEdges edges.
    # Order: services by criticality, then what each depends on (breadth first), then every other
    # node by criticality and id. totals and truncated say what was left out; twin.json has it all.
    param([Parameter(Mandatory)]$Twin, [int]$MaxNodes = 2000, [int]$MaxEdges = 5000, [int]$MaxNotes = 1000)
    $rank = { param($c) $x = $script:VsatTwinCriticalityRank[[string]$c]; if ($null -eq $x) { 4 } else { $x } }
    $byId = @{}; foreach ($n in $Twin.nodes) { $byId[$n.id] = $n }
    # Provider of each edge: the target, except feeds-power and cools where the source provides.
    $providers = @{}
    foreach ($e in $Twin.edges) {
        if ($e.kind -in @('feeds-power', 'cools')) { $from = $e.target; $to = $e.source } else { $from = $e.source; $to = $e.target }
        if (-not $providers.ContainsKey($from)) { $providers[$from] = [System.Collections.Generic.List[string]]::new() }
        $providers[$from].Add($to)
    }
    $picked = [System.Collections.Generic.List[string]]::new()
    $seen = @{}
    $svc = @($Twin.services | Sort-Object -Property @{ e = { & $rank $_.criticality } }, @{ e = { [string]$_.id } })
    foreach ($s in $svc) {
        $queue = [System.Collections.Generic.Queue[string]]::new()
        $queue.Enqueue([string]$s.id)
        while ($queue.Count -and $picked.Count -lt $MaxNodes) {
            $id = $queue.Dequeue()
            if ($seen.ContainsKey($id) -or -not $byId.ContainsKey($id)) { continue }
            $seen[$id] = $true; $picked.Add($id)
            if ($providers.ContainsKey($id)) { foreach ($p in $providers[$id]) { if (-not $seen.ContainsKey($p)) { $queue.Enqueue($p) } } }
        }
    }
    if ($picked.Count -lt $MaxNodes) {
        # Rank digit plus id, sorted ordinal: Sort-Object with script blocks is slow on 10k nodes.
        $keys = [string[]]@(foreach ($n in $Twin.nodes) { [string](& $rank $n.criticality) + '|' + $n.id })
        [Array]::Sort($keys, [StringComparer]::Ordinal)
        foreach ($k in $keys) {
            if ($picked.Count -ge $MaxNodes) { break }
            $id = $k.Substring(2)
            if (-not $seen.ContainsKey($id)) { $seen[$id] = $true; $picked.Add($id) }
        }
    }
    $edgesOut = [System.Collections.Generic.List[object]]::new()
    foreach ($e in $Twin.edges) {
        if ($edgesOut.Count -ge $MaxEdges) { break }
        if ($seen.ContainsKey($e.source) -and $seen.ContainsKey($e.target)) { $edgesOut.Add($e) }
    }
    $totalEdges = @($Twin.edges).Count
    return [ordered]@{
        status           = 'ok'
        label            = 'Imported records are the customer declaration, not observed by VSAT.'
        nodes            = @(foreach ($id in $picked) { $byId[$id] })
        edges            = $edgesOut.ToArray()
        sites            = @($Twin.sites)
        redundancyGroups = @($Twin.redundancyGroups)
        services         = @($Twin.services)
        gaps             = @($Twin.gaps | Select-Object -First $MaxNotes)
        conflicts        = @($Twin.conflicts | Select-Object -First $MaxNotes)
        truncated        = [bool]($Twin.truncated -or $picked.Count -lt $Twin.totals.nodes -or $edgesOut.Count -lt $totalEdges -or @($Twin.gaps).Count -gt $MaxNotes -or @($Twin.conflicts).Count -gt $MaxNotes)
        totals           = [ordered]@{ nodes = $Twin.totals.nodes; edges = $Twin.totals.edges; gaps = @($Twin.gaps).Count; conflicts = @($Twin.conflicts).Count; twinTruncated = [bool]$Twin.truncated }
        shown            = [ordered]@{ nodes = $picked.Count; edges = $edgesOut.Count }
    }
}

function Get-VsatTwin {
    # The full twin of this results object: the one the twin analyzer built, or a new build.
    # Task 9 (scenarios) and the twin.json writer read it here.
    param([Parameter(Mandatory)]$Evidence, $Results)
    if ($script:VsatTwinLast -and $Results -and [object]::ReferenceEquals($script:VsatTwinLast.results, $Results)) { return $script:VsatTwinLast.twin }
    return (New-VsatTwin -Evidence $Evidence)
}

$script:VsatAnalyzers.Add(@{ name = 'twin'; order = 20; run = {
            param($Evidence, $Results, $Eval, $Graph, $Blast)
            $t = New-VsatTwin -Evidence $Evidence
            $script:VsatTwinLast = @{ results = $Results; twin = $t }
            $Results.analysis.twin = Get-VsatTwinProjection -Twin $t
        }
    })
$script:VsatOutputWriters.Add(@{ name = 'twin.json'; order = 20; write = { param($Evidence, $Results) ConvertTo-VsatJson (Get-VsatTwin -Evidence $Evidence -Results $Results) } })

#endregion Dependency twin
