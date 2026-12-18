#region Scenario solver (v3)

# Offline what-if over the dependency twin (72-Twin) and the imported firewall policy. Nothing here
# touches a target or changes the twin: it reads the twin, the evidence and the blast-radius entry
# points and builds new objects. Every result is labeled simulated; impact is known, possible or
# unknown, never a probability.
#
# Dependency states rank alive < unknown < lost. Removed nodes (and removed edges) are lost. An edge
# carries its provider's state to the consumer; a declared or unknown edge, and every cools edge,
# turns a lost provider into unknown (cooling loss is always possible, pending facility review).
# A consumer combines its providers:
#   plain providers (AND)          lost when any is lost, alive when all are alive, else unknown
#   members of a declared any group (OR)  lost when all members are lost, alive when one is alive
#   members of a declared all group (AND) lost when any member is lost, alive when all are alive
#   two or more feeds-power providers with no declared group: lost when all are lost, alive when
#     all are alive, else unknown with redundancy unverified (never inferred from a count, C2)
# States only rise, so the fixed-point loop ends on cycles. backed-up-by and managed-by do not
# carry availability: a lost provider marks the consumer's recovery or management as affected.
# Identity uses authorized-for only; network control loss reuses Get-VsatDfwDecision.

$script:VsatScenarioLimits = @{ maxBytes = 1MB; maxScenarios = 50; maxRemove = 1000; maxAssumptions = 100; maxText = 4096 }
$script:VsatScenarioDefaultBounds = @{ maxDepth = 12; maxPaths = 500; budgetMs = 30000 }
$script:VsatScenarioAvailabilityKinds = @('depends-on', 'runs-on', 'feeds-power', 'cools')
$script:VsatScenarioCapabilityKinds = @{ 'backed-up-by' = 'recovery'; 'managed-by' = 'management' }
# Control loss checks these targets: management plane, hypervisor hosts, BMCs and backup vaults,
# plus any node marked high or critical.
$script:VsatScenarioTargetKinds = @('vcenter', 'nsx-manager', 'hyperv-cluster', 'host', 'hyperv-host', 'kvm-host', 'bmc', 'backup-vault')
$script:VsatScenarioRank = @{ alive = 0; unknown = 1; lost = 2 }
$script:VsatScenarioCoolingNote = 'modeled availability impact, pending facility engineer validation'
$script:VsatScenarioStatement = 'Simulated on the collected and imported model. VSAT changed nothing and contacted no target. Impact is known, possible or unknown; it is not a prediction or a probability.'

function Read-VsatScenarioFile {
    # Loads and checks a vsat-scenario/1 file. Throws on any problem; the -Scenario validate hook
    # turns that into exit 3 before any output.
    param([Parameter(Mandatory)][string]$Path)
    $full = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).ProviderPath
    $L = $script:VsatScenarioLimits
    if ((Get-Item -LiteralPath $full).Length -gt $L.maxBytes) { throw 'the scenario file is larger than 1 MiB' }
    $text = [IO.File]::ReadAllText($full)
    if (-not (Test-VsatImportJsonDepth $text)) { throw 'the scenario file is nested too deeply' }
    try { $m = ConvertFrom-VsatJson $text } catch { throw 'the scenario file is not valid JSON' }
    if ($m -isnot [System.Collections.IDictionary] -or $m['format'] -ne 'vsat-scenario/1') { throw "format must be 'vsat-scenario/1'" }
    foreach ($k in $m.Keys) { if ($k -notin @('format', 'scenarios')) { throw "unknown key '$k'" } }
    $list = @($m['scenarios'] | Where-Object { $null -ne $_ })
    if (-not $list.Count) { throw 'the scenario file lists no scenarios' }
    if ($list.Count -gt $L.maxScenarios) { throw "more than $($L.maxScenarios) scenarios" }
    $text4k = { param($v, [string]$what) if ($v -isnot [string] -or $v.Length -gt $L.maxText) { throw "$what must be a string of at most $($L.maxText) characters" }; $v }
    $seen = @{}
    $out = foreach ($s in $list) {
        if ($s -isnot [System.Collections.IDictionary]) { throw 'each scenario must be an object' }
        $id = [string]$s['id']
        if ($id -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$') { throw "scenario id '$id' must be 1-64 letters, digits, dot, dash or underscore" }
        if ($seen.ContainsKey($id)) { throw "scenario id '$id' is listed twice" }
        $seen[$id] = $true
        foreach ($k in $s.Keys) { if ($k -notin @('id', 'title', 'remove', 'assumptions')) { throw "scenario ${id}: unknown key '$k'" } }
        $title = if ($s.Contains('title')) { & $text4k $s['title'] "scenario $id title" } else { $id }
        $rm = @($s['remove'] | Where-Object { $null -ne $_ })
        if (-not $rm.Count) { throw "scenario ${id}: remove lists nothing" }
        if ($rm.Count -gt $L.maxRemove) { throw "scenario ${id}: more than $($L.maxRemove) removals" }
        $remove = foreach ($r in $rm) {
            if ($r -isnot [System.Collections.IDictionary]) { throw "scenario ${id}: each removal must be an object" }
            $keys = [string[]]@($r.Keys | Sort-Object)
            $form = $keys -join ','
            if ($form -eq 'nodeId') { [ordered]@{ nodeId = (& $text4k $r['nodeId'] "scenario $id nodeId") } }
            elseif ($form -eq 'control') { [ordered]@{ control = (& $text4k $r['control'] "scenario $id control") } }
            elseif ($form -eq 'edgeKind,source,target') {
                if ([string]$r['edgeKind'] -notin @($script:VsatTwinEdgeKinds.Values)) { throw "scenario ${id}: unknown edgeKind '$($r['edgeKind'])'" }
                [ordered]@{ edgeKind = [string]$r['edgeKind']; source = (& $text4k $r['source'] "scenario $id source"); target = (& $text4k $r['target'] "scenario $id target") }
            }
            else { throw "scenario ${id}: a removal names nodeId, control, or edgeKind with source and target" }
        }
        $as = @($s['assumptions'] | Where-Object { $null -ne $_ })
        if ($as.Count -gt $L.maxAssumptions) { throw "scenario ${id}: more than $($L.maxAssumptions) assumptions" }
        [ordered]@{ id = $id; title = $title; remove = @($remove); assumptions = @(foreach ($a in $as) { & $text4k $a "scenario $id assumption" }) }
    }
    return [ordered]@{ format = 'vsat-scenario/1'; sha256 = (Get-VsatSha256 -Path $full); scenarios = @($out) }
}

function Get-VsatScenarioInputs {
    # What a scenario result depends on. The twin digest hashes node and edge id|kind|status lines
    # (the twin is sorted by id): canonical JSON of a large twin costs too much.
    param([Parameter(Mandatory)]$Twin)
    $sb = [System.Text.StringBuilder]::new()
    foreach ($n in $Twin.nodes) { [void]$sb.Append('n|').Append($n.id).Append('|').Append($n.kind).Append('|').Append($n.status).Append("`n") }
    foreach ($e in $Twin.edges) { [void]$sb.Append('e|').Append($e.id).Append('|').Append($e.kind).Append('|').Append($e.status).Append("`n") }
    foreach ($g in $Twin.redundancyGroups) { [void]$sb.Append('g|').Append($g.id).Append('|').Append($g.mode).Append('|').Append((@($g.members) -join ';')).Append("`n") }
    return [ordered]@{
        twinDigest = (Get-VsatSha256 -Text $sb.ToString())
        rulePack   = [string](Get-VsatRulePackMeta).version
        catalog    = (Get-VsatSha256 -Text (Get-VsatEmbeddedText 'data/attack/attack-catalog.json'))
    }
}

function Get-VsatScenarioCombined {
    # One combinator over states: 'and' (lost if any lost) or 'or' (lost if all lost).
    param([string[]]$States, [string]$Mode)
    if (-not $States.Count) { return 'alive' }
    $lost = @($States | Where-Object { $_ -eq 'lost' }).Count
    $alive = @($States | Where-Object { $_ -eq 'alive' }).Count
    if ($Mode -eq 'or') { if ($alive) { return 'alive' }; if ($lost -eq $States.Count) { return 'lost' }; return 'unknown' }
    if ($lost) { return 'lost' }; if ($alive -eq $States.Count) { return 'alive' }; return 'unknown'
}

function Get-VsatScenarioPolicy {
    # Imported firewall-rule records in evidence order, as Get-VsatDfwDecision rules. Fields read:
    # action (allow|permit|accept, deny|drop|reject|block), from and to (zone names, node ids or
    # 'any', several separated by ';'), port ('any' or empty = all services).
    param($Evidence)
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($a in @($Evidence.assets | Where-Object { $_ -and $_.type -eq 'firewall-rule' })) {
        $rec = Get-VsatProp $a 'facts.import.value' $null
        if (-not $rec) { continue }
        $refs = { param($v) @(([string]$v).Split(';') | ForEach-Object { $_.Trim() } | Where-Object { $_ } | ForEach-Object { if ($_ -eq 'any') { 'ANY' } else { $_ } }) }
        $act = ([string]$rec['action']).Trim().ToLowerInvariant()
        $action = if ($act -in @('allow', 'permit', 'accept')) { 'ALLOW' } elseif ($act -in @('deny', 'drop', 'reject', 'block')) { 'DROP' } else { $null }
        $port = ([string]$rec['port']).Trim()
        $src = @(& $refs $rec['from']); $dst = @(& $refs $rec['to'])
        # An action VSAT cannot read, or an empty side, leaves the rule undecidable: an unresolvable ref.
        if (-not $action) { $action = 'DROP'; $src = @('vsat:unreadable-action') }
        if (-not $src.Count) { $src = @('vsat:empty') }
        if (-not $dst.Count) { $dst = @('vsat:empty') }
        $out.Add([ordered]@{ id = $a.id; name = $a.name; record = $rec; props = [ordered]@{ action = $action; sources = $src; destinations = $dst; appliedTo = @('ANY'); policyAppliedTo = @('ANY'); services = $(if (-not $port -or $port -eq 'any') { @('ANY') } else { @("port:$port") }); profiles = @('ANY'); disabled = $false } })
    }
    return @($out)
}

function Get-VsatImportPolicyNodes {
    # Evidence assets in the twin node shape the policy model reads (id, kind, name, zone,
    # sourceRecordId), for callers that run before the twin exists (rule evaluators). Zone as in
    # New-VsatTwin: the asset's scope zone, else the imported record's zone.
    param($Evidence)
    return @(foreach ($a in @($Evidence.assets)) {
            if (-not $a) { continue }
            $rec = Get-VsatProp $a 'facts.import.value' $null
            $z = [string]$a['zone']; if (-not $z -and $rec -is [System.Collections.IDictionary]) { $z = [string]$rec['zone'] }
            [ordered]@{ id = [string]$a.id; kind = [string]$a.type; name = [string]$a.name; zone = $(if ($z) { $z } else { $null }); sourceRecordId = (Get-VsatProp $a 'provenance.recordId' $null) }
        })
}

function New-VsatImportPolicyModel {
    # The imported policy (Get-VsatScenarioPolicy) plus the zone groups Get-VsatDfwDecision needs.
    # Zone groups: members known for zones named by a node, a zone record or the scope. A pair with
    # a zoneless end reads every zone as unknown membership (the 'blind' groups).
    param($Evidence, $Nodes, $Policy)
    if ($null -eq $Policy) { $Policy = @(Get-VsatScenarioPolicy $Evidence) }
    $node = @{}; foreach ($n in @($Nodes)) { if ($n) { $node[[string]$n.id] = $n } }
    $zones = @{}
    foreach ($n in $node.Values) { if ($n.zone) { if (-not $zones.ContainsKey($n.zone)) { $zones[$n.zone] = @{} }; $zones[$n.zone][$n.id] = $true } }
    foreach ($n in @($node.Values | Where-Object { $_.kind -eq 'zone' })) { foreach ($z in @($n.name, $n.sourceRecordId)) { if ($z -and -not $zones.ContainsKey($z)) { $zones[$z] = @{} } } }
    foreach ($z in @(Get-VsatProp $Evidence 'scope.zones' @())) { $zn = [string](Get-VsatProp $z 'name' ''); if ($zn -and -not $zones.ContainsKey($zn)) { $zones[$zn] = @{} } }
    $known = @{}; $blind = @{}
    foreach ($ref in @($Policy | ForEach-Object { @($_.props.sources) + @($_.props.destinations) } | Where-Object { $_ -ne 'ANY' } | Select-Object -Unique)) {
        if ($zones.ContainsKey($ref)) { $known["import:$ref"] = @{ known = $true; vms = $zones[$ref]; ips = @{} }; $blind["import:$ref"] = @{ known = $false; vms = @{}; ips = @{} } }
        elseif ($node.ContainsKey($ref)) { $known["import:$ref"] = @{ known = $true; vms = @{ $ref = $true }; ips = @{} }; $blind["import:$ref"] = $known["import:$ref"] }
        else { $known["import:$ref"] = @{ known = $false; vms = @{}; ips = @{} }; $blind["import:$ref"] = $known["import:$ref"] }
    }
    return @{ policy = @($Policy); node = $node; known = $known; blind = $blind }
}

function Get-VsatImportPolicyDecision {
    # First-match decision of an imported rule list for any traffic from node Source to node Target:
    # @{ decision = allow|deny|unknown; rule (name); ruleId (asset id); uncertainty }. Rules is the
    # model's policy or a changed copy of it (a rule removed, an action flipped by a plan patch).
    param([Parameter(Mandatory)]$Model, [AllowEmptyCollection()]$Rules, [string]$Source, [string]$Target)
    $g = if ($Model.node[$Source].zone -and $Model.node[$Target].zone) { $Model.known } else { $Model.blind }
    $vm = { param($id) @{ name = $id; props = @{ instanceUuid = $id; ipAddresses = @() } } }
    $d = Get-VsatDfwDecision -Src (& $vm $Source) -Dst (& $vm $Target) -Rules @($Rules) -Groups $g -Endpoint 'import'
    $u = @($d.uncertainty | Where-Object { ([string]$_).StartsWith("rule '") })
    # An allow after a rule VSAT could not decide is not an allow (unknown stays unknown).
    $dec = if ($d.decision -eq 'allow' -and $u.Count) { 'unknown' } else { [string]$d.decision }
    return @{ decision = $dec; rule = $(if ($d.final) { [string]$d.final.name } else { $null }); ruleId = $(if ($d.final) { [string]$d.final.ruleAssetId } else { $null }); uncertainty = @($d.uncertainty) }
}

function Invoke-VsatScenario {
    # One scenario over a twin. Returns @{ id; title; label; affected; facts; modeled; assumptions;
    # truncated; bounds; inputs }. Never changes the twin or the evidence.
    param([Parameter(Mandatory)]$Twin, $Blast, [Parameter(Mandatory)]$Scenario, $Evidence, [hashtable]$Bounds = @{}, $Inputs)
    $b = @{}; foreach ($k in $script:VsatScenarioDefaultBounds.Keys) { $b[$k] = $(if ($Bounds.ContainsKey($k)) { [int]$Bounds[$k] } else { $script:VsatScenarioDefaultBounds[$k] }) }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $truncated = $false
    $facts = [System.Collections.Generic.List[string]]::new()
    $modeled = [System.Collections.Generic.List[string]]::new()
    $node = @{}; foreach ($n in $Twin.nodes) { $node[$n.id] = $n }
    $edgeById = @{}; $edgeByKey = @{}
    foreach ($e in $Twin.edges) { $edgeById[$e.id] = $e; $edgeByKey["$($e.kind)|$($e.source)|$($e.target)"] = $e }
    $svc = @{}; foreach ($s in $Twin.services) { $svc[$s.id] = $s }
    $groupsOf = @{}
    # any groups first, then by id: a provider in both an any and an all group counts as the any member.
    foreach ($g in @($Twin.redundancyGroups | Sort-Object -Property @{ e = { if ($_.mode -eq 'any') { 0 } else { 1 } } }, @{ e = { [string]$_.id } })) {
        foreach ($m in @($g.members)) { if (-not $groupsOf.ContainsKey([string]$m)) { $groupsOf[[string]$m] = [System.Collections.Generic.List[object]]::new() }; $groupsOf[[string]$m].Add($g) }
    }

    # Removals.
    $removed = @{}; $cut = @{}; $controls = [System.Collections.Generic.List[string]]::new()
    foreach ($r in $Scenario.remove) {
        if ($r.Contains('nodeId')) {
            $n = $node[$r.nodeId]
            if (-not $n) { $facts.Add("Node $($r.nodeId) is not in the twin; nothing removed for it."); continue }
            $removed[$n.id] = $true
            $facts.Add("Removed node $($n.id): $($n.kind) '$($n.name)', status $($n.status)$(if ($n.sourceRecordId) { ", source record $($n.sourceRecordId)" })$(if ($n.owner) { ", owner $($n.owner)" }).")
        }
        elseif ($r.Contains('edgeKind')) {
            $hit = @($edgeByKey["$($r.edgeKind)|$($r.source)|$($r.target)"] | Where-Object { $_ })
            if (-not $hit.Count) { $facts.Add("No $($r.edgeKind) edge from $($r.source) to $($r.target) in the twin; nothing removed for it."); continue }
            foreach ($e in $hit) { $cut[$e.id] = $true; $facts.Add("Removed edge $($e.id): $($e.source) $($e.kind) $($e.target), status $($e.status).") }
        }
        else { $controls.Add([string]$r.control) }
    }

    # Indexes: availability inputs per consumer, consumers per provider.
    $inputs = @{}; $consumers = @{}; $capability = [System.Collections.Generic.List[object]]::new(); $authz = [System.Collections.Generic.List[object]]::new(); $backupOf = @{}
    foreach ($e in $Twin.edges) {
        if ($e.kind -eq 'authorized-for') { $authz.Add($e); continue }
        if ($script:VsatScenarioCapabilityKinds.ContainsKey($e.kind)) {
            $capability.Add($e)
            if ($e.kind -eq 'backed-up-by') { if (-not $backupOf.ContainsKey($e.source)) { $backupOf[$e.source] = [System.Collections.Generic.List[string]]::new() }; $backupOf[$e.source].Add($e.target) }
            continue
        }
        if ($e.kind -notin $script:VsatScenarioAvailabilityKinds) { continue }
        if ($e.kind -in @('feeds-power', 'cools')) { $p = $e.source; $c = $e.target } else { $p = $e.target; $c = $e.source }
        if (-not $inputs.ContainsKey($c)) { $inputs[$c] = [System.Collections.Generic.List[object]]::new() }
        $inputs[$c].Add(@{ p = $p; kind = $e.kind; status = $e.status; cut = $cut.ContainsKey($e.id) })
        if (-not $consumers.ContainsKey($p)) { $consumers[$p] = [System.Collections.Generic.List[string]]::new() }
        $consumers[$p].Add($c)
    }

    $state = @{}; $cool = @{}; $depth = @{}; $via = @{}
    $st = { param($id) if ($state.ContainsKey($id)) { $state[$id] } else { 'alive' } }
    # A provider's contribution through one edge: lost becomes unknown over declared, unknown and cools edges.
    $carry = {
        param($s, $in)
        $soft = $in.kind -eq 'cools' -or $in.status -in @('declared', 'unknown')
        if ($s -eq 'lost' -and $soft) { 'unknown' } else { $s }
    }
    $evaluate = {
        param([string]$c)
        $parts = [System.Collections.Generic.List[object]]::new()
        $pair = [System.Collections.Generic.List[object]]::new()
        $doneGroup = @{}
        $saved = [System.Collections.Generic.List[string]]::new()
        $sortedIn = @($inputs[$c] | Sort-Object -Property @{ e = { [string]$_.p } }, @{ e = { [string]$_.kind } })
        foreach ($in in $sortedIn) {
            $raw = if ($in.cut) { 'lost' } else { & $st $in.p }
            $isCool = ($in.kind -eq 'cools' -and $raw -eq 'lost') -or ($raw -eq 'unknown' -and $cool[$in.p])
            $g = if ($groupsOf.ContainsKey($in.p)) { $groupsOf[$in.p][0] } else { $null }
            if ($g) {
                if ($doneGroup.ContainsKey($g.id)) { continue }
                $doneGroup[$g.id] = $true
                $ms = [string[]]@(foreach ($m in @($g.members)) { if ($m -eq $in.p) { $raw } elseif ($node.ContainsKey($m)) { & $st $m } else { 'unknown' } })
                $gs = Get-VsatScenarioCombined -States $ms -Mode $(if ($g.mode -eq 'any') { 'or' } else { 'and' })
                $s = & $carry $gs $in
                $alive = @(@($g.members) | Where-Object { $_ -ne $in.p -and $node.ContainsKey($_) -and (& $st $_) -eq 'alive' })
                if ($g.mode -eq 'any' -and $s -eq 'alive' -and $raw -ne 'alive') { $saved.Add("$($in.kind) $($in.p) is $raw; declared redundancy group $($g.id) (any) keeps $c available through $($alive -join ', ')") }
                $parts.Add(@{ state = $s; cool = $isCool; p = $in.p; reason = "$($in.kind) $($in.p) is $raw; declared redundancy group $($g.id) ($($g.mode)) is $gs"; redundancy = $(if ($g.mode -eq 'any') { 'redundant' } else { 'none' }); alternates = $alive })
                continue
            }
            if ($in.kind -eq 'feeds-power') { $pair.Add(@{ in = $in; raw = $raw; state = (& $carry $raw $in) }); continue }
            $s = & $carry $raw $in
            $why = "$($in.kind) $($in.p) is $raw$(if ($in.cut) { ' (edge removed)' })$(if ($raw -eq 'lost' -and $s -eq 'unknown') { " over a $(if ($in.kind -eq 'cools') { 'cools' } else { $in.status }) edge" })"
            $parts.Add(@{ state = $s; cool = $isCool; p = $in.p; reason = $why; redundancy = 'none'; alternates = @() })
        }
        if ($pair.Count -ge 2) {
            $ps = Get-VsatScenarioCombined -States ([string[]]@($pair | ForEach-Object { $_.state })) -Mode 'and'
            $allLost = -not @($pair | Where-Object { $_.state -ne 'lost' }).Count
            $s = if ($allLost) { 'lost' } elseif ($ps -eq 'alive') { 'alive' } else { 'unknown' }
            $down = @($pair | Where-Object { $_.raw -ne 'alive' } | ForEach-Object { "$($_.in.p) is $($_.raw)" })
            $up = @($pair | Where-Object { $_.raw -eq 'alive' } | ForEach-Object { $_.in.p })
            $parts.Add(@{ state = $s; cool = $false; p = [string]@($pair | Where-Object { $_.raw -ne 'alive' } | ForEach-Object { $_.in.p })[0]; reason = "feeds-power: $($down -join ', '); $($pair.Count) feeds-power providers observed; no redundancy group declared"; redundancy = $(if ($s -eq 'lost') { 'none' } else { 'unverified' }); alternates = $up })
        }
        elseif ($pair.Count -eq 1) {
            $x = $pair[0]
            $parts.Add(@{ state = $x.state; cool = $false; p = $x.in.p; reason = "feeds-power $($x.in.p) is $($x.raw)$(if ($x.in.cut) { ' (edge removed)' })$(if ($x.raw -eq 'lost' -and $x.state -eq 'unknown') { " over a $($x.in.status) edge" })"; redundancy = 'none'; alternates = @() })
        }
        $final = Get-VsatScenarioCombined -States ([string[]]@($parts | ForEach-Object { $_.state })) -Mode 'and'
        $bad = @($parts | Where-Object { $_.state -ne 'alive' })
        $cause = if ($bad.Count) { [string]@($bad | Sort-Object -Property @{ e = { - $script:VsatScenarioRank[$_.state] } }, @{ e = { [string]$_.p } })[0].p } else { $null }
        $red = if (@($bad | Where-Object { $_.redundancy -eq 'unverified' }).Count) { 'unverified' } elseif ($final -ne 'alive') { 'none' } else { $null }
        @{ state = $final; cool = ($final -eq 'unknown' -and @($bad | Where-Object { $_.cool }).Count -gt 0); cause = $cause; providers = @($bad | ForEach-Object { $_.p }); reasons = @($bad | ForEach-Object { $_.reason }); redundancy = $red; alternates = @($bad | ForEach-Object { $_.alternates } | Where-Object { $_ } | Select-Object -Unique); saved = @($saved) }
    }

    # Fixed point. Seeds: removed nodes and the consumers of removed edges.
    $queue = [System.Collections.Generic.Queue[string]]::new()
    $enqueueDependents = {
        param([string]$id)
        if ($consumers.ContainsKey($id)) { foreach ($c in $consumers[$id]) { $queue.Enqueue($c) } }
        if ($groupsOf.ContainsKey($id)) { foreach ($g in $groupsOf[$id]) { foreach ($m in @($g.members)) { if ($consumers.ContainsKey([string]$m)) { foreach ($c in $consumers[[string]$m]) { $queue.Enqueue($c) } } } } }
    }
    foreach ($id in (Get-VsatOrdinalSorted @($removed.Keys))) { $state[$id] = 'lost'; $depth[$id] = 0; $via[$id] = @($id); & $enqueueDependents $id }
    foreach ($c in @($inputs.Keys)) { if (@($inputs[$c] | Where-Object { $_.cut }).Count) { $queue.Enqueue($c) } }
    while ($queue.Count) {
        if ($sw.ElapsedMilliseconds -gt $b.budgetMs) { $truncated = $true; $modeled.Add("Stopped after the time budget of $($b.budgetMs) ms; results are partial."); break }
        $c = $queue.Dequeue()
        if ($removed.ContainsKey($c)) { continue }
        $r = & $evaluate $c
        $old = & $st $c
        if ($script:VsatScenarioRank[$r.state] -le $script:VsatScenarioRank[$old]) { continue }
        $d = if ($r.cause -and $depth.ContainsKey($r.cause)) { $depth[$r.cause] + 1 } else { 1 }
        if ($d -gt $b.maxDepth) { if (-not $truncated) { $modeled.Add("Propagation stopped at depth $($b.maxDepth) (maxDepth); results are partial.") }; $truncated = $true; continue }
        $state[$c] = $r.state; $cool[$c] = $r.cool; $depth[$c] = $d
        $via[$c] = @($(if ($r.cause -and $via.ContainsKey($r.cause)) { $via[$r.cause] } elseif ($r.cause) { @($r.cause) } else { @() })) + $c
        & $enqueueDependents $c
    }

    # Affected entries.
    $affected = @{}
    $entry = {
        param([string]$id, [string]$kind, [string]$impact, [string[]]$reasons, [string[]]$path, [string[]]$alternates, [string[]]$ctl, $redundancy)
        $n = $node[$id]; $s = $svc[$id]
        $rec = @(if ($backupOf.ContainsKey($id)) { foreach ($v in (Get-VsatOrdinalSorted $backupOf[$id])) { "$v ($(if ($removed.ContainsKey($v)) { 'lost' } else { & $st $v }))" } })
        $gap = $null
        if ($n -and $n.kind -eq 'service') {
            if (-not ($s -and $s.rto)) { $gap = 'no RTO declared' }
            elseif (-not $rec.Count) { $gap = 'no backup path in the model' }
            elseif (@($rec | Where-Object { $_ -notlike '* (alive)' }).Count) { $gap = 'a recovery prerequisite is affected' }
        }
        $affected["$id|$kind"] = [ordered]@{
            nodeId = $id; name = $(if ($n) { $n.name } else { $null }); nodeKind = $(if ($n) { $n.kind } else { $null }); kind = $kind; impact = $impact; label = 'simulated'; reasons = @($reasons); via = @($path); alternates = @($alternates); controls = @($ctl); recovery = $rec
            redundancy = $redundancy; criticality = $(if ($n) { $n.criticality } else { $null }); rto = $(if ($s) { $s.rto } else { $null }); rpo = $(if ($s) { $s.rpo } else { $null }); rtoGap = $gap
        }
    }
    $saved = [System.Collections.Generic.List[string]]::new()
    $lostIds = @($state.Keys | Where-Object { $state[$_] -ne 'alive' })
    # Providers before consumers (depth, then id), so redundancy unverified upstream carries down.
    $byDepth = [string[]]@(foreach ($id in $lostIds) { '{0:d6}|{1}' -f [int]$depth[$id], $id })
    [Array]::Sort($byDepth, [StringComparer]::Ordinal)
    $redOf = @{}
    foreach ($id in @($byDepth | ForEach-Object { $_.Substring(7) })) {
        if ($removed.ContainsKey($id)) { & $entry $id 'dependency' 'known' @('removed by the scenario') @($id) @() @() $null; continue }
        $r = & $evaluate $id
        $red = if ($r.redundancy -eq 'unverified' -or @($r.providers | Where-Object { $redOf[$_] -eq 'unverified' }).Count) { 'unverified' } elseif ($state[$id] -eq 'lost') { 'none' } else { 'unknown' }
        $redOf[$id] = $red
        $reasons = @($r.reasons) + @(if ($cool[$id]) { $script:VsatScenarioCoolingNote })
        & $entry $id 'dependency' $(if ($state[$id] -eq 'lost') { 'known' } else { 'possible' }) $reasons $via[$id] $r.alternates @() $red
    }
    # Consumers that stayed available through a declared any group.
    $near = @{}; foreach ($id in $lostIds) { if ($consumers.ContainsKey($id)) { foreach ($c in $consumers[$id]) { $near[$c] = $true } } }
    foreach ($c in @($inputs.Keys)) { if (@($inputs[$c] | Where-Object { $_.cut }).Count) { $near[$c] = $true } }
    foreach ($c in (Get-VsatOrdinalSorted @($near.Keys))) { if ((& $st $c) -eq 'alive' -and -not $removed.ContainsKey($c)) { foreach ($x in @((& $evaluate $c).saved)) { $saved.Add($x) } } }

    # Recovery and management through backed-up-by and managed-by.
    foreach ($e in $capability) {
        $ps = if ($cut.ContainsKey($e.id)) { 'lost' } else { & $st $e.target }
        if ($ps -eq 'alive') { continue }
        $kind = $script:VsatScenarioCapabilityKinds[$e.kind]
        $impact = if ($ps -eq 'lost' -and $e.status -in @('observed', 'imported')) { 'known' } else { 'possible' }
        $k = "$($e.source)|$kind"
        $why = "$($e.kind) $($e.target) is $ps$(if ($cut.ContainsKey($e.id)) { ' (edge removed)' })"
        if ($affected.ContainsKey($k)) { $affected[$k].reasons = @($affected[$k].reasons) + $why; if ($impact -eq 'known') { $affected[$k].impact = 'known' }; continue }
        & $entry $e.source $kind $impact @($why) (@($(if ($via.ContainsKey($e.target)) { $via[$e.target] } else { @($e.target) })) + $e.source) @() @() $null
    }

    # Identity: authorized-for from a lost or unknown identity node.
    $authTo = @{}; foreach ($e in $authz) { if (-not $authTo.ContainsKey($e.target)) { $authTo[$e.target] = [System.Collections.Generic.List[object]]::new() }; $authTo[$e.target].Add($e) }
    foreach ($t in (Get-VsatOrdinalSorted @($authTo.Keys))) {
        $down = @($authTo[$t] | Where-Object { $cut.ContainsKey($_.id) -or (& $st $_.source) -ne 'alive' })
        if (-not $down.Count) { continue }
        $known = @($down | Where-Object { ($cut.ContainsKey($_.id) -or (& $st $_.source) -eq 'lost') -and $_.status -in @('observed', 'imported') }).Count
        $why = @($down | Sort-Object -Property source | ForEach-Object { "access through $($_.source) ($(if ($node[$_.source]) { $node[$_.source].kind } else { 'unknown' })) is $(if ($cut.ContainsKey($_.id)) { 'removed' } else { & $st $_.source })" })
        $alt = @($authTo[$t] | Where-Object { -not $cut.ContainsKey($_.id) -and (& $st $_.source) -eq 'alive' } | ForEach-Object { $_.source } | Sort-Object -Unique)
        $first = @($down | Sort-Object -Property source)[0].source
        & $entry $t 'identity' $(if ($known) { 'known' } else { 'possible' }) $why (@($(if ($via.ContainsKey($first)) { $via[$first] } else { @($first) })) + $t) $alt @() $null
    }

    # Control loss: drop the named imported rules from a copy of the policy and re-run the
    # reachability from the blast-radius entry points. Only changed decisions are reported.
    if ($controls.Count) {
        $policy = @(Get-VsatScenarioPolicy $Evidence)
        $drop = @{}
        foreach ($cid in $controls) {
            $rule = @($policy | Where-Object { $_.id -eq $cid })[0]
            if (-not $rule -and $edgeById.ContainsKey($cid) -and $edgeById[$cid].kind -eq 'enforces') { $rule = @($policy | Where-Object { $_.id -eq $edgeById[$cid].source })[0] }
            if (-not $rule) { $facts.Add("Control $cid matches no imported firewall rule or enforces edge; not evaluated."); continue }
            $drop[$rule.id] = $true
            $facts.Add("Removed control $cid`: imported firewall rule '$($rule.name)' ($($rule.record['action']) $($rule.record['from']) -> $($rule.record['to']), port $(if ($rule.record['port']) { $rule.record['port'] } else { 'any' })).")
        }
        $entries = @(@($Blast.entries) | Where-Object { $_ -and $node.ContainsKey([string]$_) } | ForEach-Object { [string]$_ })
        if ($drop.Count -and -not $entries.Count) { $modeled.Add('No blast-radius entry point is in the twin; control loss was not evaluated.') }
        if ($drop.Count -and $entries.Count) {
            $after = @($policy | Where-Object { -not $drop.ContainsKey($_.id) })
            $removedRules = @($policy | Where-Object { $drop.ContainsKey($_.id) })
            $pm = New-VsatImportPolicyModel -Evidence $Evidence -Nodes $Twin.nodes -Policy $policy
            $decide = { param($rules, $s, $t) Get-VsatImportPolicyDecision -Model $pm -Rules $rules -Source $s -Target $t }
            $targets = @($Twin.nodes | Where-Object { ($_.kind -in $script:VsatScenarioTargetKinds -or $_.criticality -in @('high', 'critical')) -and $_.id -notin $entries } | ForEach-Object { $_.id })
            $ctl = [string[]]@(Get-VsatOrdinalSorted @($drop.Keys))
            $opened = 0; $undecided = 0
            foreach ($t in (Get-VsatOrdinalSorted $targets)) {
                if ($sw.ElapsedMilliseconds -gt $b.budgetMs) { $truncated = $true; $modeled.Add("Stopped after the time budget of $($b.budgetMs) ms while checking reachability; results are partial."); break }
                $hits = [System.Collections.Generic.List[object]]::new()
                foreach ($s in (Get-VsatOrdinalSorted $entries)) {
                    $x = & $decide $policy $s $t
                    if ($x.decision -eq 'allow') { continue }
                    $y = & $decide $after $s $t
                    if ($y.decision -eq 'deny') { continue }
                    # Undecided before and after: still reported when a removed rule may apply to the pair
                    # (it matches with unknown membership), so an unknown segment never reads as safe.
                    if ($y.decision -eq $x.decision -and -not @((& $decide $removedRules $s $t).uncertainty | Where-Object { ([string]$_).StartsWith("rule '") }).Count) { continue }
                    $hits.Add(@{ s = $s; before = $x; after = $y })
                }
                if (-not $hits.Count) { continue }
                $isAllow = @($hits | Where-Object { $_.after.decision -eq 'allow' }).Count
                $why = @(foreach ($h in $hits) {
                        if ($h.after.decision -eq 'allow') { "reachable from $($h.s) once the control is removed: imported rule '$($h.after.rule)' allows it (was $($h.before.decision))" }
                        else { "from $($h.s): the remaining imported policy does not decide it ($(@($h.after.uncertainty) -join '; '))" }
                    })
                $first = @($hits | Sort-Object -Property @{ e = { if ($_.after.decision -eq 'allow') { 0 } else { 1 } } }, @{ e = { [string]$_.s } })[0].s
                & $entry $t 'network' $(if ($isAllow) { 'possible' } else { 'unknown' }) $why @($first, $t) @() $ctl $null
                if ($isAllow) { $opened++ } else { $undecided++ }
            }
            $modeled.Add("$opened target(s) newly reachable and $undecided undecided from $($entries.Count) entry point(s) once $($ctl -join ', ') is removed (imported policy, first match in file order; the path through a specific firewall is not modeled).")
        }
    }

    # Order: most severe first, then node id; capped at maxPaths.
    $impRank = @{ known = 0; possible = 1; unknown = 2 }
    $keys = [string[]]@(foreach ($k in $affected.Keys) { [string]$impRank[$affected[$k].impact] + '|' + $k })
    [Array]::Sort($keys, [StringComparer]::Ordinal)
    $list = @(foreach ($k in $keys) { $affected[$k.Substring(2)] })
    if ($list.Count -gt $b.maxPaths) { $truncated = $true; $modeled.Add("Showing $($b.maxPaths) of $($list.Count) affected entries (maxPaths)."); $list = @($list | Select-Object -First $b.maxPaths) }
    $cnt = @{ known = 0; possible = 0; unknown = 0 }; foreach ($a in $affected.Values) { $cnt[$a.impact]++ }
    $modeled.Insert(0, "$($affected.Count) affected entries: $($cnt.known) known, $($cnt.possible) possible, $($cnt.unknown) unknown.")
    foreach ($x in $saved) { $modeled.Add($x) }
    if (@($affected.Values | Where-Object { $_.reasons -contains $script:VsatScenarioCoolingNote }).Count) { $modeled.Add("Cooling loss is reported as possible: $script:VsatScenarioCoolingNote.") }
    return [ordered]@{
        id = $Scenario.id; title = $Scenario.title; label = 'simulated'
        affected = $list; facts = @($facts); modeled = @($modeled); assumptions = @($Scenario.assumptions)
        truncated = $truncated; bounds = [ordered]@{ maxDepth = $b.maxDepth; maxPaths = $b.maxPaths; budgetMs = $b.budgetMs }
        inputs = $(if ($Inputs) { $Inputs } else { Get-VsatScenarioInputs -Twin $Twin })
    }
}

function Invoke-VsatScenarioSet {
    # Every scenario of a checked file (Read-VsatScenarioFile) over one twin.
    param([Parameter(Mandatory)]$Twin, $Blast, $Evidence, [Parameter(Mandatory)]$File)
    $inputs = Get-VsatScenarioInputs -Twin $Twin
    $inputs.scenarioFile = $File.sha256
    return [ordered]@{
        format = 'vsat-scenarios/1'; label = 'simulated'; statement = $script:VsatScenarioStatement; inputs = $inputs
        scenarios = @(foreach ($s in $File.scenarios) { Invoke-VsatScenario -Twin $Twin -Blast $Blast -Scenario $s -Evidence $Evidence -Inputs $inputs })
    }
}

# validate checks the file before any output (exit 3); beforeAnalysis binds it to this run's
# evidence, so a later run in the same session without -Scenario never reuses it.
$script:VsatModeHandlers['Scenario'] = @{
    validate       = { param($A) $script:VsatScenarioInput = Read-VsatScenarioFile -Path ([string]$A.Scenario) }
    beforeAnalysis = { param($A, $Evidence) $script:VsatScenarioRun = @{ evidence = $Evidence; file = $script:VsatScenarioInput } }
}
$script:VsatAnalyzers.Add(@{ name = 'scenarios'; order = 30; run = {
            param($Evidence, $Results, $Eval, $Graph, $Blast)
            $run = $script:VsatScenarioRun
            if (-not $run -or -not [object]::ReferenceEquals($run.evidence, $Evidence)) { return }
            $Results.analysis.scenarios = Invoke-VsatScenarioSet -Twin (Get-VsatTwin -Evidence $Evidence -Results $Results) -Blast $Blast -Evidence $Evidence -File $run.file
        }
    })
$script:VsatOutputWriters.Add(@{ name = 'scenarios.json'; order = 30; write = {
            param($Evidence, $Results)
            $s = Get-VsatProp $Results 'analysis.scenarios' $null
            if (-not $s) { $s = [ordered]@{ format = 'vsat-scenarios/1'; label = 'simulated'; status = 'not-requested'; scenarios = @() } }
            ConvertTo-VsatJson $s
        }
    })

#endregion Scenario solver
