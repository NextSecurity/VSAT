#region Plan overlay (v3, K4)

# A plan is a recommendation file. For each failing finding that has a template
# (data/plan-templates.json) it holds a typed, data-only patch, the before and after of the rule on
# an overlay copy, the owner, change window, prerequisites, rollback and validation of the finding's
# work package (Get-VsatWorkPackages), dependency risks and a rank with its weights. VSAT never
# applies a plan and never changes the evidence: the overlay copies each patched asset and swaps it
# into a shallow copy of the evidence. -Plan <file> on a later run checks which items closed.

$script:VsatPlanLimits = @{ maxBytes = 16MB; maxItems = 20000; maxScenarioAssets = 50; scenarioBudgetMs = 2000; planBudgetMs = 10000; maxRisks = 20 }
$script:VsatPlanWeights = [ordered]@{ severity = 5; criticality = 3; affectedServices = 2; exposure = 2; effort = -1 }
$script:VsatPlanSeverity = @{ critical = 4; high = 3; medium = 2; low = 1; info = 0 }
$script:VsatPlanCriticality = @{ high = 3; medium = 2; low = 1 }
$script:VsatPlanStatement = 'Proposed changes, simulated on a copy of the evidence. VSAT applied nothing and contacted no target. A simulated PASS is not a fix: an item closes only when a later run, with -Plan, collects fresh evidence that passes every validator rule.'
$script:VsatPlanTemplateCache = $null

function Test-VsatPlanTemplateData {
    # Throws when template data holds executable content: a key named script, command or
    # scriptblock, or a string with braces or a $( subexpression. Templates are data only.
    param($Value, [string]$Where = 'template')
    if ($Value -is [System.Collections.IDictionary]) {
        foreach ($k in $Value.Keys) {
            if ([string]$k -match '^(?i)(script|command|scriptblock)$') { throw "$Where holds the executable key '$k'" }
            Test-VsatPlanTemplateData $Value[$k] "$Where.$k"
        }
        return
    }
    if ($Value -is [string]) { if ($Value -match '[{}]|\$\(') { throw "$Where holds scriptblock or subexpression text" }; return }
    if ($Value -is [System.Collections.IEnumerable]) { foreach ($v in $Value) { Test-VsatPlanTemplateData $v $Where } }
}

function Get-VsatPlanTemplates {
    # The checked templates, keyed by rule id. Throws on a malformed or executable template.
    param($Data)
    if (-not $Data -and $script:VsatPlanTemplateCache) { return $script:VsatPlanTemplateCache }
    $cache = -not $Data
    if (-not $Data) { $Data = ConvertFrom-VsatJson (Get-VsatEmbeddedText 'data/plan-templates.json') }
    if ($Data['format'] -ne 'vsat-plan-templates/1') { throw "plan templates: format must be 'vsat-plan-templates/1'" }
    $rules = @{}; foreach ($r in (Get-VsatRulePack).rules) { $rules[$r.id] = $r }
    $out = @{}
    foreach ($t in @($Data['templates'])) {
        if ($t -isnot [System.Collections.IDictionary]) { throw 'plan templates: each template must be an object' }
        Test-VsatPlanTemplateData $t "template $($t['id'])"
        $id = [string]$t['id']
        if (-not $rules.ContainsKey([string]$t['ruleId'])) { throw "template ${id}: unknown rule '$($t['ruleId'])'" }
        if ($out.ContainsKey([string]$t['ruleId'])) { throw "template ${id}: rule $($t['ruleId']) has two templates" }
        if ($t['target'] -notin @('asset', 'import-allow-rule')) { throw "template ${id}: target must be asset or import-allow-rule" }
        if (-not @($t['patch']).Count) { throw "template ${id}: patch lists nothing" }
        foreach ($p in @($t['patch'])) {
            if ($p -isnot [System.Collections.IDictionary]) { throw "template ${id}: each patch entry must be an object" }
            if (-not ([string]$p['fact']) -or [string]$p['fact'] -eq 'props') { throw "template ${id}: a patch names a collected fact (not props)" }
            $profs = Get-VsatProp $p 'profiles' $null
            foreach ($v in @(, $p['value']) + @(if ($profs) { foreach ($pk in $profs.Keys) { if ($profs[$pk] -isnot [System.Collections.IDictionary]) { throw "template ${id}: each patch profile must be an object" }; , $profs[$pk]['value'] } })) {
                if ($null -ne $v -and $v -isnot [string] -and $v -isnot [bool] -and $v -isnot [int] -and $v -isnot [long] -and $v -isnot [double]) { throw "template ${id}: a patch value must be a string, number or boolean" }
            }
        }
        foreach ($c in @($t['preconditions'])) { if ($c -isnot [System.Collections.IDictionary] -or -not $c['fact'] -or -not $c['op'] -or -not $c['text']) { throw "template ${id}: a precondition needs fact, op and text" } }
        foreach ($v in @($t['validatorIds'])) { if (-not $rules.ContainsKey([string]$v)) { throw "template ${id}: unknown validator '$v'" } }
        if (-not @($t['validatorIds']).Count) { throw "template ${id}: validatorIds lists nothing" }
        if ($t['reversible'] -ne $true) { throw "template ${id}: only reversible templates are allowed" }
        $out[[string]$t['ruleId']] = $t
    }
    if ($cache) { $script:VsatPlanTemplateCache = $out }
    return $out
}

function ConvertTo-VsatPlanUtc {
    # A time from evidence or a plan file (DateTime or ISO text) as UTC, else $null.
    param($Value)
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    $t = [datetime]::MinValue
    if ($Value -and [datetime]::TryParse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$t)) { return $t }
    return $null
}

function Get-VsatPlanCopy {
    # Deep copy of one asset (JSON round trip): the overlay never touches the original.
    param($Asset)
    return (ConvertFrom-VsatJson (ConvertTo-VsatJson $Asset))
}

function Set-VsatPlanPatch {
    # Applies one patch entry to an asset copy. Returns @{ ok; before; reason }. The slot is the
    # fact value, a key inside it (a dictionary key, or the entry of a list whose 'key' matches,
    # like services) and a dotted path. A fact that was not collected, or a missing parent, is not
    # patched (ok = $false): VSAT does not model a change to something it did not see.
    param($Asset, $Patch, [string]$ProfileName)
    $fact = [string]$Patch['fact']
    if (-not $Asset.facts.Contains($fact)) { return @{ ok = $false; reason = "fact $fact was not collected" } }
    $f = $Asset.facts[$fact]
    if ([string]$f['status'] -ne 'ok') { return @{ ok = $false; reason = "fact $fact is $($f['status'])" } }
    $cur = $f; $segs = [System.Collections.Generic.List[string]]::new(); $segs.Add('value')
    $key = [string](Get-VsatProp $Patch 'key' '')
    if ($key) {
        $v = $f['value']
        if ($v -is [System.Collections.IDictionary]) {
            $hit = $key; foreach ($k in $v.Keys) { if ([string]::Equals([string]$k, $key, 'OrdinalIgnoreCase')) { $hit = [string]$k; break } }
            $segs.Add($hit)
        }
        elseif ($v -is [System.Collections.IEnumerable] -and $v -isnot [string]) {
            $el = @($v | Where-Object { $_ -is [System.Collections.IDictionary] -and [string]$_['key'] -eq $key })[0]
            if (-not $el) { return @{ ok = $false; reason = "$fact has no entry $key" } }
            $cur = $el; $segs.Clear()
        }
        else { return @{ ok = $false; reason = "$fact holds no keyed values" } }
    }
    $path = [string](Get-VsatProp $Patch 'path' '')
    if ($path) { foreach ($s in $path.Split('.')) { $segs.Add($s) } }
    if (-not $segs.Count) { return @{ ok = $false; reason = 'the patch names no field' } }
    for ($i = 0; $i -lt $segs.Count - 1; $i++) {
        if ($cur -isnot [System.Collections.IDictionary] -or -not $cur.Contains($segs[$i])) { return @{ ok = $false; reason = "$fact has no $($segs[$i])" } }
        $cur = $cur[$segs[$i]]
    }
    $leaf = $segs[$segs.Count - 1]
    if ($cur -isnot [System.Collections.IDictionary]) { return @{ ok = $false; reason = "$fact cannot hold $leaf" } }
    $value = $Patch['value']
    $prof = Get-VsatProp $Patch "profiles.$ProfileName" $null
    if ($prof -and $prof.Contains('value')) { $value = $prof['value'] }
    $before = if ($cur.Contains($leaf)) { $cur[$leaf] } else { $null }
    $cur[$leaf] = $value
    return @{ ok = $true; before = $before; value = $value }
}

function Test-VsatPlanPrecondition {
    # pass | fail | unknown for one precondition on an asset (the rule engine's resolver and operators).
    param($Asset, $Condition)
    $r = Resolve-VsatFactValue -Asset $Asset -Fact ([string]$Condition['fact']) -Key (Get-VsatProp $Condition 'key') -Path (Get-VsatProp $Condition 'path')
    if ($r.state -in @('missing-key', 'absent')) { $a = [string](Get-VsatProp $Condition 'absent' 'unknown'); return $(if ($a -in @('pass', 'fail')) { $a } else { 'unknown' }) }
    if ($r.state -ne 'ok') { return 'unknown' }
    return $(if (Test-VsatOperator $r.value ([string]$Condition['op']) (Get-VsatProp $Condition 'value')) { 'pass' } else { 'fail' })
}

function Get-VsatPlanTargets {
    # The assets a template patches for one finding: the finding's asset, or for an import
    # template the imported firewall entries whose allow decides an entry point -> vault pair.
    param($Template, $Asset, $Context)
    if ($Template['target'] -eq 'asset') { return @($Asset) }
    $iv = Get-VsatImportVaultContext -Context $Context
    $ids = @(Get-VsatImportVaultReach -Model $iv.model -Rules $iv.model.policy -VaultId $Asset.id -Entries $iv.entries | Where-Object { $_.decision -eq 'allow' -and $_.ruleId } | ForEach-Object { $_.ruleId } | Select-Object -Unique)
    return @(foreach ($id in (Get-VsatOrdinalSorted $ids)) { if ($Context.assets[$id]) { $Context.assets[$id] } })
}

function Invoke-VsatPlanOverlay {
    # Before/after of one template on one finding's asset, on copies. Returns @{ applicability
    # applicable|not-applicable|unknown; reasons; preconditions; patch (resolved, with before values);
    # after; observedAfter; copies (asset id -> patched copy); overlayContext }.
    param([Parameter(Mandatory)]$Template, [Parameter(Mandatory)]$Asset, [Parameter(Mandatory)]$Context, [string]$Before)
    $res = [ordered]@{ applicability = 'applicable'; reasons = [System.Collections.Generic.List[string]]::new(); preconditions = @(); patch = @(); after = $Before; observedAfter = ''; copies = @{}; overlayContext = $null }
    $targets = @(Get-VsatPlanTargets -Template $Template -Asset $Asset -Context $Context)
    if (-not $targets.Count) { $res.applicability = 'unknown'; $res.reasons.Add('No imported firewall entry allows an entry point to reach this vault; nothing to patch'); $res.after = 'UNKNOWN'; return $res }
    $pre = [System.Collections.Generic.List[object]]::new(); $patch = [System.Collections.Generic.List[object]]::new()
    foreach ($t in $targets) {
        foreach ($c in @($Template['preconditions'])) {
            $st = Test-VsatPlanPrecondition -Asset $t -Condition $c
            $pre.Add([ordered]@{ assetId = $t.id; text = [string]$c['text']; state = $st })
            if ($st -eq 'fail') { $res.applicability = 'not-applicable'; $res.reasons.Add("Precondition not met on $($t.name): $($c['text'])") }
            elseif ($st -eq 'unknown' -and $res.applicability -eq 'applicable') { $res.applicability = 'unknown'; $res.reasons.Add("Precondition not confirmed on $($t.name): $($c['text'])") }
        }
        $copy = Get-VsatPlanCopy $t
        foreach ($p in @($Template['patch'])) {
            $s = Set-VsatPlanPatch -Asset $copy -Patch $p -ProfileName $Context.profile
            if (-not $s.ok) { if ($res.applicability -ne 'not-applicable') { $res.applicability = 'unknown' }; $res.reasons.Add("Cannot model the change on $($t.name): $($s.reason)"); continue }
            $patch.Add([ordered]@{ assetId = $t.id; fact = [string]$p['fact']; key = (Get-VsatProp $p 'key' $null); path = (Get-VsatProp $p 'path' $null); before = $s.before; value = $s.value })
        }
        $res.copies[$t.id] = $copy
    }
    $res.preconditions = @($pre); $res.patch = @($patch)
    if ($res.applicability -eq 'not-applicable') { $res.observedAfter = 'Not simulated: a precondition is not met'; return $res }
    if ($res.applicability -eq 'unknown') { $res.after = 'UNKNOWN'; $res.observedAfter = 'Not simulated: the change cannot be modeled on the collected facts'; return $res }
    # Overlay: a shallow copy of the context whose evidence and asset index hold the patched copies.
    # The blast-radius graph cache is kept: imports never enter it (C5) and asset patches change
    # facts, not relationships.
    $ctx = [ordered]@{}; foreach ($k in $Context.Keys) { $ctx[$k] = $Context[$k] }
    if ($ctx.Contains('importVault')) { $ctx.Remove('importVault') }
    $ev = [ordered]@{}; foreach ($k in $Context.evidence.Keys) { $ev[$k] = $Context.evidence[$k] }
    $ev.assets = @(foreach ($a in $Context.evidence.assets) { if ($res.copies.ContainsKey([string]$a.id)) { $res.copies[[string]$a.id] } else { $a } })
    $idx = @{}; foreach ($k in $Context.assets.Keys) { $idx[$k] = $Context.assets[$k] }; foreach ($k in $res.copies.Keys) { $idx[$k] = $res.copies[$k] }
    $ctx.evidence = $ev; $ctx.assets = $idx
    $subject = if ($res.copies.ContainsKey([string]$Asset.id)) { $res.copies[[string]$Asset.id] } else { $Asset }
    $rules = @{}; foreach ($r in (Get-VsatRulePack).rules) { $rules[$r.id] = $r }
    $after = 'PASS'; $obs = [System.Collections.Generic.List[string]]::new()
    foreach ($v in @($Template['validatorIds'])) {
        $f = @(Invoke-VsatRuleOnAsset -Rule $rules[[string]$v] -Asset $subject -Context $ctx)[0]
        $obs.Add("${v}: $($f.observed)")
        if ($f.result -ne 'PASS' -and $after -eq 'PASS') { $after = [string]$f.result }
    }
    $res.after = $after; $res.observedAfter = $obs -join ' | '; $res.overlayContext = $ctx
    return $res
}

function Get-VsatPlanBackupRisks {
    # Adverse dependencies of an import patch: twin backed-up-by edges whose consumer reached its
    # vault through the imported policy before the patch and no longer does after it.
    param($Twin, $Context, $OverlayContext)
    if (-not $OverlayContext) { return @() }
    $before = Get-VsatImportVaultContext -Context $Context
    $after = @(Get-VsatScenarioPolicy $OverlayContext.evidence)
    return @(foreach ($e in @($Twin.edges | Where-Object { $_.kind -eq 'backed-up-by' } | Sort-Object -Property id)) {
            if (-not $before.model.node.ContainsKey([string]$e.source) -or -not $before.model.node.ContainsKey([string]$e.target)) { continue }
            $x = Get-VsatImportPolicyDecision -Model $before.model -Rules $before.model.policy -Source $e.source -Target $e.target
            if ($x.decision -ne 'allow') { continue }
            $y = Get-VsatImportPolicyDecision -Model $before.model -Rules $after -Source $e.source -Target $e.target
            if ($y.decision -eq 'allow') { continue }
            [ordered]@{ kind = 'backup-path-cut'; nodeId = [string]$e.source; target = [string]$e.target; before = 'allow'; after = $y.decision; reason = "$($e.source) is backed up by $($e.target): imported rule '$($x.rule)' allowed that path and the patched policy reads $($y.decision)" }
        })
}

function New-VsatPlan {
    # The plan for one results object. Never changes the evidence or the results it reads.
    param([Parameter(Mandatory)]$Results, [Parameter(Mandatory)]$Evidence, $Twin, [Parameter(Mandatory)]$Context, [string[]]$TemplateIds)
    $L = $script:VsatPlanLimits
    $tpl = Get-VsatPlanTemplates
    $rules = @{}; foreach ($r in (Get-VsatRulePack).rules) { $rules[$r.id] = $r }
    $wpOf = @{}; foreach ($w in @(Get-VsatProp $Results 'analysis.workPackages' @())) { foreach ($fid in @($w.findingIds)) { $wpOf[[string]$fid] = $w } }
    $twinNode = @{}; if ($Twin) { foreach ($n in $Twin.nodes) { $twinNode[[string]$n.id] = $n } }
    # Exposure: the asset is an entry, a crown or a hop end of a blast-radius path.
    $blast = Get-VsatProp $Results 'analysis.blastRadius' $null
    $onPath = @{}
    $edgeById = @{}; foreach ($e in @(Get-VsatProp $blast 'edges' @())) { if ($e) { $edgeById[[string]$e.id] = $e } }
    foreach ($p in @(Get-VsatProp $blast 'paths' @())) {
        if (-not $p) { continue }
        $onPath[[string]$p.entry] = $true; $onPath[[string]$p.crown] = $true
        foreach ($eid in @($p.edgeIds)) { $e = $edgeById[[string]$eid]; if ($e) { $onPath[[string]$e.source] = $true; $onPath[[string]$e.target] = $true } }
    }
    $byAsset = @{}; foreach ($f in @($Results.findings)) { if (-not $byAsset.ContainsKey([string]$f.assetId)) { $byAsset[[string]$f.assetId] = [System.Collections.Generic.List[object]]::new() }; $byAsset[[string]$f.assetId].Add($f) }
    $cands = @($Results.findings | Where-Object { $_.result -eq 'FAIL' -and -not ($_.exception -and $_.exception.active) -and $tpl.ContainsKey([string]$_.ruleId) -and (-not $TemplateIds -or [string]$tpl[[string]$_.ruleId]['id'] -in $TemplateIds) })
    $notes = [System.Collections.Generic.List[string]]::new()
    $scen = @{}; $scenRuns = 0; $scenCut = $false
    # One clock for the whole plan: no new scenario starts after planBudgetMs, so a large estate
    # cannot spend minutes here; the items left over list their services as not simulated.
    $planSw = [Diagnostics.Stopwatch]::StartNew()
    $items = [System.Collections.Generic.List[object]]::new()
    $afterOf = @{}
    foreach ($f in $cands) {
        $t = $tpl[[string]$f.ruleId]
        $asset = $Context.assets[[string]$f.assetId]
        if (-not $asset) { continue }
        $ov = Invoke-VsatPlanOverlay -Template $t -Asset $asset -Context $Context -Before $f.result
        $wp = $wpOf[[string]$f.id]
        $window = [bool](Get-VsatProp $wp 'maintenanceWindow' $false)
        # Dependency risks: an import patch is checked against backup paths; a change that needs a
        # maintenance window is checked with the scenario solver (the asset unavailable meanwhile).
        $risks = @()
        $svc = $null
        if ($t['target'] -eq 'import-allow-rule') { if ($Twin) { $risks = @(Get-VsatPlanBackupRisks -Twin $Twin -Context $Context -OverlayContext $ov.overlayContext) } }
        if ($Twin -and $twinNode.ContainsKey([string]$asset.id)) {
            $due = -not $scen.ContainsKey([string]$asset.id) -and $scenRuns -lt $L.maxScenarioAssets
            if ($due -and $planSw.ElapsedMilliseconds -ge $L.planBudgetMs) { $scenCut = $true; $due = $false }
            if ($due) {
                $scenRuns++
                $s = Invoke-VsatScenario -Twin $Twin -Blast $blast -Evidence $Evidence -Bounds @{ budgetMs = $L.scenarioBudgetMs } -Scenario ([ordered]@{ id = "plan-$($asset.id)"; title = 'change window'; remove = @([ordered]@{ nodeId = [string]$asset.id }); assumptions = @() })
                $scen[[string]$asset.id] = $s
            }
            $s = $scen[[string]$asset.id]
            if ($s -and -not $s.truncated) {
                $svc = @($s.affected | Where-Object { $_.nodeKind -eq 'service' }).Count
                if ($window) {
                    $risks = @($risks) + @($s.affected | Where-Object { $_.nodeId -ne [string]$asset.id } | Select-Object -First $L.maxRisks | ForEach-Object { [ordered]@{ kind = 'change-window'; nodeId = $_.nodeId; target = [string]$asset.id; impact = $_.impact; reason = "$($_.name) depends on $($asset.name) ($($_.impact)) while the change window takes it down: $(@($_.reasons)[0])" } })
                }
            }
        }
        $owner = [string](Get-VsatProp $wp 'team' ''); if (-not $owner) { $owner = 'unknown' }
        $recordOwner = @(foreach ($id in (Get-VsatOrdinalSorted @($ov.copies.Keys))) { [string](Get-VsatProp $Context.assets[$id] 'provenance.owner' '') }) | Where-Object { $_ } | Select-Object -Unique
        $others = @($byAsset[[string]$asset.id] | Where-Object { $_.id -ne $f.id })
        $residual = @(@($others | Where-Object { $_.result -eq 'FAIL' } | ForEach-Object { "$($_.ruleId) is still FAIL on this asset" }) + @($(if ($ov.after -ne 'PASS') { "$($f.ruleId) reads $($ov.after) in the overlay" })))
        $unassessed = @(@($others | Where-Object { $_.result -in @('UNKNOWN', 'ERROR') } | ForEach-Object { "$($_.ruleId) is $($_.result) on this asset" }) + @($ov.preconditions | Where-Object { $_.state -eq 'unknown' } | ForEach-Object { "precondition not confirmed: $($_.text)" }))
        if ($null -eq $svc) { $unassessed = @($unassessed) + 'dependent services were not simulated (asset not in the twin, scenario limit or time budget)' }
        $crit = [string]$asset['criticality']
        $in = [ordered]@{
            severity = [int]$script:VsatPlanSeverity[[string]$f.severity]
            criticality = $(if ($script:VsatPlanCriticality.ContainsKey($crit)) { $script:VsatPlanCriticality[$crit] } else { 0 })
            affectedServices = $(if ($null -ne $svc) { [int]$svc } else { 0 })
            exposure = [int][bool]$onPath[[string]$asset.id]
            effort = 1 + [int]$window
        }
        $score = 0; foreach ($k in $script:VsatPlanWeights.Keys) { $score += $script:VsatPlanWeights[$k] * $in[$k] }
        $unknownInputs = @($(if (-not $script:VsatPlanCriticality.ContainsKey($crit)) { 'criticality' }); $(if ($null -eq $svc) { 'affectedServices' }); $(if ($ov.applicability -ne 'applicable') { 'applicability' }))
        $digest = Get-VsatCanonicalHash @(foreach ($id in (Get-VsatOrdinalSorted @(@($ov.copies.Keys) + [string]$asset.id | Select-Object -Unique))) { $a = $Context.assets[$id]; [ordered]@{ id = $id; type = $a.type; facts = $a.facts } })
        $itemId = 'PLAN-' + (Get-VsatSha256 -Text "$($f.ruleId)|$($asset.id)").Substring(0, 12)
        $afterOf[[string]$f.id] = $ov.after
        $items.Add([ordered]@{
                itemId = $itemId; label = 'simulated'; state = 'open'; templateId = [string]$t['id']; ruleId = [string]$f.ruleId; ruleVersion = [int]$f.ruleVersion
                assetId = [string]$asset.id; assetName = [string]$asset.name; assetType = [string]$asset.type; platform = [string]$t['platform']
                findingIds = @([string]$f.id); findingKeys = @([string]$f.key)
                workPackage = [string](Get-VsatProp $wp 'id' (Get-VsatProp $f 'mitigation.workPackage' '')); owner = $owner; recordOwner = @($recordOwner)
                changeWindow = $window; prerequisites = @(Get-VsatProp $wp 'prerequisites' @()); operationalImpact = [string](Get-VsatProp $wp 'impact' ''); validation = [string](Get-VsatProp $wp 'validation' '')
                evidenceDigest = $digest; patch = @($ov.patch); applicability = $ov.applicability; applicabilityReasons = @($ov.reasons); preconditions = @($ov.preconditions)
                impact = [ordered]@{ before = [string]$f.result; after = $ov.after; observedBefore = [string]$f.observed; observedAfter = $ov.observedAfter; residual = @($residual); unassessed = @($unassessed); dependencyRisks = @($risks); techniques = @() }
                rollbackRef = [ordered]@{ patch = @($ov.patch | ForEach-Object { [ordered]@{ assetId = $_.assetId; fact = $_.fact; key = $_.key; path = $_.path; value = $_.before } }); text = [string]$t['rollback']['text']; workPackage = [string](Get-VsatProp $wp 'rollback' '') }
                validatorIds = @($t['validatorIds']); manualSteps = @($t['manualSteps'])
                confidence = $(if ($ov.applicability -eq 'applicable' -and $ov.after -in @('PASS', 'FAIL')) { 'modeled' } else { 'low' })
                rank = 0; score = $score; weights = $script:VsatPlanWeights; inputs = $in; unknown = [bool]$unknownInputs.Count; unknownInputs = @($unknownInputs)
            })
    }
    if ($scenRuns -ge $L.maxScenarioAssets) { $notes.Add("Dependent services were simulated for the first $($L.maxScenarioAssets) assets only.") }
    if ($scenCut) { $notes.Add("Dependent services were simulated for $scenRuns asset(s) before the plan time budget of $($L.planBudgetMs) ms ran out.") }
    # ATT&CK: control evidence per technique before and with every applicable item applied
    # (Get-VsatAttackCoverage is pure over a results object; the copy swaps finding results).
    $tech = @{}
    if ($items.Count -and (Get-VsatProp $Results 'attack.coverage' $null)) {
        $sim = [ordered]@{}; foreach ($k in $Results.Keys) { $sim[$k] = $Results[$k] }
        $sim.findings = @(foreach ($f in $Results.findings) { if ($afterOf.ContainsKey([string]$f.id) -and $afterOf[[string]$f.id] -in @('PASS', 'FAIL')) { $c = [ordered]@{}; foreach ($k in $f.Keys) { $c[$k] = $f[$k] }; $c.result = $afterOf[[string]$f.id]; $c } else { $f } })
        $before = @{}; foreach ($x in $Results.attack.coverage.techniques) { $before[[string]$x.id] = $x.controlEvidence }
        foreach ($x in (Get-VsatAttackCoverage -Results $sim).techniques) { $tech[[string]$x.id] = @{ before = $before[[string]$x.id]; after = $x.controlEvidence } }
    }
    foreach ($it in $items) {
        $it.impact.techniques = @(foreach ($id in @(Get-VsatProp $rules[$it.ruleId] 'attack.mitigates' @())) { if ($tech.ContainsKey([string]$id)) { [ordered]@{ id = [string]$id; before = $tech[[string]$id].before; after = $tech[[string]$id].after } } })
    }
    # Rank: highest score first, then item id (ordinal), so the order never depends on input order.
    $map = @{}; foreach ($it in $items) { $map['{0:d6}|{1}' -f (500000 - [int]$it.score), $it.itemId] = $it }
    $keys = [string[]]@($map.Keys); [Array]::Sort($keys, [StringComparer]::Ordinal)
    $ordered = @(foreach ($k in $keys) { $map[$k] }); $i = 0; foreach ($it in $ordered) { $i++; $it.rank = $i }
    # createdUtc is the end of the evidence run, not the clock: the plan of a replay is identical,
    # and evidence from the same run is never newer than its plan (closure needs fresh evidence).
    $cu = ConvertTo-VsatPlanUtc (Get-VsatProp $Evidence 'run.endedUtc' $null)
    if (-not $cu) { $cu = ConvertTo-VsatPlanUtc (Get-VsatProp $Evidence 'run.startedUtc' $null) }
    $createdUtc = if ($cu) { $cu.ToString('yyyy-MM-ddTHH:mm:ssZ') } else { '' }
    $idLines = @(foreach ($it in $ordered) { "$($it.itemId)|$($it.evidenceDigest)|$(ConvertTo-VsatCanonicalJson $it.patch)" })
    return [ordered]@{
        format = 'vsat-plan/1'; label = 'simulated'; statement = $script:VsatPlanStatement
        planId = 'P-' + (Get-VsatSha256 -Text ("$((Get-VsatRulePackMeta).version)`n" + ($idLines -join "`n"))).Substring(0, 16)
        createdUtc = $createdUtc; rulePack = [string](Get-VsatRulePackMeta).version
        weights = $script:VsatPlanWeights; items = @($ordered); notes = @($notes)
        closure = [ordered]@{ status = 'not-requested' }
    }
}

function Read-VsatPlanFile {
    # Loads and checks a plan.json written by an earlier run. Throws on any problem; the -Plan
    # validate hook turns that into exit 3 before any output.
    param([Parameter(Mandatory)][string]$Path)
    $full = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).ProviderPath
    $L = $script:VsatPlanLimits
    if ((Get-Item -LiteralPath $full).Length -gt $L.maxBytes) { throw 'the plan file is larger than 16 MiB' }
    $text = [IO.File]::ReadAllText($full)
    if (-not (Test-VsatImportJsonDepth $text)) { throw 'the plan file is nested too deeply' }
    try { $m = ConvertFrom-VsatJson $text } catch { throw 'the plan file is not valid JSON' }
    if ($m -isnot [System.Collections.IDictionary] -or $m['format'] -ne 'vsat-plan/1') { throw "format must be 'vsat-plan/1'" }
    if ([string]$m['planId'] -cnotmatch '^P-[0-9a-f]{16}$') { throw 'planId is missing or malformed' }
    $created = ConvertTo-VsatPlanUtc $m['createdUtc']
    if (-not $created) { throw 'createdUtc is missing or not a time' }
    $list = @($m['items'] | Where-Object { $null -ne $_ })
    if ($list.Count -gt $L.maxItems) { throw "more than $($L.maxItems) items" }
    $seen = @{}
    $items = foreach ($it in $list) {
        if ($it -isnot [System.Collections.IDictionary]) { throw 'each item must be an object' }
        $id = [string]$it['itemId']
        if ($id -cnotmatch '^PLAN-[0-9a-f]{12}$') { throw "item id '$id' is malformed" }
        if ($seen.ContainsKey($id)) { throw "item $id is listed twice" }
        $seen[$id] = $true
        foreach ($k in 'ruleId', 'assetId', 'templateId') { if (-not ([string]$it[$k]) -or ([string]$it[$k]).Length -gt 4096) { throw "item ${id}: $k is missing" } }
        $rv = 0
        if ($null -ne $it['ruleVersion'] -and -not [int]::TryParse([string]$it['ruleVersion'], [ref]$rv)) { throw "item ${id}: ruleVersion is not a whole number" }
        $vals = @($it['validatorIds'] | Where-Object { $_ })
        if (-not $vals.Count) { throw "item ${id}: validatorIds lists nothing" }
        $patch = @(foreach ($p in @($it['patch'] | Where-Object { $null -ne $_ })) {
                if ($p -isnot [System.Collections.IDictionary]) { throw "item ${id}: each patch entry must be an object" }
                [ordered]@{ assetId = [string]$p['assetId']; fact = [string]$p['fact']; key = [string]$p['key']; path = [string]$p['path'] }
            })
        [ordered]@{ itemId = $id; ruleId = [string]$it['ruleId']; assetId = [string]$it['assetId']; templateId = [string]$it['templateId']; ruleVersion = $rv; validatorIds = [string[]]$vals; patch = @($patch) }
    }
    return [ordered]@{ planId = [string]$m['planId']; createdUtc = $created.ToUniversalTime(); sha256 = (Get-VsatSha256 -Path $full); items = @($items) }
}

function Get-VsatPlanClosure {
    # Checks an earlier plan against this run. An item closes only when every validator rule is
    # PASS on the same asset with the same rule version, from evidence collected after the plan was
    # created. Otherwise it stays open with a reason: absent-evidence, stale-evidence,
    # applicability-changed or still-failing; a patch the template does not define is unsupported.
    param([Parameter(Mandatory)]$File, [Parameter(Mandatory)]$Results, [Parameter(Mandatory)]$Evidence)
    $tpl = Get-VsatPlanTemplates
    $tplById = @{}; foreach ($t in $tpl.Values) { $tplById[[string]$t['id']] = $t }
    $rules = @{}; foreach ($r in (Get-VsatRulePack).rules) { $rules[$r.id] = $r }
    $find = @{}; foreach ($f in $Results.findings) { $find[[string]$f.key] = $f }
    $assets = @{}; foreach ($a in $Evidence.assets) { $assets[[string]$a.id] = $a }
    $out = foreach ($it in $File.items) {
        $state = 'closed'; $reason = $null; $detail = [System.Collections.Generic.List[string]]::new()
        $t = $tplById[$it.templateId]
        $allowed = @{}; if ($t) { foreach ($p in @($t['patch'])) { $allowed["$($p['fact'])|$([string](Get-VsatProp $p 'key' ''))|$([string](Get-VsatProp $p 'path' ''))"] = $true } }
        $bad = @($it.patch | Where-Object { -not $allowed.ContainsKey("$($_.fact)|$($_.key)|$($_.path)") })
        if (-not $t -or $t['ruleId'] -ne $it.ruleId -or $bad.Count) { [ordered]@{ itemId = $it.itemId; ruleId = $it.ruleId; assetId = $it.assetId; state = 'unsupported'; reason = 'unsupported-change'; detail = @('the item changes facts its template does not define; VSAT does not model it') }; continue }
        foreach ($v in $it.validatorIds) {
            $f = $find["$v|$($it.assetId)"]
            $r = $null
            if (-not $f) { $r = 'absent-evidence'; $detail.Add("${v}: no finding for this asset in this run") }
            elseif (-not $rules.ContainsKey($v) -or [int]$f.ruleVersion -ne [int](Get-VsatProp $rules[$v] 'version' 1) -or ($v -eq $it.ruleId -and $it.ruleVersion -and [int]$f.ruleVersion -ne $it.ruleVersion) -or $f.result -eq 'NOT_APPLICABLE') { $r = 'applicability-changed'; $detail.Add("${v}: rule version or applicability changed ($($f.result), version $($f.ruleVersion))") }
            elseif ($f.result -ne 'PASS') { $r = 'still-failing'; $detail.Add("${v}: $($f.result)") }
            else {
                # Freshness: the newest time across the finding asset and every patched asset (a
                # firewall-only re-export proves an import fix). Imported records carry their export
                # time, collected assets their observation time.
                $at = $null
                foreach ($id in @(@([string]$it.assetId) + @($it.patch | ForEach-Object { $_.assetId } | Where-Object { $_ }))) {
                    $a = $assets[$id]
                    if (-not $a) { continue }
                    $t1 = ConvertTo-VsatPlanUtc $(if (Get-VsatProp $a 'provenance.collectedUtc' $null) { Get-VsatProp $a 'provenance.collectedUtc' $null } else { $a['observedUtc'] })
                    if ($t1 -and (-not $at -or $t1 -gt $at)) { $at = $t1 }
                }
                if (-not $at -or $at -le $File.createdUtc) { $r = 'stale-evidence'; $detail.Add("${v}: PASS, but the evidence was collected at $(if ($at) { $at.ToString('yyyy-MM-ddTHH:mm:ssZ') } else { 'an unknown time' }), not after the plan ($($File.createdUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')))") }
                else { $detail.Add("${v}: PASS on evidence collected $($at.ToString('yyyy-MM-ddTHH:mm:ssZ'))") }
            }
            if ($r -and $state -eq 'closed') { $state = 'open'; $reason = $r }
        }
        [ordered]@{ itemId = $it.itemId; ruleId = $it.ruleId; assetId = $it.assetId; state = $state; reason = $reason; detail = @($detail) }
    }
    $out = @($out)
    return [ordered]@{
        status = 'checked'; planId = $File.planId; planCreatedUtc = $File.createdUtc.ToString('yyyy-MM-ddTHH:mm:ssZ'); planFile = $File.sha256
        counts = [ordered]@{ closed = @($out | Where-Object state -eq 'closed').Count; open = @($out | Where-Object state -eq 'open').Count; unsupported = @($out | Where-Object state -eq 'unsupported').Count }
        items = $out
    }
}

function ConvertTo-VsatPlanCsv {
    # plan.csv text: one row per item, cells through ConvertTo-VsatCsvCell (formula neutralization).
    param($Plan)
    $cols = @('rank', 'itemId', 'ruleId', 'assetName', 'assetType', 'workPackage', 'owner', 'changeWindow', 'applicability', 'before', 'after', 'dependencyRisks', 'score', 'unknown', 'confidence', 'closure', 'closureReason')
    $closed = @{}; foreach ($c in @(Get-VsatProp $Plan 'closure.items' @())) { if ($c) { $closed[[string]$c.itemId] = $c } }
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine((($cols | ForEach-Object { ConvertTo-VsatCsvCell $_ }) -join ','))
    foreach ($it in @($Plan.items)) {
        $c = $closed[[string]$it.itemId]
        $row = @($it.rank, $it.itemId, $it.ruleId, $it.assetName, $it.assetType, $it.workPackage, $it.owner, $it.changeWindow, $it.applicability, $it.impact.before, $it.impact.after, @($it.impact.dependencyRisks).Count, $it.score, $it.unknown, $it.confidence, $(if ($c) { $c.state } else { '' }), $(if ($c) { $c.reason } else { '' }))
        [void]$sb.AppendLine((($row | ForEach-Object { ConvertTo-VsatCsvCell $_ }) -join ','))
    }
    return $sb.ToString()
}

# validate checks the file before any output (exit 3); beforeAnalysis binds it to this run's
# evidence, so a later run in the same session without -Plan never reuses it.
$script:VsatModeHandlers['Plan'] = @{
    validate       = { param($A) $script:VsatPlanInput = Read-VsatPlanFile -Path ([string]$A.Plan) }
    beforeAnalysis = { param($A, $Evidence) $script:VsatPlanRun = @{ evidence = $Evidence; file = $script:VsatPlanInput } }
}
$script:VsatAnalyzers.Add(@{ name = 'plan'; order = 40; run = {
            param($Evidence, $Results, $Eval, $Graph, $Blast)
            $plan = New-VsatPlan -Results $Results -Evidence $Evidence -Twin (Get-VsatTwin -Evidence $Evidence -Results $Results) -Context $Eval.context
            $run = $script:VsatPlanRun
            if ($run -and [object]::ReferenceEquals($run.evidence, $Evidence)) { $plan.closure = Get-VsatPlanClosure -File $run.file -Results $Results -Evidence $Evidence }
            $Results.analysis.plan = $plan
        }
    })
# Both files are written on every run: the plan is computed from the findings (no input file), and
# it is the input of a later -Plan run. They serialize results.analysis.plan, so the redacted
# package gets the redacted plan.
$script:VsatOutputWriters.Add(@{ name = 'plan.json'; order = 40; write = {
            param($Evidence, $Results)
            $p = Get-VsatProp $Results 'analysis.plan' $null
            if (-not $p) { $p = [ordered]@{ format = 'vsat-plan/1'; label = 'simulated'; status = 'not-available'; items = @() } }
            ConvertTo-VsatJson $p
        }
    })
$script:VsatOutputWriters.Add(@{ name = 'plan.csv'; order = 41; write = {
            param($Evidence, $Results)
            $p = Get-VsatProp $Results 'analysis.plan' $null
            if (-not $p) { $p = [ordered]@{ items = @() } }
            ConvertTo-VsatPlanCsv $p
        }
    })

#endregion Plan overlay
