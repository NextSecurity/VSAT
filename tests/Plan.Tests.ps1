BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Dir = Join-Path $PSScriptRoot 'fixtures/v3/plan'
    $script:Cases = (Get-Content -Raw (Join-Path $script:Dir 'cases.json') | ConvertFrom-Json).cases
    $script:Rules = @{}; foreach ($r in (Get-VsatRulePack).rules) { $script:Rules[$r.id] = $r }

    function New-CaseAsset([string]$RuleId, [switch]$PreconditionFail, [switch]$Missing) {
        # One failing asset for a template case, in fresh fixture evidence with its rule context.
        $c = $script:Cases.$RuleId
        $script:VsatAssetIndex = @{}
        $ev = New-VsatEvidence -Mode fixture
        $props = ConvertTo-VsatHashtable $c.props
        if ($PreconditionFail -and $c.preconditionFail.props) { foreach ($p in $c.preconditionFail.props.PSObject.Properties) { $props[$p.Name] = $p.Value } }
        $a = Add-VsatAsset -Evidence $ev -Id "ep-plan:$RuleId" -Type $c.type -Name "case-$RuleId" -Endpoint 'ep-plan' -Props $props
        foreach ($f in $c.facts.PSObject.Properties) { Set-VsatFact -Asset $a -Name $f.Name -Value (ConvertTo-VsatHashtable $f.Value) }
        if ($PreconditionFail -and $c.preconditionFail.facts) { foreach ($f in $c.preconditionFail.facts.PSObject.Properties) { Set-VsatFact -Asset $a -Name $f.Name -Value (ConvertTo-VsatHashtable $f.Value) } }
        if ($Missing) { $a.facts.Remove($c.missing) }
        return @{ ev = $ev; asset = $a; ctx = (New-VsatRuleContext -Evidence $ev -ProfileName standard) }
    }

    function New-PlanEstate([string]$AclOwner = 'net-team', [string]$Acl = (Join-Path $script:Dir 'estate-acl.csv')) {
        # Task 9's golden estate with an imported allow ahead of the deny to vault-1 (estate-acl.csv),
        # vm-a in zone app (it is backed up by vault-1) and vm-entry as the declared entry point.
        $src = Join-Path $PSScriptRoot 'fixtures/v3/scenarios/estate'
        $dir = Join-Path $TestDrive ('estate-' + [guid]::NewGuid().ToString('N'))
        Copy-Item -Recurse $src $dir
        if ($Acl) { Copy-Item $Acl (Join-Path $dir 'acl.csv') -Force }
        $imp = Get-Content -Raw (Join-Path $dir 'import.json')
        Set-Content -LiteralPath (Join-Path $dir 'import.json') -Value ($imp -replace '("id": "acl"[^}]*"owner": )"net-team"', "`$1`"$AclOwner`"") -NoNewline
        $c = Get-Content -Raw (Join-Path $dir 'collected.json') | ConvertFrom-Json
        $script:VsatAssetIndex = @{}
        $ev = New-VsatEvidence -Mode fixture
        $ev.scope.zones = @(@($c.zones | ForEach-Object { ConvertTo-VsatHashtable $_ }) + @(@{ name = 'app'; match = 'id:ep-lab:vm-a' }))
        $ev.scope.entryPoints = @(@{ match = 'id:ep-lab:vm-entry' })
        foreach ($a in $c.assets) { $null = Add-VsatAsset -Evidence $ev -Id $a.id -Type $a.type -Name $a.name -Endpoint 'ep-lab' }
        foreach ($r in $c.relationships) { Add-VsatRelationship -Evidence $ev -Source $r.source -Target $r.target -Type $r.type }
        Import-VsatFacilityEvidence -Evidence $ev -Path $dir
        $ev.run.endedUtc = '2026-12-15T09:00:00Z'
        return $ev
    }
    $script:Ev = New-PlanEstate
    $script:Res = Invoke-VsatAnalysisPipeline -Evidence $script:Ev
    $script:Plan = $script:Res.analysis.plan
    $script:Vault1 = @($script:Plan.items | Where-Object { $_.ruleId -eq 'RW-IMPORT-FW-BACKUP' -and $_.assetId -eq 'import:vaults:vault-1' })[0]
}

Describe 'Plan overlay (Task 11)' {
    It 'loads ten data-only templates, one per D11 rule' {
        $t = Get-VsatPlanTemplates
        (@($t.Keys) | Sort-Object) -join ',' | Should -Be ((@('ESXI-SVC-SSH', 'ESXI-LOCKDOWN', 'ESXI-ACCOUNT-LOCK', 'NET-VSS-PROMISC', 'NET-VDS-FORGED', 'NSX-MGR-AUTH-LOCKOUT', 'HV-SMB1', 'HV-SMB-SIGNING', 'KVM-SSH-PASSWORD', 'RW-IMPORT-FW-BACKUP') | Sort-Object) -join ',')
        foreach ($x in $t.Values) { $x['reversible'] | Should -BeTrue; @($x['validatorIds']) | Should -Be @($x['ruleId']) }
    }

    It 'template <id> flips FAIL to PASS in the overlay' -ForEach @(
        @{ id = 'ESXI-SVC-SSH' }, @{ id = 'ESXI-LOCKDOWN' }, @{ id = 'ESXI-ACCOUNT-LOCK' }, @{ id = 'NET-VSS-PROMISC' }, @{ id = 'NET-VDS-FORGED' },
        @{ id = 'NSX-MGR-AUTH-LOCKOUT' }, @{ id = 'HV-SMB1' }, @{ id = 'HV-SMB-SIGNING' }, @{ id = 'KVM-SSH-PASSWORD' }
    ) {
        $k = New-CaseAsset $id
        $hash = Get-VsatCanonicalHash $k.asset
        $before = @(Invoke-VsatRuleOnAsset -Rule $script:Rules[$id] -Asset $k.asset -Context $k.ctx)[0]
        $before.result | Should -Be 'FAIL'
        $o = Invoke-VsatPlanOverlay -Template (Get-VsatPlanTemplates)[$id] -Asset $k.asset -Context $k.ctx -Before $before.result
        $o.applicability | Should -Be 'applicable'
        $o.after | Should -Be 'PASS' -Because $o.observedAfter
        @($o.patch).Count | Should -BeGreaterThan 0
        Get-VsatCanonicalHash $k.asset | Should -Be $hash -Because 'the overlay works on a copy'
    }

    It 'template RW-IMPORT-FW-BACKUP flips FAIL to PASS in the overlay' {
        $script:Vault1.impact.before | Should -Be 'FAIL'
        $script:Vault1.applicability | Should -Be 'applicable'
        $script:Vault1.impact.after | Should -Be 'PASS'
        @($script:Vault1.patch | ForEach-Object { "$($_.assetId)|$($_.fact).$($_.path)|$($_.before)->$($_.value)" }) | Should -Be @('import:acl:rule-0|import.action|allow->deny')
    }

    It '<id> stays FAIL when the precondition fails' -ForEach @(
        @{ id = 'ESXI-SVC-SSH' }, @{ id = 'ESXI-LOCKDOWN' }, @{ id = 'ESXI-ACCOUNT-LOCK' }, @{ id = 'NET-VSS-PROMISC' }, @{ id = 'NET-VDS-FORGED' },
        @{ id = 'NSX-MGR-AUTH-LOCKOUT' }, @{ id = 'HV-SMB1' }, @{ id = 'HV-SMB-SIGNING' }, @{ id = 'KVM-SSH-PASSWORD' }
    ) {
        $k = New-CaseAsset $id -PreconditionFail
        $before = @(Invoke-VsatRuleOnAsset -Rule $script:Rules[$id] -Asset $k.asset -Context $k.ctx)[0]
        $before.result | Should -Be 'FAIL'
        $o = Invoke-VsatPlanOverlay -Template (Get-VsatPlanTemplates)[$id] -Asset $k.asset -Context $k.ctx -Before $before.result
        $o.applicability | Should -Be 'not-applicable'
        $o.after | Should -Be 'FAIL'
        @($o.preconditions | Where-Object state -eq 'fail').Count | Should -BeGreaterThan 0
    }

    It 'RW-IMPORT-FW-BACKUP stays FAIL when the precondition fails' {
        $ctx = New-VsatRuleContext -Evidence $script:Ev -ProfileName standard
        $rec = $ctx.assets['import:acl:rule-0'].facts.import.value
        $saved = $rec.from
        # An allow from any source: a deny would cut the backup traffic too, so the template does not apply.
        try { $rec.from = 'any'; $o = Invoke-VsatPlanOverlay -Template (Get-VsatPlanTemplates)['RW-IMPORT-FW-BACKUP'] -Asset $ctx.assets['import:vaults:vault-1'] -Context $ctx -Before 'FAIL' }
        finally { $rec.from = $saved }
        $o.applicability | Should -Be 'not-applicable'
        $o.after | Should -Be 'FAIL'
    }

    It '<id> reports unknown when the fact is missing' -ForEach @(
        @{ id = 'ESXI-SVC-SSH' }, @{ id = 'ESXI-LOCKDOWN' }, @{ id = 'ESXI-ACCOUNT-LOCK' }, @{ id = 'NET-VSS-PROMISC' }, @{ id = 'NET-VDS-FORGED' },
        @{ id = 'NSX-MGR-AUTH-LOCKOUT' }, @{ id = 'HV-SMB1' }, @{ id = 'HV-SMB-SIGNING' }, @{ id = 'KVM-SSH-PASSWORD' }
    ) {
        $k = New-CaseAsset $id -Missing
        $o = Invoke-VsatPlanOverlay -Template (Get-VsatPlanTemplates)[$id] -Asset $k.asset -Context $k.ctx -Before 'FAIL'
        $o.applicability | Should -Be 'unknown'
        $o.after | Should -Be 'UNKNOWN'
    }

    It 'RW-IMPORT-FW-BACKUP reports unknown when no imported allow decides the vault' {
        $ctx = New-VsatRuleContext -Evidence $script:Ev -ProfileName standard
        $o = Invoke-VsatPlanOverlay -Template (Get-VsatPlanTemplates)['RW-IMPORT-FW-BACKUP'] -Asset $ctx.assets['import:vaults:vault-3'] -Context $ctx -Before 'UNKNOWN'
        $o.applicability | Should -Be 'unknown'
        $o.after | Should -Be 'UNKNOWN'
    }

    It 'flags an adverse dependency' {
        $r = @($script:Vault1.impact.dependencyRisks | Where-Object kind -eq 'backup-path-cut')
        @($r | ForEach-Object { "$($_.nodeId)->$($_.target)|$($_.before)->$($_.after)" }) | Should -Be @('ep-lab:vm-a->import:vaults:vault-1|allow->deny')
        $r[0].reason | Should -Match "rule 'allow user and app to backup'"
    }

    It 'RW-IMPORT-FW-BACKUP fails on an imported allow, is unknown on incomplete policy, and yields no finding on a 2.8 package' {
        $by = @{}; foreach ($f in @($script:Res.findings | Where-Object ruleId -eq 'RW-IMPORT-FW-BACKUP')) { $by[$f.assetId] = $f }
        $by['import:vaults:vault-1'].result | Should -Be 'FAIL'
        $by['import:vaults:vault-1'].observed | Should -Match "jump-1 \(zone user\).*'allow user and app to backup' \(import:acl:rule-0\)"
        $by['import:vaults:vault-2'].result | Should -Be 'PASS'
        $by['import:vaults:vault-3'].result | Should -Be 'UNKNOWN'
        @($by.Keys).Count | Should -Be 3
        # No imported firewall policy at all: every vault is unknown, never PASS.
        $ev = New-PlanEstate -Acl ''
        $ev.assets = New-VsatList @($ev.assets | Where-Object { $_.type -ne 'firewall-rule' })
        $ctx = New-VsatRuleContext -Evidence $ev -ProfileName standard
        $f = @(Invoke-VsatRuleOnAsset -Rule $script:Rules['RW-IMPORT-FW-BACKUP'] -Asset $ctx.assets['import:vaults:vault-1'] -Context $ctx)[0]
        $f.result | Should -Be 'UNKNOWN'
        $f.observed | Should -Match 'No imported firewall policy'
        # A 2.8 package has no backup-vault asset, so the rule yields no finding (C22).
        $p = Read-VsatPackage -Path (Join-Path $PSScriptRoot 'fixtures/compat-2.8/assessment.vsat.zip')
        $old = Invoke-VsatAnalysisPipeline -Evidence (ConvertTo-VsatLiveEvidence $p.evidence)
        @($old.findings | Where-Object ruleId -eq 'RW-IMPORT-FW-BACKUP').Count | Should -Be 0
    }

    It 'plan items carry the work package window, owner and rollback' {
        $wp = @($script:Res.analysis.workPackages | Where-Object id -eq 'WP-RANSOMWARE')[0]
        $it = $script:Vault1
        $it.workPackage | Should -Be 'WP-RANSOMWARE'
        $it.owner | Should -Be $wp.team
        $it.changeWindow | Should -Be $wp.maintenanceWindow
        @($it.prerequisites) | Should -Be @($wp.prerequisites)
        $it.rollbackRef.workPackage | Should -Be $wp.rollback
        $it.rollbackRef.patch[0].value | Should -Be 'allow'
        @($it.recordOwner) | Should -Be @('net-team')
        $it.findingKeys | Should -Be @('RW-IMPORT-FW-BACKUP|import:vaults:vault-1')
        $it.label | Should -Be 'simulated'
        $it.weights.severity | Should -Be 5
        $it.score | Should -Be (5 * $it.inputs.severity + 3 * $it.inputs.criticality + 2 * $it.inputs.affectedServices + 2 * $it.inputs.exposure - $it.inputs.effort)
        # No percentages anywhere in the plan.
        ConvertTo-VsatJson $script:Plan | Should -Not -Match '\d\s*%'
    }

    It 'does not change the baseline evidence' {
        $ev = New-PlanEstate
        $r = Invoke-VsatAnalysisPipeline -Evidence $ev
        $before = Get-VsatCanonicalHash @($ev.assets)
        $ctx = New-VsatRuleContext -Evidence $ev -ProfileName standard
        $null = New-VsatPlan -Results $r -Evidence $ev -Twin (Get-VsatTwin -Evidence $ev -Results $r) -Context $ctx
        Get-VsatCanonicalHash @($ev.assets) | Should -Be $before
    }

    It 'diff is reproducible' {
        $ctx = New-VsatRuleContext -Evidence $script:Ev -ProfileName standard
        $tw = Get-VsatTwin -Evidence $script:Ev -Results $script:Res
        $a = New-VsatPlan -Results $script:Res -Evidence $script:Ev -Twin $tw -Context $ctx
        $b = New-VsatPlan -Results $script:Res -Evidence $script:Ev -Twin $tw -Context $ctx
        ConvertTo-VsatCanonicalJson $a | Should -Be (ConvertTo-VsatCanonicalJson $b)
        $a.planId | Should -Be $script:Plan.planId
        $a.createdUtc | Should -Be '2026-12-15T09:00:00Z'
    }

    It 'makes no write or network calls' {
        Mock Connect-VsatTarget { throw 'network' }
        Mock Invoke-VsatRest { throw 'network' }
        Mock Invoke-VsatLiveCollection { throw 'network' }
        $ctx = New-VsatRuleContext -Evidence $script:Ev -ProfileName standard
        $p = New-VsatPlan -Results $script:Res -Evidence $script:Ev -Twin (Get-VsatTwin -Evidence $script:Ev -Results $script:Res) -Context $ctx
        @($p.items).Count | Should -BeGreaterThan 0
        Should -Invoke Connect-VsatTarget -Times 0
        Should -Invoke Invoke-VsatRest -Times 0
        Should -Invoke Invoke-VsatLiveCollection -Times 0
    }

    It 'refuses executable content in templates' {
        $good = ConvertFrom-VsatJson (Get-VsatEmbeddedText 'data/plan-templates.json')
        { Get-VsatPlanTemplates -Data $good } | Should -Not -Throw
        foreach ($bad in @(
                @{ fix = { param($t) $t['script'] = 'Set-Thing' }; msg = 'executable key' },
                @{ fix = { param($t) $t['patch'][0]['command'] = 'x' }; msg = 'executable key' },
                @{ fix = { param($t) $t['manualSteps'] = @('run $(Remove-Item x)') }; msg = 'subexpression' },
                @{ fix = { param($t) $t['rollback']['text'] = '{ Stop-Service x }' }; msg = 'scriptblock' },
                @{ fix = { param($t) $t['patch'][0]['value'] = @('a', 'b') }; msg = 'string, number or boolean' },
                @{ fix = { param($t) $t['reversible'] = $false }; msg = 'reversible' },
                # Fuzz findings (Task 18): a null entry hit 'Cannot index into a null array'.
                @{ fix = { param($t) $t['patch'] = @($null) }; msg = 'each patch entry must be an object' },
                @{ fix = { param($t) $t['preconditions'] = @($null) }; msg = 'a precondition needs fact, op and text' },
                @{ fix = { param($t) $t['patch'][0]['profiles'] = @{ strict = $null } }; msg = 'each patch profile must be an object' })) {
            $d = ConvertFrom-VsatJson (Get-VsatEmbeddedText 'data/plan-templates.json')
            & $bad.fix $d['templates'][0]
            { Get-VsatPlanTemplates -Data $d } | Should -Throw "*$($bad.msg)*"
        }
        $d = ConvertFrom-VsatJson (Get-VsatEmbeddedText 'data/plan-templates.json')
        $d['templates'] = @($null) + @($d['templates'])
        { Get-VsatPlanTemplates -Data $d } | Should -Throw '*each template must be an object*'
    }

    It 'stale or absent evidence cannot close an item' {
        $file = Join-Path $TestDrive 'plan.json'
        Set-Content -LiteralPath $file -Value (ConvertTo-VsatJson $script:Plan) -Encoding utf8
        $pf = Read-VsatPlanFile -Path $file
        $item = @($pf.items | Where-Object assetId -eq 'import:vaults:vault-1')[0]
        $pf.items = @($item)
        $v = [ordered]@{ id = 'import:vaults:vault-1'; type = 'backup-vault'; observedUtc = '2026-12-20T10:00:00Z'; provenance = [ordered]@{ collectedUtc = '2026-12-20T10:00:00Z' } }
        $pass = [ordered]@{ key = 'RW-IMPORT-FW-BACKUP|import:vaults:vault-1'; ruleId = 'RW-IMPORT-FW-BACKUP'; assetId = 'import:vaults:vault-1'; result = 'PASS'; ruleVersion = 1 }
        $c = Get-VsatPlanClosure -File $pf -Results @{ findings = @($pass) } -Evidence @{ assets = @($v) }
        $c.items[0].state | Should -Be 'closed'
        # Same PASS, but collected before the plan: stale.
        $v.provenance.collectedUtc = '2026-12-14T10:00:00Z'
        $c = Get-VsatPlanClosure -File $pf -Results @{ findings = @($pass) } -Evidence @{ assets = @($v) }
        "$($c.items[0].state)|$($c.items[0].reason)" | Should -Be 'open|stale-evidence'
        $v.provenance.collectedUtc = '2026-12-20T10:00:00Z'
        $c = Get-VsatPlanClosure -File $pf -Results @{ findings = @() } -Evidence @{ assets = @($v) }
        "$($c.items[0].state)|$($c.items[0].reason)" | Should -Be 'open|absent-evidence'
        $na = [ordered]@{} + $pass; $na.result = 'NOT_APPLICABLE'
        $c = Get-VsatPlanClosure -File $pf -Results @{ findings = @($na) } -Evidence @{ assets = @($v) }
        "$($c.items[0].state)|$($c.items[0].reason)" | Should -Be 'open|applicability-changed'
        $fail = [ordered]@{} + $pass; $fail.result = 'FAIL'
        $c = Get-VsatPlanClosure -File $pf -Results @{ findings = @($fail) } -Evidence @{ assets = @($v) }
        "$($c.items[0].state)|$($c.items[0].reason)" | Should -Be 'open|still-failing'
        # A patch on a fact the template does not define is an unknown model change.
        $item.patch = @([ordered]@{ fact = 'services'; key = 'TSM-SSH'; path = 'running' })
        $c = Get-VsatPlanClosure -File $pf -Results @{ findings = @($pass) } -Evidence @{ assets = @($v) }
        "$($c.items[0].state)|$($c.items[0].reason)" | Should -Be 'unsupported|unsupported-change'
        $c.counts.unsupported | Should -Be 1
    }

    It 'closes an import item on a firewall-only re-export' {
        $file = Join-Path $TestDrive 'plan-fw.json'
        Set-Content -LiteralPath $file -Value (ConvertTo-VsatJson $script:Plan) -Encoding utf8
        $pf = Read-VsatPlanFile -Path $file
        $pf.items = @($pf.items | Where-Object assetId -eq 'import:vaults:vault-1')
        @($pf.items[0].patch.assetId) | Should -Be @('import:acl:rule-0')
        # The vault export is older than the plan; only the firewall-rule record was exported again.
        $v = [ordered]@{ id = 'import:vaults:vault-1'; type = 'backup-vault'; provenance = [ordered]@{ collectedUtc = '2026-12-14T10:00:00Z' } }
        $fw = [ordered]@{ id = 'import:acl:rule-0'; type = 'firewall-rule'; provenance = [ordered]@{ collectedUtc = '2026-12-20T10:00:00Z' } }
        $pass = [ordered]@{ key = 'RW-IMPORT-FW-BACKUP|import:vaults:vault-1'; ruleId = 'RW-IMPORT-FW-BACKUP'; assetId = 'import:vaults:vault-1'; result = 'PASS'; ruleVersion = 1 }
        $c = Get-VsatPlanClosure -File $pf -Results @{ findings = @($pass) } -Evidence @{ assets = @($v, $fw) }
        "$($c.items[0].state)|$($c.items[0].reason)" | Should -Be 'closed|'
        # Without the fresh firewall record the same PASS is stale.
        $c = Get-VsatPlanClosure -File $pf -Results @{ findings = @($pass) } -Evidence @{ assets = @($v) }
        "$($c.items[0].state)|$($c.items[0].reason)" | Should -Be 'open|stale-evidence'
    }

    It 'starts no scenario after the plan time budget' {
        $ctx = New-VsatRuleContext -Evidence $script:Ev -ProfileName standard
        $tw = Get-VsatTwin -Evidence $script:Ev -Results $script:Res
        Mock Invoke-VsatScenario { throw 'no scenario after the budget' }
        $saved = $script:VsatPlanLimits.planBudgetMs
        try { $script:VsatPlanLimits.planBudgetMs = 0; $p = New-VsatPlan -Results $script:Res -Evidence $script:Ev -Twin $tw -Context $ctx }
        finally { $script:VsatPlanLimits.planBudgetMs = $saved }
        Should -Invoke Invoke-VsatScenario -Times 0
        @($p.items).Count | Should -BeGreaterThan 0
        foreach ($it in $p.items) { @($it.impact.unassessed) | Should -Contain 'dependent services were not simulated (asset not in the twin, scenario limit or time budget)'; @($it.unknownInputs) | Should -Contain 'affectedServices' }
        @($p.notes) -join ' ' | Should -Match 'plan time budget of 0 ms'
    }

    It 'rejects a malformed plan file' {
        $cases = @(
            @{ text = 'not json'; msg = 'not valid JSON' },
            @{ text = '{"format":"vsat-plan/9","planId":"P-0123456789abcdef","createdUtc":"2026-12-15T09:00:00Z","items":[]}'; msg = 'format' },
            @{ text = '{"format":"vsat-plan/1","planId":"x","createdUtc":"2026-12-15T09:00:00Z","items":[]}'; msg = 'planId' },
            @{ text = '{"format":"vsat-plan/1","planId":"P-0123456789abcdef","createdUtc":"soon","items":[]}'; msg = 'createdUtc' },
            @{ text = '{"format":"vsat-plan/1","planId":"P-0123456789abcdef","createdUtc":"2026-12-15T09:00:00Z","items":[{"itemId":"PLAN-0123456789ab","ruleId":"R","assetId":"A","templateId":"T","validatorIds":[]}]}'; msg = 'validatorIds' },
            @{ text = '{"format":"vsat-plan/1","planId":"P-0123456789abcdef","createdUtc":"2026-12-15T09:00:00Z","items":[{"itemId":"PLAN-0123456789ab","ruleId":"R","ruleVersion":"password","assetId":"A","templateId":"T","validatorIds":["R"]}]}'; msg = 'ruleVersion is not a whole number' },
            @{ text = ('[' * 40) + (']' * 40); msg = 'nested too deeply' })
        foreach ($c in $cases) {
            $p = Join-Path $TestDrive 'bad.json'
            Set-Content -LiteralPath $p -Value $c.text -NoNewline
            { Read-VsatPlanFile -Path $p } | Should -Throw "*$($c.msg)*"
        }
    }

    It 'invalid -Plan file exits 3 before any output' {
        $p = Join-Path $TestDrive 'bad-plan.json'
        Set-Content -LiteralPath $p -Value '{"format":"vsat-plan/1"}' -NoNewline
        $out = Join-Path $TestDrive 'cli'
        $text = @(& $script:Shell -NoProfile -File $script:VsatScript -Demo -Cli -NoBrowser -Plan $p -OutputPath $out 2>&1 | ForEach-Object { [string]$_ }) -join "`n"
        $LASTEXITCODE | Should -Be 3
        $text | Should -Match 'planId'
        Join-Path $out 'results.json' | Should -Not -Exist
    }

    It 'writes plan.json and plan.csv, redacted without the record owner' {
        $ev = New-PlanEstate -AclOwner 'owner-canary-4417'
        $r = Invoke-VsatAnalysisPipeline -Evidence $ev
        @($r.analysis.plan.items | Where-Object { @($_.recordOwner) -contains 'owner-canary-4417' }).Count | Should -Be 1
        $out = Join-Path $TestDrive 'out'
        $null = Write-VsatOutputs -Evidence $ev -Results $r -OutputDir $out
        $json = Get-Content -Raw (Join-Path $out 'plan.json') | ConvertFrom-Json
        $json.planId | Should -Be $r.analysis.plan.planId
        $csv = @(Get-Content (Join-Path $out 'plan.csv'))
        $csv[0] | Should -Match '^"rank","itemId","ruleId"'
        $csv.Count | Should -Be (@($r.analysis.plan.items).Count + 1)
        $m = Get-Content -Raw (Join-Path $out 'manifest.json') | ConvertFrom-Json
        @($m.files.name) | Should -Contain 'plan.json'
        @($m.files.name) | Should -Contain 'plan.csv'
        # The redacted package carries the plan inside results.json (writers serialize results.analysis.plan).
        $red = Get-VsatRedactedCopy -Evidence $ev -Results ([ordered]@{ analysis = [ordered]@{ plan = $r.analysis.plan } })
        $t = ConvertTo-VsatJson $red.results.analysis.plan
        $t | Should -Not -Match 'owner-canary-4417'
        $t | Should -Match 'RW-IMPORT-FW-BACKUP'
        ConvertTo-VsatJson $r.analysis.plan | Should -Match 'owner-canary-4417'
    }

    It 'checks an earlier plan with -Plan on a later run' {
        $file = Join-Path $TestDrive 'earlier-plan.json'
        Set-Content -LiteralPath $file -Value (ConvertTo-VsatJson $script:Plan) -Encoding utf8
        $ev = New-PlanEstate -Acl (Join-Path $PSScriptRoot 'fixtures/v3/scenarios/estate/acl.csv')
        $ev.run.endedUtc = '2026-12-16T09:00:00Z'
        foreach ($a in $ev.assets) { if ($a.provenance) { $a.provenance.collectedUtc = '2026-12-16T08:00:00Z' } }
        $script:VsatPlanRun = @{ evidence = $ev; file = (Read-VsatPlanFile -Path $file) }
        try { $r = Invoke-VsatAnalysisPipeline -Evidence $ev } finally { $script:VsatPlanRun = $null }
        $c = $r.analysis.plan.closure
        $c.status | Should -Be 'checked'
        $c.planId | Should -Be $script:Plan.planId
        # The fixed policy (deny ahead of the allow) on evidence collected after the plan closes vault-1.
        $v1 = @($c.items | Where-Object assetId -eq 'import:vaults:vault-1')[0]
        "$($v1.state)|$($v1.reason)" | Should -Be 'closed|'
        # A run without -Plan reports closure as not requested.
        $script:Res.analysis.plan.closure.status | Should -Be 'not-requested'
    }
}
