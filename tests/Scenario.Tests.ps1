BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Dir = Join-Path $PSScriptRoot 'fixtures/v3/scenarios'
    function New-EstateEvidence {
        # The golden estate: collected part from collected.json, facility part through the importer.
        $c = Get-Content -Raw (Join-Path $script:Dir 'estate/collected.json') | ConvertFrom-Json
        $ev = New-VsatEvidence -Mode fixture
        $ev.scope.zones = @($c.zones | ForEach-Object { ConvertTo-VsatHashtable $_ })
        foreach ($a in $c.assets) { $null = Add-VsatAsset -Evidence $ev -Id $a.id -Type $a.type -Name $a.name -Endpoint 'ep-lab' }
        foreach ($r in $c.relationships) { Add-VsatRelationship -Evidence $ev -Source $r.source -Target $r.target -Type $r.type }
        Import-VsatFacilityEvidence -Evidence $ev -Path (Join-Path $script:Dir 'estate')
        Set-VsatScopeAnnotations -Evidence $ev
        return $ev
    }
    $script:Ev = New-EstateEvidence
    $script:Twin = New-VsatTwin -Evidence $script:Ev
    $script:Expected = Get-Content -Raw (Join-Path $script:Dir 'estate-expected.json') | ConvertFrom-Json
    $script:Blast = @{ entries = @($script:Expected.entries) }
    $script:File = Read-VsatScenarioFile -Path (Join-Path $script:Dir 'estate-scenarios.json')
    $script:Set = Invoke-VsatScenarioSet -Twin $script:Twin -Blast $script:Blast -Evidence $script:Ev -File $script:File
    $script:ById = @{}; foreach ($s in $script:Set.scenarios) { $script:ById[$s.id] = $s }
    function New-TinyTwin([object[]]$Edges) {
        # A hand-built twin: nodes from the edge ends, every edge depends-on unless kind is given.
        $ids = @($Edges | ForEach-Object { $_.s; $_.t } | Sort-Object -Unique)
        return [ordered]@{
            nodes = @($ids | ForEach-Object { [ordered]@{ id = $_; kind = 'vm'; name = $_; status = 'observed'; zone = $null; criticality = $null } })
            edges = @($Edges | ForEach-Object { [ordered]@{ id = "E-$($_.s)-$($_.t)"; source = $_.s; target = $_.t; kind = $(if ($_.k) { $_.k } else { 'depends-on' }); status = $(if ($_.st) { $_.st } else { 'observed' }) } })
            redundancyGroups = @(); services = @()
        }
    }
    function New-Scenario([string]$Id, [object[]]$Remove) { [ordered]@{ id = $Id; title = $Id; remove = @($Remove); assumptions = @() } }
}

Describe 'Scenario solver (Task 9)' {
    It 'imports the golden estate cleanly' {
        foreach ($c in @($script:Ev.collection.collectors | Where-Object { $_.name -like 'import:*' })) { $c.status | Should -Be 'ok' -Because $c.name }
        @($script:Twin.redundancyGroups).Count | Should -Be 2
    }

    It 'matches golden cut set <id>' -ForEach @(
        @{ id = 'host-ha' }, @{ id = 'pdu-a-any' }, @{ id = 'both-pdus' }, @{ id = 'undeclared-pair' }, @{ id = 'crac' }, @{ id = 'declared-edge' },
        @{ id = 'idp-loss' }, @{ id = 'vault-loss' }, @{ id = 'mgmt-isolation' }, @{ id = 'backup-access' }, @{ id = 'backup-unknown-policy' }
    ) {
        $got = $script:ById[$id]
        $want = $script:Expected.scenarios.$id
        $got.label | Should -Be 'simulated'
        $got.truncated | Should -BeFalse
        $keys = @($got.affected | ForEach-Object { "$($_.nodeId)|$($_.kind)" } | Sort-Object)
        $keys -join ',' | Should -Be ((@($want.affected.PSObject.Properties.Name) | Sort-Object) -join ',')
        foreach ($p in $want.affected.PSObject.Properties) {
            $a = @($got.affected | Where-Object { "$($_.nodeId)|$($_.kind)" -eq $p.Name })[0]
            $w = $p.Value
            $a.label | Should -Be 'simulated'
            $a.nodeKind | Should -Be @($script:Twin.nodes | Where-Object { $_.id -eq $a.nodeId })[0].kind
            $a.impact | Should -Be $w.impact -Because $p.Name
            if ($w.redundancy) { $a.redundancy | Should -Be $w.redundancy -Because $p.Name }
            if ($w.alternates) { @($a.alternates) | Should -Be @($w.alternates) -Because $p.Name }
            if ($w.controls) { @($a.controls) | Should -Be @($w.controls) -Because $p.Name }
            if ($w.rtoGap) { $a.rtoGap | Should -Be $w.rtoGap -Because $p.Name }
            if ($w.reasonMatch) { (@($a.reasons) -join ' | ') | Should -Match $w.reasonMatch -Because $p.Name }
        }
        if ($want.modeledMatch) { (@($got.modeled) -join ' | ') | Should -Match $want.modeledMatch }
    }

    It 'removing one member of an undeclared pair is possible and unverified, never none or redundant (Review Focus 4)' {
        $h3 = @($script:ById['undeclared-pair'].affected | Where-Object { $_.nodeId -eq 'ep-lab:h3' })[0]
        $h3.impact | Should -Be 'possible'
        $h3.redundancy | Should -Be 'unverified'
        foreach ($a in @($script:ById['undeclared-pair'].affected | Where-Object { $_.nodeId -ne 'import:pdus:pdu-d' })) {
            $a.impact | Should -Not -Be 'known'
            $a.redundancy | Should -Not -BeIn @('none', 'redundant')
        }
    }

    It 'separates facts, modeled consequences and operator assumptions' {
        $s = $script:ById['host-ha']
        @($s.facts) -join ' ' | Should -Match 'Removed node ep-lab:h1: host'
        @($s.assumptions) | Should -Be @('esx-2 has capacity for the restarted guests')
        @($s.modeled)[0] | Should -Match '^1 affected entries: 1 known, 0 possible, 0 unknown\.$'
        $script:Set.label | Should -Be 'simulated'
        $script:Set.statement | Should -Match 'not a prediction'
        $script:Set.inputs.twinDigest | Should -Match '^[0-9a-f]{64}$'
        $script:Set.inputs.scenarioFile | Should -Match '^[0-9a-f]{64}$'
        $script:Set.inputs.rulePack | Should -Not -BeNullOrEmpty
    }

    It 'takes a control by its enforces edge id' {
        $e = @($script:Twin.edges | Where-Object { $_.relationship -eq 'enforces|import:acl:rule-2|import:fw:fw-1' })[0]
        $r = Invoke-VsatScenario -Twin $script:Twin -Blast $script:Blast -Evidence $script:Ev -Scenario (New-Scenario 'by-edge' @([ordered]@{ control = $e.id }))
        $want = $script:Expected.scenarios.'backup-access'.affected
        @($r.affected | ForEach-Object { "$($_.nodeId)|$($_.kind)|$($_.impact)" } | Sort-Object) | Should -Be @($want.PSObject.Properties | ForEach-Object { "$($_.Name)|$($_.Value.impact)" } | Sort-Object)
        foreach ($a in $r.affected) { @($a.controls) | Should -Be @('import:acl:rule-2') }
    }

    It 'reports a control that matches no imported rule and evaluates nothing' {
        $r = Invoke-VsatScenario -Twin $script:Twin -Blast $script:Blast -Evidence $script:Ev -Scenario (New-Scenario 'none' @([ordered]@{ control = 'import:acl:nope' }))
        @($r.affected).Count | Should -Be 0
        @($r.facts) -join ' ' | Should -Match 'matches no imported firewall rule'
    }

    It 'an unknown edge never yields known impact' {
        $t = New-TinyTwin @(@{ s = 'x'; t = 'y'; st = 'unknown' }, @{ s = 'z'; t = 'x' })
        $r = Invoke-VsatScenario -Twin $t -Scenario (New-Scenario 'u' @([ordered]@{ nodeId = 'y' }))
        @($r.affected | Where-Object { $_.nodeId -ne 'y' } | ForEach-Object { "$($_.nodeId)=$($_.impact)" }) | Should -Be @('x=possible', 'z=possible')
    }

    It 'terminates on cycles' {
        $t = New-TinyTwin @(@{ s = 'a'; t = 'b' }, @{ s = 'b'; t = 'a' }, @{ s = 'c'; t = 'a' })
        $r = Invoke-VsatScenario -Twin $t -Scenario (New-Scenario 'cyc' @([ordered]@{ nodeId = 'b' }))
        @($r.affected | ForEach-Object { "$($_.nodeId)=$($_.impact)" }) | Should -Be @('a=known', 'b=known', 'c=known')
        $r.truncated | Should -BeFalse
    }

    It 'reports truncation at maxPaths and at maxDepth' {
        $s = $script:File.scenarios | Where-Object { $_.id -eq 'undeclared-pair' }
        $r = Invoke-VsatScenario -Twin $script:Twin -Blast $script:Blast -Evidence $script:Ev -Scenario $s -Bounds @{ maxPaths = 2 }
        $r.truncated | Should -BeTrue
        @($r.affected).Count | Should -Be 2
        @($r.modeled) -join ' ' | Should -Match 'maxPaths'
        $d = Invoke-VsatScenario -Twin $script:Twin -Blast $script:Blast -Evidence $script:Ev -Scenario $s -Bounds @{ maxDepth = 1 }
        $d.truncated | Should -BeTrue
        @($d.affected | ForEach-Object { $_.nodeId }) | Should -Not -Contain 'import:svc:svc-app2'
    }

    It 'is repeatable for identical inputs' {
        $again = Invoke-VsatScenarioSet -Twin (New-VsatTwin -Evidence (New-EstateEvidence)) -Blast $script:Blast -Evidence $script:Ev -File $script:File
        Get-VsatCanonicalHash $again | Should -Be (Get-VsatCanonicalHash $script:Set)
    }

    It 'never changes the twin' {
        $before = Get-VsatCanonicalHash $script:Twin
        $null = Invoke-VsatScenarioSet -Twin $script:Twin -Blast $script:Blast -Evidence $script:Ev -File $script:File
        Get-VsatCanonicalHash $script:Twin | Should -Be $before
    }

    It 'makes no target access' {
        Mock Connect-VsatTarget { throw 'network' }
        Mock Invoke-VsatRest { throw 'network' }
        Mock Invoke-VsatLiveCollection { throw 'network' }
        $null = Invoke-VsatScenarioSet -Twin $script:Twin -Blast $script:Blast -Evidence $script:Ev -File $script:File
        Should -Invoke Connect-VsatTarget -Times 0
        Should -Invoke Invoke-VsatRest -Times 0
        Should -Invoke Invoke-VsatLiveCollection -Times 0
    }

    It 'rejects a scenario file with <case>' -ForEach @(
        @{ case = 'the wrong format'; json = '{"format":"vsat-scenario/2","scenarios":[{"id":"a","remove":[{"nodeId":"x"}]}]}'; msg = 'format' }
        @{ case = 'no scenarios'; json = '{"format":"vsat-scenario/1","scenarios":[]}'; msg = 'no scenarios' }
        @{ case = 'an empty remove'; json = '{"format":"vsat-scenario/1","scenarios":[{"id":"a","remove":[]}]}'; msg = 'remove lists nothing' }
        @{ case = 'a duplicate id'; json = '{"format":"vsat-scenario/1","scenarios":[{"id":"a","remove":[{"nodeId":"x"}]},{"id":"a","remove":[{"nodeId":"y"}]}]}'; msg = 'listed twice' }
        @{ case = 'an unknown key'; json = '{"format":"vsat-scenario/1","scenarios":[{"id":"a","remove":[{"nodeId":"x"}],"probability":0.3}]}'; msg = 'unknown key' }
        @{ case = 'a mixed removal'; json = '{"format":"vsat-scenario/1","scenarios":[{"id":"a","remove":[{"nodeId":"x","control":"y"}]}]}'; msg = 'a removal names' }
        @{ case = 'an unknown edge kind'; json = '{"format":"vsat-scenario/1","scenarios":[{"id":"a","remove":[{"edgeKind":"contains","source":"x","target":"y"}]}]}'; msg = 'unknown edgeKind' }
        @{ case = 'a number for a node id'; json = '{"format":"vsat-scenario/1","scenarios":[{"id":"a","remove":[{"nodeId":7}]}]}'; msg = 'must be a string' }
        @{ case = 'invalid JSON'; json = '{"format":'; msg = 'not valid JSON' }
        @{ case = 'deep nesting'; json = ('[' * 40) + (']' * 40); msg = 'nested too deeply' }
    ) {
        $p = Join-Path $TestDrive 'bad.json'
        [IO.File]::WriteAllText($p, $json)
        { Read-VsatScenarioFile -Path $p } | Should -Throw "*$msg*"
    }

    It 'runs only for the evidence its -Scenario run bound' {
        $ev = New-EstateEvidence
        $script:VsatScenarioRun = @{ evidence = $ev; file = $script:File }
        try {
            $r = Get-TestResults $ev
            @($r.analysis.scenarios.scenarios).Count | Should -Be 11
            $other = Get-TestResults (New-EstateEvidence)
            $other.analysis.Contains('scenarios') | Should -BeFalse
        }
        finally { $script:VsatScenarioRun = $null }
    }

    It 'redacts import people and serials in scenario facts and reasons' {
        $ev = New-VsatEvidence -Mode fixture
        Import-VsatFacilityEvidence -Evidence $ev -Path (Join-Path $PSScriptRoot 'fixtures/v3/import/valid')
        $f = Join-Path $TestDrive 'redact-scenario.json'
        [IO.File]::WriteAllText($f, '{"format":"vsat-scenario/1","scenarios":[{"id":"sw","remove":[{"nodeId":"import:netinv:sw-a"},{"nodeId":"import:netinv:sw-b"},{"nodeId":"import:dcim:site-b"}]}]}')
        $script:VsatScenarioRun = @{ evidence = $ev; file = (Read-VsatScenarioFile -Path $f) }
        try { $r = Get-TestResults $ev } finally { $script:VsatScenarioRun = $null }
        $plain = ConvertTo-VsatJson $r.analysis.scenarios
        $plain | Should -Match 'record-owner-canary-7710'
        $txt = ConvertTo-VsatJson (Get-VsatRedactedCopy -Evidence $ev -Results $r).results.analysis.scenarios
        foreach ($c in 'owner-canary-4417', 'approver-canary-5512', 'SN-CANARY-90817', 'facilities.canary@example.com', 'record-owner-canary-7710', 'site-owner-canary-3301') { $txt | Should -Not -Match ([regex]::Escape($c)) }
    }

    It 'rejects an invalid scenario file with exit 3 before output' {
        $bad = Join-Path $TestDrive 'bad-cli.json'
        [IO.File]::WriteAllText($bad, '{"format":"vsat-scenario/1","scenarios":[{"id":"a","remove":[]}]}')
        $out = Join-Path $TestDrive 'bad-out'
        $log = & $script:Shell -NoProfile -File $script:VsatScript -Demo -Cli -NoBrowser -Scenario $bad -OutputPath $out 2>&1
        $LASTEXITCODE | Should -Be 3
        ($log | Out-String) | Should -Match 'remove lists nothing'
        # No assessment output: only the early log and the fix text VSAT saves when it stops before collecting.
        @(Get-ChildItem -Path $out -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object Name | Sort-Object) | Should -Be @('collection.log', 'troubleshooting.txt')
    }

    It 'writes scenarios.json in a -Demo -Scenario run and keeps the receipt last' {
        $f = Join-Path $TestDrive 'demo-scenario.json'
        [IO.File]::WriteAllText($f, '{"format":"vsat-scenario/1","scenarios":[{"id":"host-10","title":"Host 10 lost","remove":[{"nodeId":"ep-vc01:host-10"}]}]}')
        $out = Join-Path $TestDrive 'demo-out'
        $log = @(& $script:Shell -NoProfile -File $script:VsatScript -Demo -Cli -NoBrowser -Scenario $f -OutputPath $out 2>&1 | ForEach-Object { [string]$_ })
        $LASTEXITCODE | Should -Be 1
        @($log | Where-Object { $_.Trim() })[-1] | Should -Match '^ Receipt: [0-9A-Z-]+'
        $j = Get-Content -Raw (Join-Path $out 'scenarios.json') | ConvertFrom-Json
        $j.label | Should -Be 'simulated'
        $j.scenarios[0].id | Should -Be 'host-10'
        @($j.scenarios[0].affected | Where-Object { $_.nodeId -eq 'ep-vc01:host-10' }).impact | Should -Be 'known'
        @($j.scenarios[0].affected | Where-Object { $_.label -ne 'simulated' }) | Should -BeNullOrEmpty
        (Read-VsatPackage -Path (Join-Path $out 'assessment.vsat.zip')).entries | Should -Contain 'scenarios.json'
    }
}

Describe 'Scenario file contract' {
    It 'the embedded schema matches the reader limits and the twin edge kinds' {
        $s = ConvertFrom-VsatJson (Get-VsatEmbeddedText 'data/import-schemas/scenario-1.json')
        $s.properties.format.const | Should -Be 'vsat-scenario/1'
        ($s['$defs'].edgeKind.enum | Sort-Object) -join ',' | Should -Be ((@($script:VsatTwinEdgeKinds.Values) | Sort-Object -Unique) -join ',')
        $s['x-vsat-limits'].maxScenarios | Should -Be $script:VsatScenarioLimits.maxScenarios
        $s['x-vsat-limits'].maxRemove | Should -Be $script:VsatScenarioLimits.maxRemove
        $s['x-vsat-limits'].maxBytes | Should -Be $script:VsatScenarioLimits.maxBytes
    }
}
