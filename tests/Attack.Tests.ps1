BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Cat = ConvertFrom-VsatJson (Get-VsatEmbeddedText 'data/attack/attack-catalog.json')
    $script:EdgeMap = ConvertFrom-VsatJson (Get-VsatEmbeddedText 'data/attack/mappings.json')
    # A technique ID is usable only when it exists in the pinned catalog and is neither revoked nor deprecated.
    function Test-AttackUsable([string]$Id) {
        if (-not $script:Cat.techniques.Contains($Id)) { return $false }
        $t = $script:Cat.techniques[$Id]
        return (-not $t.revoked -and -not $t.deprecated)
    }
    # The review gate (same as the framework crosswalk): reviewed needs reviewer and review date,
    # verified also needs a source reference.
    function Test-AttackStatusGate($Block, [string]$Because) {
        $Block.status | Should -BeIn @('proposed', 'reviewed', 'verified') -Because $Because
        if ($Block.status -in @('reviewed', 'verified')) {
            [string]$Block.reviewer | Should -Not -BeNullOrEmpty -Because "$Because ($($Block.status) needs a reviewer)"
            [string]$Block.reviewedUtc | Should -Match '^\d{4}-\d{2}-\d{2}' -Because "$Because ($($Block.status) needs a review date)"
        }
        if ($Block.status -eq 'verified') { [string]$Block.sourceRef | Should -Not -BeNullOrEmpty -Because "$Because (verified needs a source reference)" }
    }
    # A graph for the mapping hook from a fixture: node types, the assets the hook reads, scope and entries.
    function New-AttackFixtureGraph($Fx) {
        $nodes = @{}; foreach ($k in $Fx.nodes.Keys) { $nodes[$k] = @{ id = $k; type = [string]$Fx.nodes[$k] } }
        return [ordered]@{ nodes = $nodes; assets = $Fx.assets; scope = $Fx.scope; entries = @($Fx.entries) }
    }
}

Describe 'ATT&CK catalog (pinned official data)' {
    It 'records its pinned sources and hashes' {
        foreach ($k in 'enterprise', 'ics', 'atlas') { $script:Cat.source[$k].sha256 | Should -Match '^[0-9a-f]{64}$' -Because $k }
        $script:Cat.source.enterprise.url | Should -Match '^https://github\.com/mitre-attack/attack-stix-data/'
        $script:Cat.source.ics.url | Should -Match '^https://github\.com/mitre-attack/attack-stix-data/'
        $script:Cat.source.atlas.url | Should -Match '^https://github\.com/mitre-atlas/atlas-data/'
        $script:Cat.source.enterprise.version | Should -Match '^\d+\.\d+$'
    }
    It 'pins Enterprise and ICS 20.1 in the importer and runtime.lock.json' {
        $script:Cat.source.enterprise.version | Should -Be '20.1'
        $script:Cat.source.ics.version | Should -Be '20.1'
        $script:Cat.source.enterprise.sha256 | Should -Be '539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5'
        $script:Cat.source.ics.sha256 | Should -Be '3f6448369f9135ade84ff6437479441530d0b262f910dca991879a7146b524ff'
        $lock = ConvertFrom-VsatJson (Get-VsatEmbeddedText 'runtime.lock.json')
        $imp = Get-Content -Raw (Join-Path $script:RepoRoot 'build/Import-AttackCatalog.ps1')
        foreach ($k in 'enterprise', 'ics', 'atlas') {
            $lock.attack[$k].version | Should -Be $script:Cat.source[$k].version
            $lock.attack[$k].url | Should -Be $script:Cat.source[$k].url
            $lock.attack[$k].sha256 | Should -Be $script:Cat.source[$k].sha256
            $imp | Should -Match $script:Cat.source[$k].sha256
        }
    }
    It 'has exactly the active upstream technique counts' {
        $script:Cat.domains['enterprise-attack'].activeTechniques | Should -Be 706
        $script:Cat.domains['ics-attack'].activeTechniques | Should -Be 104
        foreach ($d in 'enterprise-attack', 'ics-attack') {
            $n = @($script:Cat.techniques.Values | Where-Object { $_.domain -eq $d -and -not $_.revoked -and -not $_.deprecated }).Count
            $n | Should -Be $script:Cat.domains[$d].activeTechniques -Because $d
            $h = @($script:Cat.techniques.Values | Where-Object { $_.domain -eq $d -and ($_.revoked -or $_.deprecated) }).Count
            $h | Should -Be $script:Cat.domains[$d].historicalTechniques -Because "$d historical objects are kept, flagged"
        }
    }
    It 'keeps enterprise and ICS technique IDs disjoint and ATLAS under its own domain' {
        @($script:Cat.domains.Keys | Sort-Object) | Should -Be @('enterprise-attack', 'ics-attack')
        $script:Cat.atlas.version | Should -Be $script:Cat.source.atlas.version
        $script:Cat.atlas.techniques | Should -Be @($script:Cat.techniques.Values | Where-Object { $_.domain -eq 'atlas' }).Count
        foreach ($id in $script:Cat.techniques.Keys) {
            $t = $script:Cat.techniques[$id]
            switch ($t.domain) {
                'enterprise-attack' { $id | Should -Match '^T1\d{3}(\.\d{3})?$' }
                # ICS 20.1 also has T1-numbered techniques (T1691, T1695): the domain comes from the catalog, never the ID prefix.
                'ics-attack' { $id | Should -Match '^T\d{4}(\.\d{3})?$' }
                'atlas' { $id | Should -Match '^AML\.' }
                default { throw "technique $id has unknown domain '$($t.domain)'" }
            }
            $v = if ($t.domain -eq 'atlas') { $script:Cat.atlas.version } else { $script:Cat.domains[$t.domain].version }
            $t.key | Should -Be "$($t.domain)/$id@$v"
        }
        $script:Cat.techniques['T1691'].domain | Should -Be 'ics-attack'
        @($script:Cat.techniques.Values | Where-Object { $_.domain -eq 'enterprise-attack' -and $_.key -notmatch '^enterprise-attack/T1' }) | Should -BeNullOrEmpty
    }
    It 'records STIX ID, URL, tactics, platforms and parent for ATT&CK techniques' {
        $t = $script:Cat.techniques['T1021.004']
        $t.stixId | Should -Match '^attack-pattern--[0-9a-f-]{36}$'
        $t.url | Should -Be 'https://attack.mitre.org/techniques/T1021/004'
        $t.parent | Should -Be 'T1021'
        @($t.tactics) | Should -Contain 'lateral-movement'
        @($t.platforms).Count | Should -BeGreaterThan 0
        $ics = $script:Cat.techniques['T0886']
        @($ics.tactics) | Should -Contain 'lateral-movement'
        @($ics.assets).Count | Should -BeGreaterThan 0
        foreach ($a in $ics.assets) { $script:Cat.assets.Contains($a) | Should -BeTrue -Because "T0886 targets $a" }
        @($script:Cat.domains['ics-attack'].tactics | ForEach-Object { $_.id }) | Should -Contain 'TA0108'
        Get-VsatAttackTechniqueKey 'T0886' | Should -Be 'ics-attack/T0886@20.1'
        Get-VsatAttackTechniqueKey 'T9999' | Should -BeNullOrEmpty
    }
    It 'merges a group present in both domains into one entry with both domains' {
        # Sandworm Team (G0034) is in both 20.1 bundles; Industroyer (S0604) likewise.
        foreach ($p in @(@{ map = 'groups'; id = 'G0034' }, @{ map = 'software'; id = 'S0604' })) {
            $g = $script:Cat[$p.map][$p.id]
            @($g.domains) | Should -Be @('enterprise-attack', 'ics-attack') -Because $p.id
            @($g.techniques | Where-Object { $_ -match '^T1' }).Count | Should -BeGreaterThan 0 -Because "$($p.id) enterprise techniques"
            @($g.techniques | Where-Object { $_ -match '^T0' }).Count | Should -BeGreaterThan 0 -Because "$($p.id) ICS techniques"
        }
        foreach ($m in 'groups', 'software', 'campaigns', 'dataComponents') {
            foreach ($e in $script:Cat[$m].Values) {
                , $e.domains | Should -BeOfType [array] -Because "$m domains is always a list"
                foreach ($d in @($e.domains)) { $d | Should -BeIn @('enterprise-attack', 'ics-attack') }
            }
        }
    }
    It 'resolves the verified pairs' {
        foreach ($p in @(@{ id = 'T1133'; d = 'enterprise-attack' }, @{ id = 'T1078'; d = 'enterprise-attack' }, @{ id = 'T0822'; d = 'ics-attack' }, @{ id = 'T0859'; d = 'ics-attack' }, @{ id = 'T0886'; d = 'ics-attack' })) {
            $script:Cat.techniques[$p.id].domain | Should -Be $p.d -Because $p.id
            Test-AttackUsable $p.id | Should -BeTrue -Because $p.id
            Test-VsatAttackTechniqueUsable $p.id | Should -BeTrue -Because $p.id
        }
    }
    It 'links detection strategies to techniques and analytics to data components' {
        foreach ($d in 'enterprise-attack', 'ics-attack') {
            $s = @($script:Cat.detectionStrategies.Values | Where-Object { $d -in @($_.domains) -and @($_.techniques).Count -and @($_.analytics).Count })
            $s.Count | Should -BeGreaterThan 0 -Because $d
            $an = $script:Cat.analytics[$s[0].analytics[0]]
            $an | Should -Not -BeNullOrEmpty
            @($an.dataComponents).Count | Should -BeGreaterThan 0 -Because $d
            foreach ($dc in $an.dataComponents) { $script:Cat.dataComponents.Contains($dc) | Should -BeTrue -Because $dc }
        }
        foreach ($s in $script:Cat.detectionStrategies.Values) {
            , $s.domains | Should -BeOfType [array]
            foreach ($t in $s.techniques) { Test-AttackUsable $t | Should -BeTrue -Because $t }
            foreach ($a in $s.analytics) { $script:Cat.analytics.Contains($a) | Should -BeTrue -Because $a }
        }
        @($script:Cat.dataComponents.Values | Where-Object { $_.deprecated }).Count | Should -BeGreaterThan 0 -Because 'deprecated data components stay, flagged as historical'
    }
    It 'keeps revoked objects with revokedBy (T1562.004 was revoked by T1686)' {
        $t = $script:Cat.techniques['T1562.004']
        $t.revoked | Should -BeTrue
        $t.revokedBy | Should -Be 'T1686'
        Test-AttackUsable 'T1562.004' | Should -BeFalse
        Test-AttackUsable 'T1686' | Should -BeTrue
    }
    It 'keeps legacy pre-2018 mitigation objects (T-numbered) out of both maps' {
        # The STIX bundle has deprecated course-of-action objects that reuse technique IDs (e.g. "Valid Accounts Mitigation" = T1078).
        $script:Cat.techniques['T1078'].name | Should -Be 'Valid Accounts'
        foreach ($m in $script:Cat.mitigations.Keys) { $m | Should -Match '^(M\d{4}|AML\.M\d{4})$' }
        $script:Cat.mitigations['M0801'].domain | Should -Be 'ics-attack'
    }
    It 'contains the ATLAS techniques under their AML ids' {
        $script:Cat.techniques['AML.T0020'].domain | Should -Be 'atlas'
        $script:Cat.techniques['AML.T0020'].name | Should -Be 'Training Data Poisoning'
        $script:Cat.techniques['AML.T0035'].name | Should -Be 'AI Artifact Collection'
    }
    It 'carries the MITRE attribution for Enterprise, ICS and ATLAS and no descriptions' {
        $script:Cat.notes | Should -Match 'ATT&CK Enterprise and ICS data'
        $script:Cat.notes | Should -Match 'ATT&CK Terms of Use'
        Get-VsatEmbeddedText 'data/attack/attack-catalog.json' | Should -Not -Match '"description"'
    }
    It 'stays within the size budget' {
        (Get-Item (Join-Path $script:RepoRoot 'data/attack/attack-catalog.json')).Length | Should -BeLessOrEqual 1.25MB
        (Get-Item $script:VsatScript).Length | Should -BeLessOrEqual 3.5MB
    }
    It 'loads the catalog in reasonable time (time printed for the CI log)' {
        $script:VsatAttackCatalogCache = $null
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $c = Get-VsatAttackCatalog
        $sw.Stop()
        Write-Host ("ATT&CK catalog parse: {0} ms on PowerShell {1} ({2})" -f $sw.ElapsedMilliseconds, $PSVersionTable.PSVersion, $PSVersionTable.PSEdition)
        $c.techniques.Count | Should -BeGreaterThan 800
        $sw.ElapsedMilliseconds | Should -BeLessThan 120000
    }
    It 'is byte-identical when regenerated' {
        # Needs the three pinned inputs in $env:VSAT_ATTACK_BUNDLES (maintainer machine); they are never committed.
        $dir = $env:VSAT_ATTACK_BUNDLES
        if (-not $dir -or -not (Test-Path -LiteralPath (Join-Path $dir 'enterprise-attack.json'))) { Set-ItResult -Skipped -Because 'bundles are not committed (set VSAT_ATTACK_BUNDLES to run)'; return }
        $imp = Join-Path $script:RepoRoot 'build/Import-AttackCatalog.ps1'
        $a = Join-Path $TestDrive 'a.json'; $b = Join-Path $TestDrive 'b.json'
        foreach ($o in $a, $b) { & pwsh -NoProfile -File $imp -EnterpriseStix (Join-Path $dir 'enterprise-attack.json') -IcsStix (Join-Path $dir 'ics-attack.json') -AtlasYaml (Join-Path $dir 'ATLAS-2026.09.yaml') -Out $o | Out-Null; $LASTEXITCODE | Should -Be 0 }
        $ha = (Get-FileHash $a -Algorithm SHA256).Hash
        $ha | Should -Be (Get-FileHash $b -Algorithm SHA256).Hash
        $ha | Should -Be (Get-FileHash (Join-Path $script:RepoRoot 'data/attack/attack-catalog.json') -Algorithm SHA256).Hash
    }
}

Describe 'ATT&CK mapping integrity (no hallucinated IDs)' {
    It 'every rule has an attack block' {
        foreach ($r in (Get-VsatRulePack).rules) { $r.Contains('attack') | Should -BeTrue -Because $r.id }
    }
    It 'every technique referenced by rules exists and is not revoked or deprecated in the pinned catalog' {
        foreach ($r in (Get-VsatRulePack).rules | Where-Object { $_.Contains('attack') }) {
            foreach ($t in @($r.attack.mitigates)) { Test-AttackUsable $t | Should -BeTrue -Because "$($r.id) -> $t" }
            if ($r.attack.mitigation) {
                $script:Cat.mitigations.Contains($r.attack.mitigation) | Should -BeTrue -Because "$($r.id) -> $($r.attack.mitigation)"
                $script:Cat.mitigations[$r.attack.mitigation].deprecated | Should -BeFalse -Because "$($r.id) -> $($r.attack.mitigation)"
                $script:Cat.mitigations[$r.attack.mitigation].revoked | Should -BeFalse -Because "$($r.id) -> $($r.attack.mitigation)"
            }
        }
    }
    It 'every rule mitigation is one ATT&CK itself links to at least one technique the rule lists' {
        foreach ($r in (Get-VsatRulePack).rules | Where-Object { $_.Contains('attack') -and $_.attack.mitigation }) {
            $linked = @($script:Cat.mitigations[$r.attack.mitigation].techniques)
            $hit = @($r.attack.mitigates | Where-Object { $_ -in $linked -or ($_ -split '\.')[0] -in $linked })
            $hit.Count | Should -BeGreaterThan 0 -Because "$($r.id): $($r.attack.mitigation) must mitigate one of $(@($r.attack.mitigates) -join ', ') in ATT&CK"
        }
    }
    It 'rules without a technique say why' {
        foreach ($r in (Get-VsatRulePack).rules | Where-Object { $_.Contains('attack') -and -not @($_.attack.mitigates).Count }) {
            [string]$r.attack.none | Should -Not -BeNullOrEmpty -Because $r.id
        }
    }
    It 'rule attack mappings pass the proposed/verified gate' {
        foreach ($r in (Get-VsatRulePack).rules | Where-Object { $_.Contains('attack') }) { Test-AttackStatusGate $r.attack $r.id }
    }
    It 'every mapping record technique is usable and its domain is the catalog domain' {
        foreach ($m in (Get-VsatAttackMappings)) {
            Test-AttackUsable $m.technique | Should -BeTrue -Because "$($m.id) -> $($m.technique)"
            # The domain comes from the catalog, never from the ID (ICS 20.1 has T1-numbered techniques).
            $m.domain | Should -Be $script:Cat.techniques[$m.technique].domain -Because $m.id
        }
    }
    It 'mapping records pass the proposed/reviewed/verified gate' {
        foreach ($m in (Get-VsatAttackMappings)) { Test-AttackStatusGate $m $m.id }
    }
    It 'every graph edge kind has a mapping record or an unmapped reason (embodies maps to no technique)' {
        $kinds = @($script:EdgeMap.mappings | ForEach-Object { $_.subject.edgeKind }) + @($script:EdgeMap.unmapped | ForEach-Object { $_.edgeKind })
        foreach ($k in 'admin-of', 'controls', 'embodies', 'network-allow', 'mgmt-reach', 'credential-exposure', 'member-of') { $kinds | Should -Contain $k }
        @($script:EdgeMap.mappings | Where-Object { $_.subject.edgeKind -eq 'embodies' }) | Should -BeNullOrEmpty
        foreach ($u in $script:EdgeMap.unmapped) { [string]$u.rationale | Should -Not -BeNullOrEmpty }
    }
    It 'the review gate rejects reviewed or verified mappings without reviewer, date and source' {
        { Test-AttackStatusGate ([ordered]@{ status = 'verified' }) 'synthetic' } | Should -Throw
        { Test-AttackStatusGate ([ordered]@{ status = 'reviewed' }) 'synthetic' } | Should -Throw
        { Test-AttackStatusGate ([ordered]@{ status = 'guessed' }) 'synthetic' } | Should -Throw
        { Test-AttackStatusGate ([ordered]@{ status = 'reviewed'; reviewer = 'a'; reviewedUtc = '2026-09-24' }) 'synthetic' } | Should -Not -Throw
        { Test-AttackStatusGate ([ordered]@{ status = 'verified'; reviewer = 'a'; reviewedUtc = '2026-09-24'; sourceRef = 'https://attack.mitre.org/' }) 'synthetic' } | Should -Not -Throw
    }
}

Describe 'ATT&CK mapping records' {
    BeforeAll {
        $script:Pos = ConvertFrom-VsatJson ([IO.File]::ReadAllText((Join-Path $script:RepoRoot 'tests/fixtures/v3/attack-positive.json')))
        $script:PosG = New-AttackFixtureGraph $script:Pos.graph
        $script:Schema = ConvertFrom-VsatJson (Get-VsatEmbeddedText 'data/attack/mappings.schema.json')
    }
    It 'validates mappings.json against mappings.schema.json' {
        # Hand-rolled check of the schema's required keys, enums and allowed keys (no schema module).
        $doc = $script:EdgeMap
        $doc.format | Should -Be $script:Schema.properties.format.const
        foreach ($k in $script:Schema.required) { $doc.Contains($k) | Should -BeTrue -Because $k }
        $item = $script:Schema.properties.mappings.items
        $whenKeys = @($item.properties.when.properties.Keys)
        $ids = @{}
        foreach ($m in $doc.mappings) {
            foreach ($k in $item.required) { $m.Contains($k) | Should -BeTrue -Because "$($m.id) needs $k" }
            foreach ($k in $m.Keys) { $item.properties.Contains($k) | Should -BeTrue -Because "$($m.id): unknown key $k" }
            $m.id | Should -Match $item.properties.id.pattern
            $ids.ContainsKey($m.id) | Should -BeFalse -Because "$($m.id) is unique"; $ids[$m.id] = $true
            @($m.subject.Keys) | Should -Be @('edgeKind') -Because "$($m.id): mappings.json holds edge subjects; rule subjects are derived"
            $m.domain | Should -BeIn $item.properties.domain.enum
            $m.mappingType | Should -BeIn $item.properties.mappingType.enum
            $m.status | Should -BeIn $item.properties.status.enum
            ($m.version -is [int] -or $m.version -is [long]) -and $m.version -ge 1 | Should -BeTrue -Because "$($m.id) version"
            @($m.factRefs).Count | Should -BeGreaterThan 0
            if ($m.Contains('when')) {
                foreach ($k in $m.when.Keys) { $k | Should -BeIn $whenKeys -Because "$($m.id) when.$k" }
                if ($m.when.Contains('targetFact')) { foreach ($k in $item.properties.when.properties.targetFact.required) { $m.when.targetFact.Contains($k) | Should -BeTrue } }
            }
        }
    }
    It 'every record has rationale, status and fixture, and reviewed or verified ones have reviewer, date and source' {
        foreach ($m in (Get-VsatAttackMappings)) {
            [string]$m.rationale | Should -Not -BeNullOrEmpty -Because $m.id
            [string]$m.fixture | Should -Not -BeNullOrEmpty -Because $m.id
            $m.rationale | Should -Not -Match '\bdetects?\b' -Because "$($m.id): a mapping is a proposal, never a detection claim"
            Test-AttackStatusGate $m $m.id
            $path, $case = ([string]$m.fixture) -split '#', 2
            Join-Path $script:RepoRoot $path | Should -Exist -Because "$($m.id) fixture"
            if ($case) { $script:Pos.cases.Contains($case) | Should -BeTrue -Because "$($m.id) fixture case $case" }
        }
        @(Get-VsatAttackMappings | Where-Object { $_.status -ne 'proposed' }) | Should -BeNullOrEmpty -Because 'every mapping ships proposed until the owner reviews it'
    }
    It 'derives one mitigation record per technique a rule lists' {
        $rules = @((Get-VsatRulePack).rules | Where-Object { $_.Contains('attack') })
        $want = 0; foreach ($r in $rules) { $want += @($r.attack.mitigates).Count }
        $derived = @(Get-VsatAttackMappings | Where-Object { $_.subject.Contains('ruleId') })
        $derived.Count | Should -Be $want
        @($derived | Where-Object { $_.mappingType -ne 'mitigation' }) | Should -BeNullOrEmpty
        $ssh = @($derived | Where-Object { $_.subject.ruleId -eq 'ESXI-SVC-SSH' -and $_.technique -eq 'T1021.004' })[0]
        $ssh.mitigation | Should -Be 'M1042'
    }
    It 'every positive fixture case yields exactly its records, and every record is hit by its own case' {
        $hit = @{}
        foreach ($c in $script:Pos.cases.Keys) {
            $got = @(Get-VsatAttackMappingsForEdge -Edge $script:Pos.cases[$c].edge -Graph $script:PosG | ForEach-Object { $_.id })
            ($got -join ',') | Should -Be (@($script:Pos.cases[$c].expect) -join ',') -Because $c
            foreach ($id in $got) { $hit["$id#$c"] = $true }
        }
        foreach ($m in $script:EdgeMap.mappings) { $hit.ContainsKey("$($m.id)#$((([string]$m.fixture) -split '#', 2)[1])") | Should -BeTrue -Because "$($m.id) is asserted by its fixture case" }
    }
    It 'does not label SSH from port 22 alone' {
        $g = [ordered]@{ nodes = @{ 'ep-vc01:vm-1' = @{ id = 'ep-vc01:vm-1'; type = 'vm' }; 'ep-vc01:host-1' = @{ id = 'ep-vc01:host-1'; type = 'host' } }; assets = @{ 'ep-vc01:host-1' = [ordered]@{ id = 'ep-vc01:host-1'; type = 'host'; facts = [ordered]@{} } }; scope = $null; entries = @() }
        $e = [ordered]@{ kind = 'mgmt-reach'; source = 'ep-vc01:vm-1'; target = 'ep-vc01:host-1'; ports = @(22) }
        $r = Get-VsatAttackEdgeResult -Edge $e -Graph $g
        @($r.attackMappings | ForEach-Object { $_.technique }) | Should -Not -Contain 'T1021.004'
        $r.attack.technique | Should -Be 'T1021'
        $r.attackNeedsEvidence.Count | Should -Be 1
        $r.attackNeedsEvidence[0].technique | Should -Be 'T1021.004'
        $r.attackNeedsEvidence[0].missingFact | Should -Be 'services'
        $r.attackNeedsEvidence[0].status | Should -Be 'missing'
        $r.attackNeedsEvidence[0].assetId | Should -Be 'ep-vc01:host-1'
        # Collected, SSH stopped: still no label, and the gap says the service was not observed running.
        $g.assets['ep-vc01:host-1'].facts.services = [ordered]@{ status = 'ok'; value = @([ordered]@{ key = 'TSM-SSH'; running = $false }) }
        $r = Get-VsatAttackEdgeResult -Edge $e -Graph $g
        @($r.attackMappings | ForEach-Object { $_.technique }) | Should -Not -Contain 'T1021.004'
        $r.attackNeedsEvidence[0].status | Should -Be 'not-observed'
        # TSM-SSH running on the ESXi host: the label holds, no gap.
        $g.assets['ep-vc01:host-1'].facts.services.value[0].running = $true
        $r = Get-VsatAttackEdgeResult -Edge $e -Graph $g
        @($r.attackMappings | ForEach-Object { $_.technique }) | Should -Be @('T1021.004')
        $r.attack.technique | Should -Be 'T1021.004'
        $r.attackNeedsEvidence | Should -BeNullOrEmpty
        # A running SSH service without port 22 on the edge is not enough either.
        $e.ports = @(443)
        (Get-VsatAttackEdgeResult -Edge $e -Graph $g).attack.technique | Should -Be 'T1021'
    }
    It 'adds ICS mappings only with OT context' {
        $g = New-AttackFixtureGraph $script:Pos.graph
        $ids = { param($e) @(Get-VsatAttackMappingsForEdge -Edge $e -Graph $g | ForEach-Object { $_.technique }) }
        $admin = [ordered]@{ kind = 'admin-of'; source = 'ad:example\ops'; target = 'ep-vc01:host-ot' }
        (Get-VsatAttackForEdge -Edge $admin -Graph $g).technique | Should -Be 'T1078.002' -Because 'the 2.x primary label is unchanged'
        & $ids $admin | Should -Contain 'T0859'
        $entry = [ordered]@{ kind = 'network-allow'; source = 'ep-vc01:vm-entry'; target = 'ep-vc01:vm-ot' }
        $m = @(Get-VsatAttackMappingsForEdge -Edge $entry -Graph $g)
        @($m | Where-Object { $_.technique -in 'T0822', 'T1133' } | ForEach-Object { "$($_.technique)/$($_.domain)/$($_.mappingType)" }) | Should -Be @('T0822/ics-attack/exposure', 'T1133/enterprise-attack/exposure')
        & $ids ([ordered]@{ kind = 'mgmt-reach'; source = 'ep-vc01:vm-1'; target = 'ep-vc01:host-ot' }) | Should -Contain 'T0886'
        # Same edges with no zones (no Purdue level anywhere): no ICS technique, no T1133.
        $g.assets = @{}
        foreach ($e in $admin, $entry, [ordered]@{ kind = 'mgmt-reach'; source = 'ep-vc01:vm-1'; target = 'ep-vc01:host-ot' }) {
            @(& $ids $e | Where-Object { $_ -in 'T0859', 'T0822', 'T0886', 'T1133' }) | Should -BeNullOrEmpty -Because "$($e.kind) without OT context"
        }
    }
    It 'negative fixture <_> produces zero unsupported technique assertions' -ForEach @((Get-ChildItem (Join-Path $PSScriptRoot 'fixtures/v3/attack-negative') -Filter *.json | Sort-Object Name | ForEach-Object { $_.Name })) {
        $f = ConvertFrom-VsatJson ([IO.File]::ReadAllText((Join-Path $PSScriptRoot "fixtures/v3/attack-negative/$_")))
        $g = New-AttackFixtureGraph $f.graph
        @($f.edges).Count | Should -BeGreaterThan 0
        foreach ($e in $f.edges) {
            $r = Get-VsatAttackEdgeResult -Edge $e -Graph $g
            $got = @($r.attackMappings | ForEach-Object { $_.technique }) + @($r.attack | Where-Object { $_ } | ForEach-Object { $_.technique })
            if ([string]$f.forbidden -eq 'all') { $got | Should -BeNullOrEmpty -Because "$($e.kind) $($e.source) -> $($e.target)" }
            else { @($got | Where-Object { $_ -in @($f.forbidden) }) | Should -BeNullOrEmpty -Because "$($e.kind) $($e.source) -> $($e.target)" }
        }
    }
}

Describe 'Get-VsatAttackForEdge' {
    BeforeAll {
        $script:G = [ordered]@{ nodes = @{
                'ad:example\ops' = @{ id = 'ad:example\ops'; type = 'group' }; 'local:ep-kvm01:ops' = @{ id = 'local:ep-kvm01:ops'; type = 'user' }
                'ep-kvm01:host' = @{ id = 'ep-kvm01:host'; type = 'kvm-host' }; 'ep-kvm01:vm/1' = @{ id = 'ep-kvm01:vm/1'; type = 'kvm-vm' }
                'ep-hv01:host' = @{ id = 'ep-hv01:host'; type = 'hyperv-host' }; 'ep-hv01:vm/1' = @{ id = 'ep-hv01:vm/1'; type = 'hyperv-vm' }
                'ep-vc01:host-1' = @{ id = 'ep-vc01:host-1'; type = 'host' }; 'ep-vc01:vm-1' = @{ id = 'ep-vc01:vm-1'; type = 'vm' }
                'ep-nsx01:mgr' = @{ id = 'ep-nsx01:mgr'; type = 'nsx-manager' }
            }
            assets = @{ 'ep-kvm01:host' = @{ id = 'ep-kvm01:host'; type = 'kvm-host'; facts = @{ services = @{ status = 'ok'; value = @(@{ key = 'ssh'; running = $true }) } } } }
        }
        function New-E([string]$Kind, [string]$S, [string]$T, $Ports) { $e = [ordered]@{ kind = $Kind; source = $S; target = $T }; if ($null -ne $Ports) { $e.ports = @($Ports) }; return $e }
    }
    It 'maps admin-of by principal prefix' {
        (Get-VsatAttackForEdge -Edge (New-E 'admin-of' 'ad:example\ops' 'ep-kvm01:host') -Graph $script:G).technique | Should -Be 'T1078.002'
        (Get-VsatAttackForEdge -Edge (New-E 'admin-of' 'upn:ops@other.corp' 'ep-kvm01:host') -Graph $script:G).technique | Should -Be 'T1078.002'
        (Get-VsatAttackForEdge -Edge (New-E 'admin-of' 'local:ep-kvm01:ops' 'ep-kvm01:host') -Graph $script:G).technique | Should -Be 'T1078.003'
    }
    It 'maps controls by source type' {
        (Get-VsatAttackForEdge -Edge (New-E 'controls' 'ep-vc01:host-1' 'ep-vc01:vm-1') -Graph $script:G).technique | Should -Be 'T1675'
        (Get-VsatAttackForEdge -Edge (New-E 'controls' 'ep-kvm01:host' 'ep-kvm01:vm/1') -Graph $script:G).technique | Should -Be 'T1059.012'
        (Get-VsatAttackForEdge -Edge (New-E 'controls' 'ep-hv01:host' 'ep-hv01:vm/1') -Graph $script:G).technique | Should -Be 'T1059.001'
        (Get-VsatAttackForEdge -Edge (New-E 'controls' 'ep-nsx01:mgr' 'ep-vc01:vm-1') -Graph $script:G).technique | Should -Be 'T1686'
    }
    It 'maps mgmt-reach to SSH only with port 22 in the edge evidence and a running SSH service' {
        (Get-VsatAttackForEdge -Edge (New-E 'mgmt-reach' 'ep-kvm01:vm/1' 'ep-kvm01:host' @(22, 16509)) -Graph $script:G).technique | Should -Be 'T1021.004'
        (Get-VsatAttackForEdge -Edge (New-E 'mgmt-reach' 'ep-kvm01:vm/1' 'ep-kvm01:host' @(16509)) -Graph $script:G).technique | Should -Be 'T1021'
        (Get-VsatAttackForEdge -Edge (New-E 'mgmt-reach' 'ep-hv01:vm/1' 'ep-hv01:host' $null) -Graph $script:G).technique | Should -Be 'T1021'
    }
    It 'returns the catalog name (parent: sub-technique) and the mapping status' {
        $a = Get-VsatAttackForEdge -Edge (New-E 'admin-of' 'ad:example\ops' 'ep-kvm01:host') -Graph $script:G
        $a.name | Should -Be 'Valid Accounts: Domain Accounts'
        $a.mappingStatus | Should -Be 'proposed'
    }
    It 'returns null for embodies and unknown kinds' {
        Get-VsatAttackForEdge -Edge (New-E 'embodies' 'ep-hv01:vm/1' 'ep-vc01:host-1') -Graph $script:G | Should -BeNullOrEmpty
        Get-VsatAttackForEdge -Edge (New-E 'no-such-kind' 'a' 'b') -Graph $script:G | Should -BeNullOrEmpty
    }
}

Describe 'ATT&CK in results' {
    BeforeAll { $script:R = Get-TestResults (Get-XplatEvidence) }
    It 'blast-radius edges carry technique ids, embodies edges carry none' {
        @($script:R.analysis.blastRadius.edges | Where-Object { $_.kind -eq 'admin-of' -and $_.source -like 'ad:*' })[0].attack.technique | Should -Be 'T1078.002'
        @($script:R.analysis.blastRadius.edges | Where-Object { $_.kind -eq 'admin-of' -and $_.source -like 'local:*' })[0].attack.technique | Should -Be 'T1078.003'
        @($script:R.analysis.blastRadius.edges | Where-Object kind -eq 'embodies' | Where-Object { $_.attack }) | Should -BeNullOrEmpty
    }
    It 'every labelled edge uses a usable catalog technique' {
        foreach ($e in @($script:R.analysis.blastRadius.edges | Where-Object { $_.attack })) { Test-AttackUsable $e.attack.technique | Should -BeTrue -Because "$($e.kind) $($e.attack.technique)" }
    }
    It 'mgmt-reach edges record the listening ports they rely on (P10)' {
        $kvm = @($script:R.analysis.blastRadius.edges | Where-Object { $_.kind -eq 'mgmt-reach' -and $_.target -eq 'ep-kvm01:host' })[0]
        @($kvm.ports) | Should -Contain 22
        $kvm.attack.technique | Should -Be 'T1021.004'
        @($kvm.attackMappings | ForEach-Object { $_.id }) | Should -Contain 'MAP-MGMT-SSH'
        $hv = @($script:R.analysis.blastRadius.edges | Where-Object { $_.kind -eq 'mgmt-reach' -and $_.target -eq 'ep-hv01:host' })[0]
        $hv.attack.technique | Should -Be 'T1021'
    }
    It 'results.rules carry the attack block' {
        $r = @($script:R.rules | Where-Object id -eq 'ESXI-SVC-SSH')[0]
        @($r.attack.mitigates) | Should -Contain 'T1021.004'
        $r.attack.mitigation | Should -Be 'M1042'
    }
    It 'Navigator layer is valid and scores only techniques that exist' {
        $l = New-VsatAttackLayer -Results $script:R
        $l.domain | Should -Be 'enterprise-attack'; $l.versions.layer | Should -Be '4.5'
        foreach ($t in $l.techniques) { $script:Cat.techniques.Contains($t.techniqueID) | Should -BeTrue; $t.score | Should -BeGreaterThan 0 }
    }
    It 'Navigator layer meets the layer format 4.5 contract' {
        $l = New-VsatAttackLayer -Results $script:R
        [string]$l.name | Should -Not -BeNullOrEmpty
        $l.versions.navigator | Should -Match '^\d+\.\d+\.\d+$'
        [version]$l.versions.navigator | Should -BeGreaterOrEqual ([version]'4.9.0')
        $l.versions.attack | Should -Be (($script:Cat.source.enterprise.version -split '\.')[0])
        @($l.techniques).Count | Should -BeGreaterThan 0
        foreach ($t in $l.techniques) {
            $t.techniqueID | Should -Match '^T\d{4}(\.\d{3})?$'
            Test-AttackUsable $t.techniqueID | Should -BeTrue
            $t.enabled | Should -BeTrue
            $t.score | Should -BeOfType [int]
            [string]$t.comment | Should -Not -BeNullOrEmpty
        }
        @($l.gradient.colors).Count | Should -BeGreaterOrEqual 2
        $l.gradient.maxValue | Should -BeGreaterThan $l.gradient.minValue
        foreach ($li in $l.legendItems) { [string]$li.label | Should -Not -BeNullOrEmpty; $li.color | Should -Match '^#[0-9a-fA-F]{6}$' }
        $ids = @($l.techniques | ForEach-Object { $_.techniqueID })
        ($ids | Select-Object -Unique).Count | Should -Be $ids.Count
        # Round-trips as JSON (what the Navigator reads).
        { ConvertTo-VsatJson $l | ConvertFrom-Json } | Should -Not -Throw
    }
    It 'scores = open paths using the technique + FAIL findings whose rule mitigates it' {
        $l = New-VsatAttackLayer -Results $script:R
        $br = $script:R.analysis.blastRadius
        $eb = @{}; foreach ($e in $br.edges) { $eb[$e.id] = $e }
        $paths = @($br.paths | Where-Object { @($_.edgeIds | Where-Object { $eb[$_].attack.technique -eq 'T1078.002' }).Count })
        $rules = @{}; foreach ($r in $script:R.rules) { $rules[$r.id] = $r }
        $fails = @($script:R.findings | Where-Object { $_.result -eq 'FAIL' -and 'T1078.002' -in @($rules[$_.ruleId].attack.mitigates) })
        $t = @($l.techniques | Where-Object techniqueID -eq 'T1078.002')[0]
        $t.score | Should -Be ($paths.Count + $fails.Count)
        $t.comment | Should -Match ([regex]::Escape([string]$paths[0].id))
    }
    It 'omits ATLAS techniques from the enterprise layer' {
        $l = New-VsatAttackLayer -Results $script:R
        @($l.techniques | Where-Object { $_.techniqueID -like 'AML.*' }) | Should -BeNullOrEmpty
    }
    It 'is deterministic for the same results' {
        (ConvertTo-VsatJson (New-VsatAttackLayer -Results $script:R)) | Should -Be (ConvertTo-VsatJson (New-VsatAttackLayer -Results $script:R))
    }
}

Describe 'ATT&CK coverage engine and per-domain layers' {
    BeforeAll {
        $script:R = Get-TestResults (Get-XplatEvidence)
        $script:Cov = $script:R.attack.coverage
        $script:ByKey = @{}; foreach ($t in $script:Cov.techniques) { $script:ByKey["$($t.domain)/$($t.id)"] = $t }
        # Results with an ICS exposure hit on an open path (T0859 on an admin-of hop into a Purdue L2 host)
        # and the same hop's enterprise primary, so both layers have content.
        $edge = [ordered]@{ id = 'e1'; kind = 'admin-of'; source = 'ad:x'; target = 'h1'; attack = [ordered]@{ technique = 'T1078.002' }
            attackMappings = @([ordered]@{ id = 'MAP-ADMIN-DOMAIN'; technique = 'T1078.002'; domain = 'enterprise-attack'; mappingType = 'exposure'; status = 'proposed' }, [ordered]@{ id = 'MAP-ICS-ADMIN'; technique = 'T0859'; domain = 'ics-attack'; mappingType = 'exposure'; status = 'proposed' })
            attackNeedsEvidence = @() }
        $script:IcsR = [ordered]@{ run = [ordered]@{ id = 'ics-run' }; status = [ordered]@{ label = 'COMPLETE' }; findings = @(); rules = @(); assets = @([ordered]@{ id = 'h1'; type = 'host'; purdueLevel = 2 })
            analysis = [ordered]@{ blastRadius = [ordered]@{ edges = @($edge); paths = @([ordered]@{ id = 'p1'; edgeIds = @('e1') }) } } }
        function Test-LayerContract($L, [string]$Domain, [string]$SourceKey) {
            [string]$L.name | Should -Not -BeNullOrEmpty
            $L.domain | Should -Be $Domain
            $L.versions.layer | Should -Be '4.5'
            [version]$L.versions.navigator | Should -BeGreaterOrEqual ([version]'4.9.0')
            $L.versions.attack | Should -Be (($script:Cat.source[$SourceKey].version -split '\.')[0])
            foreach ($t in $L.techniques) {
                $t.techniqueID | Should -Match '^T\d{4}(\.\d{3})?$'
                $script:Cat.techniques[$t.techniqueID].domain | Should -Be $Domain -Because "$($t.techniqueID) is in the $Domain layer"
                Test-AttackUsable $t.techniqueID | Should -BeTrue
                $t.enabled | Should -BeTrue; $t.score | Should -BeOfType [int]; $t.score | Should -BeGreaterThan 0
                [string]$t.comment | Should -Not -BeNullOrEmpty
            }
            $ids = @($L.techniques | ForEach-Object { $_.techniqueID }); ($ids | Select-Object -Unique).Count | Should -Be $ids.Count
            @($L.gradient.colors).Count | Should -BeGreaterOrEqual 2
            $L.gradient.maxValue | Should -BeGreaterThan $L.gradient.minValue
            foreach ($li in $L.legendItems) { [string]$li.label | Should -Not -BeNullOrEmpty; $li.color | Should -Match '^#[0-9a-fA-F]{6}$' }
            { ConvertTo-VsatJson $L | ConvertFrom-Json } | Should -Not -Throw
        }
    }
    It 'filters each layer by catalog domain: every ICS layer ID has domain ics-attack, no enterprise layer ID is ICS' {
        $e = New-VsatAttackLayer -Results $script:IcsR -Domain 'enterprise-attack'
        $i = New-VsatAttackLayer -Results $script:IcsR -Domain 'ics-attack'
        @($e.techniques.techniqueID) | Should -Be @('T1078.002')
        @($i.techniques.techniqueID) | Should -Be @('T0859')
        foreach ($t in $i.techniques) { $script:Cat.techniques[$t.techniqueID].domain | Should -Be 'ics-attack' }
        # ICS 20.1 holds T1-numbered techniques (T1691, T1695): the domain decides, never the ID pattern.
        $script:Cat.techniques['T1691'].domain | Should -Be 'ics-attack'
        foreach ($l in $e, (New-VsatAttackLayer -Results $script:R)) { foreach ($t in $l.techniques) { $script:Cat.techniques[$t.techniqueID].domain | Should -Be 'enterprise-attack' } }
    }
    It 'both layers meet the Navigator layer format 4.5 contract' {
        Test-LayerContract (New-VsatAttackLayer -Results $script:R -Domain 'enterprise-attack') 'enterprise-attack' 'enterprise'
        Test-LayerContract (New-VsatAttackLayer -Results $script:IcsR -Domain 'ics-attack') 'ics-attack' 'ics'
        # A run with no OT context has an empty ICS layer, still valid.
        $empty = New-VsatAttackLayer -Results $script:R -Domain 'ics-attack'
        @($empty.techniques).Count | Should -Be 0
        Test-LayerContract $empty 'ics-attack' 'ics'
    }
    It 'both layer descriptions say proposed and no detection validation' {
        foreach ($d in 'enterprise-attack', 'ics-attack') {
            $l = New-VsatAttackLayer -Results $script:R -Domain $d
            $l.description | Should -Match '\bproposed\b'
            $l.description | Should -Match 'no detection validation'
            $l.description | Should -Not -Match '\bdetects\b|detection coverage'
            @($l.metadata | Where-Object { $_.value -match '\bproposed\b' }).Count | Should -BeGreaterThan 0
        }
    }
    It 'coverage shows numerator and denominator for all four measures per domain' {
        foreach ($d in 'enterprise-attack', 'ics-attack') {
            foreach ($m in 'catalogCompleteness', 'reviewedMappings', 'applicableAssessed', 'unknown') {
                $p = $script:Cov.summary[$d][$m]
                $p.numerator | Should -BeOfType [int] -Because "$d $m"
                $p.denominator | Should -BeOfType [int] -Because "$d $m"
                $p.numerator | Should -BeLessOrEqual $p.denominator -Because "$d $m"
                [string]$p.label | Should -Not -BeNullOrEmpty
            }
        }
        @($script:Cov.summary.Keys) | Should -Not -Contain 'atlas'
        @($script:Cov.techniques | Where-Object { $_.domain -notin 'enterprise-attack', 'ics-attack' }) | Should -BeNullOrEmpty
    }
    It 'catalog completeness is the catalog size recorded at import (706/706 and 104/104 in 20.1)' {
        foreach ($d in 'enterprise-attack', 'ics-attack') {
            $c = $script:Cov.summary[$d].catalogCompleteness
            $c.denominator | Should -Be ([int]$script:Cat.domains[$d].activeTechniques)
            $c.numerator | Should -Be @($script:Cov.techniques | Where-Object { $_.domain -eq $d }).Count
            $c.label | Should -Match 'catalog size'
            $c.label | Should -Not -Match 'coverage'
        }
        $script:Cov.summary['enterprise-attack'].catalogCompleteness.numerator | Should -Be 706
        $script:Cov.summary['ics-attack'].catalogCompleteness.numerator | Should -Be 104
    }
    It 'reviewed mappings count the records as they are (proposed until efij reviews them)' {
        $recs = @(Get-VsatAttackMappings)
        foreach ($d in 'enterprise-attack', 'ics-attack') {
            $mine = @($recs | Where-Object { $_.domain -eq $d })
            $script:Cov.summary[$d].reviewedMappings.denominator | Should -Be $mine.Count
            $script:Cov.summary[$d].reviewedMappings.numerator | Should -Be @($mine | Where-Object { $_.status -in 'reviewed', 'verified' }).Count
        }
    }
    It 'derives applicability, assessability and control evidence from edges and findings' {
        # T1078.002: an exposure hit on an admin-of hop (xplat lab) and mitigating rules evaluated.
        $t = $script:ByKey['enterprise-attack/T1078.002']
        $t.applicability | Should -Be 'applicable'
        $t.assessability | Should -Be 'automated'
        @($t.mappings) | Should -Contain 'MAP-ADMIN-DOMAIN'
        # T1021.004: mitigated by ESXI-SVC-SSH, which has findings in the demo lab.
        $ssh = $script:ByKey['enterprise-attack/T1021.004']
        $ssh.applicability | Should -Be 'applicable'
        $ssh.controlEvidence | Should -BeIn 'pass', 'fail', 'mixed'
        # An ICS technique with a mapping and no Purdue level 0-3 anywhere: not applicable, with the reason.
        $ics = $script:ByKey['ics-attack/T0859']
        $ics.applicability | Should -Be 'not-applicable'
        $ics.applicabilityReason | Should -Match 'Purdue'
        # A technique no VSAT record maps: unknown, unassessed, with the default gap.
        $none = $script:ByKey['ics-attack/T1691']
        $none.applicability | Should -Be 'unknown'
        $none.assessability | Should -Be 'unassessed'
        $none.gap.reason | Should -Be 'no VSAT assessment route'
        $none.gap.owner | Should -Be 'assessment operator'
    }
    It 'with OT context an ICS hit is applicable' {
        $c = Get-VsatAttackCoverage -Results $script:IcsR
        $t = @($c.techniques | Where-Object { $_.domain -eq 'ics-attack' -and $_.id -eq 'T0859' })[0]
        $t.applicability | Should -Be 'applicable'
        $t.controlEvidence | Should -Be 'unknown'
        $t.gap.owner | Should -Be 'assessment operator'
        [string]$t.gap.reason | Should -Not -BeNullOrEmpty
    }
    It 'every applicable technique has a mapping, and every unknown one a gap with owner and reason' {
        foreach ($t in $script:Cov.techniques) {
            if ($t.applicability -eq 'applicable') { @($t.mappings).Count | Should -BeGreaterThan 0 -Because $t.key }
            if ($t.applicability -eq 'unknown' -or ($t.applicability -eq 'applicable' -and $t.controlEvidence -eq 'unknown')) {
                [string]$t.gap.owner | Should -Not -BeNullOrEmpty -Because $t.key
                [string]$t.gap.reason | Should -Not -BeNullOrEmpty -Because $t.key
            }
            [string]$t.gap.owner | Should -Not -Be 'unassigned'
        }
    }
    It 'takes the gap owner from the scope key gapOwner' {
        $r2 = [ordered]@{}; foreach ($k in $script:IcsR.Keys) { $r2[$k] = $script:IcsR[$k] }
        $r2.scope = [ordered]@{ gapOwner = 'OT security lead' }
        $t = @((Get-VsatAttackCoverage -Results $r2).techniques | Where-Object { $_.id -eq 'T1691' })[0]
        $t.gap.owner | Should -Be 'OT security lead'
        (New-VsatScope ([pscustomobject]@{ gapOwner = 'OT security lead' })).gapOwner | Should -Be 'OT security lead'
    }
    It 'uses Needs Evidence gaps from the edges as the gap reason' {
        $e = [ordered]@{ id = 'e9'; kind = 'mgmt-reach'; source = 'x'; target = 'h9'; attack = $null; attackMappings = @()
            attackNeedsEvidence = @([ordered]@{ mappingId = 'MAP-MGMT-SSH'; technique = 'T1021.004'; assetId = 'h9'; missingFact = 'services'; status = 'not-observed'; explanation = 'T1021.004 is not asserted: services of h9 (not-observed)' }) }
        $r = [ordered]@{ findings = @(); rules = @(); assets = @(); analysis = [ordered]@{ blastRadius = [ordered]@{ edges = @($e); paths = @() } } }
        $t = @((Get-VsatAttackCoverage -Results $r).techniques | Where-Object { $_.id -eq 'T1021.004' })[0]
        $t.applicability | Should -Be 'unknown'
        $t.gap.reason | Should -Match 'not asserted'
    }
    It 'reads every graph edge, not only the exported ones, when the analyzer passes the graph' {
        $e = [ordered]@{ id = 'e5'; kind = 'admin-of'; source = 'ad:y'; target = 'h5'; attack = $null; attackNeedsEvidence = @()
            attackMappings = @([ordered]@{ id = 'MAP-ADMIN-DOMAIN'; technique = 'T1078.002'; domain = 'enterprise-attack'; mappingType = 'exposure'; status = 'proposed' }) }
        $r = [ordered]@{ findings = @(); rules = @(); assets = @(); analysis = [ordered]@{ blastRadius = [ordered]@{ edges = @(); paths = @() } } }
        $pick = { param($c) @($c.techniques | Where-Object { $_.id -eq 'T1078.002' })[0].applicability }
        & $pick (Get-VsatAttackCoverage -Results $r) | Should -Be 'unknown'
        & $pick (Get-VsatAttackCoverage -Results $r -Graph @{ edges = @{ e5 = $e } }) | Should -Be 'applicable'
    }
    It 'redacts a gap owner name in the redacted copy' {
        $ev = Get-TestEvidence
        $ev.scope.gapOwner = 'Owner Canary 7731'
        $res = Get-TestResults $ev
        @($res.attack.coverage.techniques | Where-Object { $_.gap -and $_.gap.owner -eq 'Owner Canary 7731' }).Count | Should -BeGreaterThan 0
        $red = Get-VsatRedactedCopy -Evidence $ev -Results $res
        (ConvertTo-VsatJson $red.results -Compress) | Should -Not -Match 'Owner Canary 7731'
        (ConvertTo-VsatJson $red.evidence -Compress) | Should -Not -Match 'Owner Canary 7731'
    }
    It 'never claims detection validation' {
        @($script:Cov.techniques | Where-Object { $_.detectionValidation -ne 'not-assessed' }) | Should -BeNullOrEmpty
        $script:Cov.statement | Should -Match 'no detection validation'
    }
    It 'logs present do not mean detection' {
        # The lab forwards syslog (a log fact), yet no technique gets telemetry present or a validated detection.
        @($script:R.assets | Where-Object { $_.factStatus.Contains('syslog') }).Count | Should -BeGreaterThan 0
        @($script:Cov.techniques | Where-Object { $_.telemetry -eq 'present' }) | Should -BeNullOrEmpty
        # Telemetry requirements come from detection strategies: missing = named data components, no fact records them.
        $t = $script:ByKey['enterprise-attack/T1078']
        $t.telemetry | Should -Be 'missing'
        @($t.dataComponents).Count | Should -BeGreaterThan 0
        foreach ($dc in $t.dataComponents) { [string]$script:Cov.catalog.dataComponents[$dc] | Should -Not -BeNullOrEmpty }
        $t.detectionValidation | Should -Be 'not-assessed'
    }
    It 'carries tactic order and names so the report needs no catalog' {
        @($script:Cov.catalog.domains['ics-attack'].tactics).Count | Should -Be @($script:Cat.domains['ics-attack'].tactics).Count
        $t = $script:ByKey['enterprise-attack/T1078.002']
        $t.name | Should -Be $script:Cat.techniques['T1078.002'].name
        $t.parent | Should -Be 'T1078'
        @($t.tactics) | Should -Contain 'initial-access'
    }
    It 'is deterministic' {
        (ConvertTo-VsatJson (Get-VsatAttackCoverage -Results $script:R)) | Should -Be (ConvertTo-VsatJson (Get-VsatAttackCoverage -Results $script:R))
        (ConvertTo-VsatJson (New-VsatAttackLayer -Results $script:IcsR -Domain 'ics-attack')) | Should -Be (ConvertTo-VsatJson (New-VsatAttackLayer -Results $script:IcsR -Domain 'ics-attack'))
    }
}

Describe 'ATT&CK output files' {
    BeforeAll {
        $script:Out = Join-Path ([IO.Path]::GetTempPath()) ('vsat-attack-' + [guid]::NewGuid().ToString('N'))
        $ev = Get-TestEvidence
        $res = Get-TestResults $ev
        $script:Files = Write-VsatOutputs -Evidence $ev -Results $res -OutputDir $script:Out
    }
    AfterAll { Remove-Item -Recurse -Force $script:Out -ErrorAction SilentlyContinue }
    It 'writes all four files, lists them in the manifest and packs them in the zip' {
        $m = Get-Content -Raw (Join-Path $script:Out 'manifest.json') | ConvertFrom-Json
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $z = [IO.Compression.ZipFile]::OpenRead((Join-Path $script:Out 'assessment.vsat.zip'))
        try { $entries = @($z.Entries | ForEach-Object { $_.FullName }) } finally { $z.Dispose() }
        foreach ($n in 'attack-layer.json', 'attack-enterprise-layer.json', 'attack-ics-layer.json', 'attack-coverage.json') {
            $p = Join-Path $script:Out $n
            $p | Should -Exist
            $script:Files | Should -Contain $n
            @($m.files | Where-Object name -eq $n)[0].sha256 | Should -Be (Get-VsatSha256 -Path $p) -Because $n
            $entries | Should -Contain $n
        }
        (Get-Content -Raw (Join-Path $script:Out 'attack-ics-layer.json') | ConvertFrom-Json).domain | Should -Be 'ics-attack'
        $c = Get-Content -Raw (Join-Path $script:Out 'attack-coverage.json') | ConvertFrom-Json
        $c.summary.'enterprise-attack'.catalogCompleteness.denominator | Should -Be 706
    }
    It 'attack-layer.json equals attack-enterprise-layer.json' {
        (Get-VsatSha256 -Path (Join-Path $script:Out 'attack-layer.json')) | Should -Be (Get-VsatSha256 -Path (Join-Path $script:Out 'attack-enterprise-layer.json'))
    }
    It 'stores the coverage the report view reads in results' {
        $r = Get-Content -Raw (Join-Path $script:Out 'results.json') | ConvertFrom-Json
        $r.attack.coverage.summary.'ics-attack'.catalogCompleteness.denominator | Should -Be 104
        @($r.attack.coverage.techniques).Count | Should -Be 810
    }
}
