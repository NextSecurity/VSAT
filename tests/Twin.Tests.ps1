BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Sites = Join-Path $PSScriptRoot 'fixtures/v3/sites'
    function Get-SiteEvidence([string]$Site) {
        $x = Get-Content -Raw (Join-Path $script:Sites "$Site/expected.json") | ConvertFrom-Json
        switch ($x.base) {
            'demo' { $ev = Get-TestEvidence }
            'hyperv' {
                $ev = New-VsatEvidence -Mode fixture
                $ep = Add-VsatEndpoint -Evidence $ev -Type hyperv -Address 'hv01.example.local'
                Invoke-VsatHyperVCollection -Evidence $ev -Endpoint $ep -ImportedJson ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'fixtures/hyperv-collector.json')))
            }
            'kvm' {
                $ev = New-VsatEvidence -Mode fixture
                $ep = Add-VsatEndpoint -Evidence $ev -Type kvm -Address 'kvm01.example.local'
                Invoke-VsatKvmCollection -Evidence $ev -Endpoint $ep -ImportedText ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'fixtures/kvm-collector.txt')))
            }
        }
        if ($x.scopeZones) { $ev.scope.zones = @($x.scopeZones | ForEach-Object { ConvertTo-VsatHashtable $_ }) }
        Import-VsatFacilityEvidence -Evidence $ev -Path (Join-Path $script:Sites $Site)
        Set-VsatScopeAnnotations -Evidence $ev
        return @{ evidence = $ev; expected = $x }
    }
    function Get-CountBy($Items, [string]$Field) {
        $h = @{}
        foreach ($i in @($Items)) { $h[[string]$i[$Field]] = [int]$h[[string]$i[$Field]] + 1 }
        return $h
    }
    function New-SmallEvidence {
        # Two imported switches with the same serial, nothing else.
        param([object[]]$Reconcile = @())
        $d = Join-Path $TestDrive ('small-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Path $d | Out-Null
        [IO.File]::WriteAllText((Join-Path $d 'sw.csv'), "id,name,serial`nsw-1,core-1,SN-1`nsw-2,core-1,SN-1`nsw-3,core-3,SN-3`n")
        $m = [ordered]@{ format = 'vsat-import/1'; sources = @([ordered]@{ id = 'net'; kind = 'switch'; file = 'sw.csv'; format = 'csv'; collectedUtc = '2026-12-01T00:00:00Z' }); reconcile = $Reconcile }
        [IO.File]::WriteAllText((Join-Path $d 'import.json'), (ConvertTo-Json $m -Depth 5))
        $ev = New-VsatEvidence -Mode fixture
        Import-VsatFacilityEvidence -Evidence $ev -Path $d
        return $ev
    }
    $script:Site = @{}
    foreach ($s in 'site-a', 'site-b', 'site-c') {
        $x = Get-SiteEvidence $s
        $script:Site[$s] = @{ evidence = $x.evidence; expected = $x.expected; twin = (New-VsatTwin -Evidence $x.evidence) }
    }
}

Describe 'Dependency twin (Task 7)' {
    It 'reproduces the known inventory of <s>' -ForEach @(@{ s = 'site-a' }, @{ s = 'site-b' }, @{ s = 'site-c' }) {
        $x = $script:Site[$s]
        $t = $x.twin; $e = $x.expected
        foreach ($c in @($x.evidence.collection.collectors | Where-Object { $_.name -like 'import:*' })) { $c.status | Should -Be 'ok' -Because $c.name }
        @($t.nodes).Count | Should -Be $e.nodes
        @($t.edges).Count | Should -Be $e.edges
        $t.totals.nodes | Should -Be $e.nodes
        $t.truncated | Should -BeFalse
        $kinds = Get-CountBy $t.nodes 'kind'
        foreach ($p in $e.nodeKinds.PSObject.Properties) { [int]$kinds[$p.Name] | Should -Be $p.Value -Because "node kind $($p.Name)" }
        foreach ($g in @{ edgeKinds = (Get-CountBy $t.edges 'kind'); edgeStatus = (Get-CountBy $t.edges 'status'); nodeStatus = (Get-CountBy $t.nodes 'status') }.GetEnumerator()) {
            $want = @{}; foreach ($p in $e.($g.Key).PSObject.Properties) { $want[$p.Name] = [int]$p.Value }
            ($g.Value.Keys | Sort-Object | ForEach-Object { "$_=$($g.Value[$_])" }) -join ',' | Should -Be (($want.Keys | Sort-Object | ForEach-Object { "$_=$($want[$_])" }) -join ',') -Because $g.Key
        }
        $gaps = Get-CountBy $t.gaps 'kind'
        ($gaps.Keys | Sort-Object | ForEach-Object { "$_=$($gaps[$_])" }) -join ',' | Should -Be (($e.gaps.PSObject.Properties | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ',')
        @($t.conflicts).Count | Should -Be $e.conflicts
        @($t.redundancyGroups).Count | Should -Be $e.redundancyGroups
        @($t.services).Count | Should -Be $e.services
        foreach ($p in $e.merged.PSObject.Properties) { @(($t.nodes | Where-Object { $_.id -eq $p.Name }).merged) | Should -Be @($p.Value) }
        if ($e.zones) { foreach ($p in $e.zones.PSObject.Properties) { @($t.nodes | Where-Object { $_.zone -eq $p.Name }).Count | Should -Be $p.Value } }
        # Only the ten edge kinds of the design.
        @($t.edges | Where-Object { $_.kind -notin @('runs-on', 'depends-on', 'feeds-power', 'cools', 'managed-by', 'authorized-for', 'routes', 'enforces', 'backed-up-by', 'observed-flow') }) | Should -BeNullOrEmpty
    }

    It 'maps manages A->B to managed-by B->A and reads declared and redundancy groups' {
        $t = $script:Site['site-b'].twin
        $m = @($t.edges | Where-Object { $_.relationship -eq 'manages|import:rf:bmc-1|ep-hv01:host' })
        $m.Count | Should -Be 1
        $m[0].kind | Should -Be 'managed-by'
        $m[0].source | Should -Be 'ep-hv01:host'
        $m[0].target | Should -Be 'import:rf:bmc-1'
        (@($t.edges | Where-Object { $_.sourceRecordId -eq 'b7' })[0]).status | Should -Be 'declared'
        $g = @($t.redundancyGroups | Where-Object { $_.id -eq 'import:rg:rg-pdu' })[0]
        $g.mode | Should -Be 'any'
        @($g.members) | Should -Be @('import:pdus:pdu-a', 'import:pdus:pdu-b')
        # The same group shape gives Get-VsatImpact (Task 9a) its declared redundancy.
        (@($script:Site['site-b'].evidence.assets | Where-Object { $_.id -eq 'import:rg:rg-pdu' })[0]).facts.import.value.mode | Should -Be 'any'
    }

    It 'keeps conflicting IDs distinct until a reconcile entry is approved' {
        $t = New-VsatTwin -Evidence (New-SmallEvidence)
        @($t.nodes).Count | Should -Be 3
        $c = @($t.conflicts)
        $c.Count | Should -Be 1
        "$($c[0].a)|$($c[0].b)|$($c[0].field)" | Should -Be 'import:net:sw-1|import:net:sw-2|serial'
        (@($t.nodes | Where-Object { $_.id -eq 'import:net:sw-1' })[0]).conflict.with | Should -Be 'import:net:sw-2'
        $ok = New-VsatTwin -Evidence (New-SmallEvidence -Reconcile @([ordered]@{ a = 'import:net:sw-1'; b = 'import:net:sw-2'; basis = 'serial'; approvedBy = 'facility-lead' }))
        @($ok.nodes).Count | Should -Be 2
        @($ok.conflicts).Count | Should -Be 0
        @((@($ok.nodes | Where-Object { $_.id -eq 'import:net:sw-1' })[0]).merged) | Should -Be @('import:net:sw-2')
        # An approved pair whose serials differ is not merged: the values decide, not the approval alone.
        $bad = New-VsatTwin -Evidence (New-SmallEvidence -Reconcile @([ordered]@{ a = 'import:net:sw-1'; b = 'import:net:sw-3'; basis = 'serial'; approvedBy = 'facility-lead' }))
        @($bad.nodes).Count | Should -Be 3
        @($bad.gaps | Where-Object { $_.kind -eq 'reconcile-not-applied' }).Count | Should -Be 1
        # The Task 5 fixture approves sw-a with site-a, which has no serial: no merge.
        $ev = Get-TestEvidence
        Import-VsatFacilityEvidence -Evidence $ev -Path (Join-Path $PSScriptRoot 'fixtures/v3/import/valid')
        $v = New-VsatTwin -Evidence $ev
        @($v.nodes | Where-Object { $_.id -in @('import:netinv:sw-a', 'import:dcim:site-a') }).Count | Should -Be 2
        # Same name and IP address (core-sw, 10.20.0.1) never merge or conflict.
        @($v.nodes | Where-Object { $_.id -like 'import:netinv:*' }).Count | Should -Be 2
        @($v.conflicts) | Should -BeNullOrEmpty
    }

    It 'a missing dependency shows unknown, never observed' {
        $t = $script:Site['site-a'].twin
        $n = @($t.nodes | Where-Object { $_.id -eq 'unknown:import:nb-devices:ldap-01' })
        $n.Count | Should -Be 1
        $n[0].status | Should -Be 'unknown'
        $e = @($t.edges | Where-Object { $_.target -eq 'unknown:import:nb-devices:ldap-01' })
        $e.Count | Should -Be 1
        $e[0].status | Should -Be 'unknown'
        $e[0].source | Should -Be 'import:svc:svc-erp'
        @($t.gaps | Where-Object { $_.nodeId -eq 'unknown:import:nb-devices:ldap-01' -and $_.kind -eq 'missing-dependency' }).Count | Should -Be 1
        foreach ($u in @($t.nodes | Where-Object { $_.kind -eq 'unknown' })) {
            $u.status | Should -Be 'unknown'
            @($t.edges | Where-Object { ($_.source -eq $u.id -or $_.target -eq $u.id) -and $_.status -ne 'unknown' }) | Should -BeNullOrEmpty
        }
    }

    It 'never derives authorized-for from connectivity' {
        foreach ($s in 'site-a', 'site-b', 'site-c') {
            $t = $script:Site[$s].twin
            $kind = @{}; foreach ($n in $t.nodes) { $kind[$n.id] = $n.kind }
            foreach ($e in @($t.edges | Where-Object { $_.kind -eq 'authorized-for' })) {
                $kind[$e.source] | Should -BeIn @('identity-group', 'identity-member')
                $e.relationship | Should -Match '^authorized-for\|'
            }
        }
        $c = $script:Site['site-c'].twin
        @($c.edges | Where-Object { $_.kind -eq 'authorized-for' } | ForEach-Object { $_.sourceRecordId } | Sort-Object) | Should -Be @('c2', 'c3')
        # routes and observed-flow stay what they are, never authorization.
        (@($c.edges | Where-Object { $_.sourceRecordId -eq 'f1' })[0]).kind | Should -Be 'observed-flow'
        (@($c.edges | Where-Object { $_.sourceRecordId -eq 'c5' })[0]).kind | Should -Be 'routes'
        @($c.gaps | Where-Object { $_.kind -eq 'authorization-not-from-identity' -and $_.sourceRecordId -eq 'c6' }).Count | Should -Be 1
        @($script:Site['site-a'].twin.edges | Where-Object { $_.kind -eq 'authorized-for' }) | Should -BeNullOrEmpty
    }

    It 'every node and edge traces to an evidence asset or relationship' {
        foreach ($s in 'site-a', 'site-b', 'site-c') {
            $ev = $script:Site[$s].evidence; $t = $script:Site[$s].twin
            $assets = @{}; foreach ($a in $ev.assets) { $assets[$a.id] = $a }
            $rels = @{}; foreach ($r in $ev.relationships) { $rels["$($r.type)|$($r.source)|$($r.target)"] = $r }
            foreach ($n in $t.nodes) {
                if ($n.kind -eq 'unknown') { $rels.ContainsKey($n.via) | Should -BeTrue -Because $n.id }
                else { $assets.ContainsKey($n.id) | Should -BeTrue -Because $n.id }
                foreach ($m in @($n.merged | Where-Object { $_ })) { $assets.ContainsKey($m) | Should -BeTrue }
                if ($n.status -ne 'observed' -and $n.kind -ne 'unknown') { $n.sourceRecordId | Should -Be $assets[$n.id].provenance.recordId }
            }
            foreach ($e in $t.edges) {
                $rels.ContainsKey($e.relationship) | Should -BeTrue -Because $e.id
                $e.id | Should -Be (Get-VsatGraphEdgeId $e.source $e.kind $e.target)
                if ($e.status -in @('imported', 'declared')) { $e.sourceRecordId | Should -Be $rels[$e.relationship].props.recordId; $e.collectedUtc | Should -Not -BeNullOrEmpty; $e.owner | Should -Not -BeNullOrEmpty }
            }
        }
    }

    It 'computes edge IDs equal to Get-VsatGraphEdgeId for awkward names' {
        $ev = New-VsatEvidence -Mode fixture
        $names = @('ep-kvm01:vm/<img src=x onerror=alert(9)>', 'a"b', 'c\d', "tab`there", 'caf' + [char]0xE9, 'x' + [char]0x1 + 'y')
        foreach ($n in $names) { [void](Add-VsatAsset -Evidence $ev -Id $n -Type 'vm' -Endpoint 'x') }
        [void](Add-VsatAsset -Evidence $ev -Id 'h' -Type 'host' -Endpoint 'x')
        foreach ($n in $names) { Add-VsatRelationship -Evidence $ev -Source $n -Target 'h' -Type 'runs-on' }
        $t = New-VsatTwin -Evidence $ev
        @($t.edges).Count | Should -Be $names.Count
        foreach ($e in $t.edges) { $e.id | Should -BeExactly (Get-VsatGraphEdgeId $e.source 'runs-on' 'h') }
    }

    It 'is deterministic' {
        $ev = $script:Site['site-a'].evidence
        $h1 = Get-VsatCanonicalHash $script:Site['site-a'].twin
        $copy = ConvertTo-VsatHashtable (ConvertFrom-Json (ConvertTo-VsatJson $ev))
        # Same evidence in a different order gives the same twin.
        $rnd = [Random]::new(7)
        $copy.assets = @($copy.assets | Sort-Object { $rnd.Next() })
        $copy.relationships = @($copy.relationships | Sort-Object { $rnd.Next() })
        Get-VsatCanonicalHash (New-VsatTwin -Evidence $copy) | Should -Be $h1
        # Two records naming the same missing node: the unknown node is the same in either order.
        $two = New-VsatEvidence -Mode fixture
        [void](Add-VsatAsset -Evidence $two -Id 's1' -Type 'service' -Endpoint 'x')
        foreach ($rid in 'z9', 'a1') { Add-VsatRelationship -Evidence $two -Source 's1' -Target 'import:x:gone' -Type depends -Provenance 'import:x' -Props ([ordered]@{ recordId = $rid }) }
        $fwd = Get-VsatCanonicalHash (New-VsatTwin -Evidence $two)
        $two.relationships.Reverse()
        Get-VsatCanonicalHash (New-VsatTwin -Evidence $two) | Should -Be $fwd
        (@((New-VsatTwin -Evidence $two).nodes | Where-Object { $_.kind -eq 'unknown' })[0]).sourceRecordId | Should -Be 'a1'
    }

    It 'stops at maxNodes and reports truncated' {
        $ev = $script:Site['site-a'].evidence
        $t = New-VsatTwin -Evidence $ev -Bounds @{ maxNodes = 10; maxEdges = 1000000 }
        @($t.nodes).Count | Should -Be 10
        $t.truncated | Should -BeTrue
        foreach ($e in $t.edges) { @($t.nodes | Where-Object { $_.id -eq $e.source -or $_.id -eq $e.target }).Count | Should -BeGreaterThan 0 }
        $e5 = New-VsatTwin -Evidence $ev -Bounds @{ maxNodes = 200000; maxEdges = 5 }
        @($e5.edges).Count | Should -Be 5
        $e5.truncated | Should -BeTrue
    }

    It 'projects at most the bounded share for the report, services first' {
        $t = $script:Site['site-a'].twin
        $p = Get-VsatTwinProjection -Twin $t -MaxNodes 6 -MaxEdges 3
        @($p.nodes).Count | Should -Be 6
        @($p.edges).Count | Should -BeLessOrEqual 3
        $p.truncated | Should -BeTrue
        $p.totals.nodes | Should -Be 122
        $p.totals.edges | Should -Be 115
        # The high-criticality service and what it depends on come first.
        $p.nodes[0].id | Should -Be 'import:svc:svc-erp'
        @($p.nodes | ForEach-Object { $_.id }) | Should -Contain 'ep-vc01:vm-207'
        $ids = @{}; foreach ($n in $p.nodes) { $ids[$n.id] = $true }
        foreach ($e in $p.edges) { $ids[$e.source] -and $ids[$e.target] | Should -BeTrue }
        $full = Get-VsatTwinProjection -Twin $t
        $full.truncated | Should -BeFalse
        @($full.nodes).Count | Should -Be 122
    }

    It 'stores the projection in results and writes twin.json into the package' {
        $ev = Get-TestEvidence
        Import-VsatFacilityEvidence -Evidence $ev -Path (Join-Path $script:Sites 'site-a')
        $r = Get-TestResults $ev
        $r.analysis.twin.status | Should -Be 'ok'
        # 121, not 122: correlation resolves the demo's vcenter: reference, so its unknown node goes.
        $r.analysis.twin.totals.nodes | Should -Be 121
        @($r.analysis.twin.nodes).Count | Should -Be 121
        # Correlation keeps an imported relationship whose end is missing, so the gap survives.
        @($r.analysis.twin.nodes | Where-Object { $_.id -eq 'unknown:import:nb-devices:ldap-01' -and $_.status -eq 'unknown' }).Count | Should -Be 1
        @($ev.relationships | Where-Object { $_.target -eq 'import:nb-devices:ldap-01' }).Count | Should -Be 1
        $out = Join-Path $TestDrive 'pkg'
        New-Item -ItemType Directory -Path $out | Out-Null
        $files = Write-VsatOutputs -Evidence $ev -Results $r -OutputDir $out
        $files | Should -Contain 'twin.json'
        $j = Get-Content -Raw (Join-Path $out 'twin.json') | ConvertFrom-Json
        @($j.nodes).Count | Should -Be 121
        # Correlation also adds dvPortgroup -> NSX segment connects (depends-on in the twin).
        $seg = @($ev.relationships | Where-Object { $_.provenance -eq 'correlation.segmentId' }).Count
        $seg | Should -BeGreaterThan 0
        @($j.edges).Count | Should -Be (115 + $seg)
        (Read-VsatPackage -Path (Join-Path $out 'assessment.vsat.zip')).entries | Should -Contain 'twin.json'
        # A replay without the analyzer's cache rebuilds the same twin.
        $script:VsatTwinLast = $null
        Get-VsatCanonicalHash (Get-VsatTwin -Evidence $ev -Results $r) | Should -Be (Get-VsatCanonicalHash (New-VsatTwin -Evidence $ev))
    }

    It 'redacts import people, record IDs and serials in the twin projection' {
        # Small evidence: redaction of the full demo takes minutes on a loaded runner.
        $ev = New-VsatEvidence -Mode fixture
        Import-VsatFacilityEvidence -Evidence $ev -Path (Join-Path $PSScriptRoot 'fixtures/v3/import/valid')
        $r = Get-TestResults $ev
        $plain = ConvertTo-VsatJson $r.analysis.twin
        $plain | Should -Match 'owner-canary-4417'
        $red = (Get-VsatRedactedCopy -Evidence $ev -Results $r).results
        $txt = ConvertTo-VsatJson $red.analysis.twin
        foreach ($c in 'owner-canary-4417', 'approver-canary-5512', 'SN-CANARY-90817', 'facilities.canary@example.com', 'record-owner-canary-7710') { $txt | Should -Not -Match ([regex]::Escape($c)) }
    }

    It 'makes no network or target calls' {
        Mock Connect-VsatTarget { throw 'network' }
        Mock Invoke-VsatRest { throw 'network' }
        Mock Invoke-VsatLiveCollection { throw 'network' }
        $null = New-VsatTwin -Evidence $script:Site['site-c'].evidence
        Should -Invoke Connect-VsatTarget -Times 0
        Should -Invoke Invoke-VsatRest -Times 0
        Should -Invoke Invoke-VsatLiveCollection -Times 0
    }
}

Describe 'Imported relationships stay out of the blast-radius graph (plan C5)' {
    It 'an imported runs-on, connects and stores leave the graph, blast radius and impact unchanged' {
        $view = {
            param([bool]$WithImport)
            $ev = Get-TestEvidence
            if ($WithImport) {
                $d = Join-Path $TestDrive ('c5-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
                New-Item -ItemType Directory -Path $d | Out-Null
                # vm-201 runs on host-10, is on dvportgroup-101 and stores on datastore-11; the import claims otherwise.
                $deps = @(
                    [ordered]@{ id = 'r1'; from = 'ep-vc01:vm-201'; to = 'ep-vc01:host-20'; type = 'runs-on' }
                    [ordered]@{ id = 'r2'; from = 'ep-vc01:vm-201'; to = 'ep-nsx01:/infra/segments/db'; type = 'connects' }
                    [ordered]@{ id = 'r3'; from = 'ep-vc01:vm-201'; to = 'ep-vc01:datastore-13'; type = 'stores' }
                )
                [IO.File]::WriteAllText((Join-Path $d 'deps.json'), (ConvertTo-Json @($deps) -Depth 4))
                $m = [ordered]@{ format = 'vsat-import/1'; sources = @([ordered]@{ id = 'deps'; kind = 'dependency'; file = 'deps.json'; format = 'json'; collectedUtc = '2026-12-01T00:00:00Z' }) }
                [IO.File]::WriteAllText((Join-Path $d 'import.json'), (ConvertTo-Json $m -Depth 5))
                Import-VsatFacilityEvidence -Evidence $ev -Path $d
                @($ev.relationships | Where-Object { ([string]$_.provenance).StartsWith('import:') }).Count | Should -Be 3
            }
            Invoke-VsatCorrelation -Evidence $ev
            Set-VsatScopeAnnotations -Evidence $ev
            $ctx = New-VsatRuleContext -Evidence $ev -ProfileName 'standard'
            $g = New-VsatSecurityGraph -Context $ctx -Findings @()
            $b = Get-VsatBlastRadius -Graph $g -Context $ctx
            $b.bounds.elapsedMs = 0
            [ordered]@{
                edges  = (Get-VsatOrdinalSorted @($g.edges.Keys)) -join ','
                nodes  = @($g.nodes.Keys).Count
                blast  = Get-VsatCanonicalHash ([ordered]@{ entries = $b.entries; paths = $b.paths; needsEvidence = $b.needsEvidence })
                impact = Get-VsatCanonicalHash @(Get-VsatImpact -Context $ctx)
            }
        }
        $plain = & $view $false
        $imported = & $view $true
        foreach ($k in $plain.Keys) { $imported[$k] | Should -Be $plain[$k] -Because $k }
    }
}
