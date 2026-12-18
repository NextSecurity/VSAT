BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Fx = Join-Path $PSScriptRoot 'fixtures/v3/import'
    Register-VsatSecret 'CanarySecret-8841'
    Write-VsatLog -Level debug -Message 'login failed for user with password=CanarySecret-8841'
    function New-SmallRun([string]$Name, [string]$Import = 'valid', [switch]$Redact) {
        # A small evidence set with the Task 5 import canaries: redacting the demo lab takes minutes.
        $ev = New-VsatEvidence -Mode fixture
        Import-VsatFacilityEvidence -Evidence $ev -Path (Join-Path $script:Fx $Import)
        $res = Get-TestResults $ev
        $out = Join-Path $TestDrive $Name
        $files = Write-VsatOutputs -Evidence $ev -Results $res -OutputDir $out -Redact:$Redact
        return @{ ev = $ev; res = $res; out = $out; files = $files }
    }
    function Get-ZipEntries([string]$Path) {
        # name -> bytes, for every entry.
        Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
        $z = [System.IO.Compression.ZipFile]::OpenRead($Path)
        try {
            $h = [ordered]@{}
            foreach ($e in $z.Entries) { $s = $e.Open(); $ms = New-Object IO.MemoryStream; try { $s.CopyTo($ms); $h[$e.FullName] = $ms.ToArray() } finally { $s.Dispose(); $ms.Dispose() } }
            return $h
        }
        finally { $z.Dispose() }
    }
    function Get-Text([byte[]]$Bytes) { [Text.Encoding]::UTF8.GetString($Bytes) }
    $script:Run = New-SmallRun 'main' -Redact
    $script:Zip = Get-ZipEntries (Join-Path $script:Run.out 'assessment.vsat.zip')
    $script:RedZip = Get-ZipEntries (Join-Path $script:Run.out 'assessment.redacted.vsat.zip')
    $script:Em = ConvertFrom-VsatJson (Get-Text $script:Zip['evidence-manifest.json'])
    $script:RedEm = ConvertFrom-VsatJson (Get-Text $script:RedZip['evidence-manifest.json'])
}

Describe 'Canonical evidence manifest (vsat-evidence-manifest/1)' {
    It 'writes evidence-manifest.json into the zip before the receipt' {
        $script:Zip.Contains('evidence-manifest.json') | Should -BeTrue
        $script:Run.files | Should -Contain 'evidence-manifest.json'
        # Never rewritten: the copy beside the zip equals the zipped copy after Complete-VsatReceipt.
        $disk = [IO.File]::ReadAllBytes((Join-Path $script:Run.out 'evidence-manifest.json'))
        (Get-VsatSha256 -Bytes $disk) | Should -Be (Get-VsatSha256 -Bytes $script:Zip['evidence-manifest.json'])
        (Get-Content -Raw (Join-Path $script:Run.out 'manifest.json') | ConvertFrom-Json).receipt | Should -Match '^[0-9A-Z-]+$'
        # It lists every other entry, the pre-receipt manifest.json included, with the zipped bytes.
        @($script:Em.files.name) | Should -Contain 'manifest.json'
        @($script:Em.files.name | Sort-Object) | Should -Be @($script:Zip.Keys | Where-Object { $_ -ne 'evidence-manifest.json' } | Sort-Object)
        foreach ($f in $script:Em.files) {
            $f.sha256 | Should -Be (Get-VsatSha256 -Bytes $script:Zip[$f.name]) -Because $f.name
            $f.bytes | Should -Be $script:Zip[$f.name].Length -Because $f.name
        }
        ($script:Em.files | Where-Object { $_.name -eq 'evidence.json' }).role | Should -Be 'raw-evidence'
        ($script:Em.files | Where-Object { $_.name -eq 'manifest.json' }).role | Should -Be 'package-manifest'
    }

    It 'is canonical JSON with the schema''s required keys' {
        $text = Get-Text $script:Zip['evidence-manifest.json']
        ConvertTo-VsatCanonicalJson (ConvertFrom-VsatJson $text) | Should -BeExactly $text
        $schema = ConvertFrom-VsatJson (Get-VsatEmbeddedText 'data/import-schemas/evidence-manifest-1.json')
        foreach ($k in $schema.required) { $script:Em.Contains($k) | Should -BeTrue -Because $k }
        foreach ($k in $script:Em.Keys) { $schema.properties.Contains($k) | Should -BeTrue -Because $k }
        $script:Em.format | Should -Be 'vsat-evidence-manifest/1'
        $script:Em.classification | Should -Be 'sensitive infrastructure map'
        $script:Em.accessRestriction | Should -Be 'owner-only; share the redacted package'
        $script:Em.runId | Should -Be $script:Run.res.run.id
        $script:Em.Contains('parent') | Should -BeFalse
    }

    It 'separates raw, normalized, results, catalog and rule digests' {
        $d = $script:Em.digests
        @($d.Keys | Sort-Object) | Should -Be @('catalog', 'normalizedFacts', 'rawEvidence', 'results', 'rules')
        foreach ($k in $d.Keys) { $d[$k] | Should -Match '^[0-9a-f]{64}$' -Because $k }
        @($d.Values | Select-Object -Unique).Count | Should -Be 5
        $d.rawEvidence | Should -Be (Get-VsatSha256 -Bytes $script:Zip['evidence.json'])
        $d.results | Should -Be (Get-VsatSha256 -Bytes $script:Zip['results.json'])
        $d.catalog | Should -Be (Get-VsatSha256 -Text (Get-VsatEmbeddedText 'data/attack/attack-catalog.json'))
    }

    It 'canonical hashing is stable across runs of the same evidence' {
        $out2 = Join-Path $TestDrive 'again'
        $null = Write-VsatOutputs -Evidence $script:Run.ev -Results $script:Run.res -OutputDir $out2
        $em2 = ConvertFrom-VsatJson ([IO.File]::ReadAllText((Join-Path $out2 'evidence-manifest.json')))
        # rawEvidence changes with the log the run writes into evidence.json; the rest must not.
        foreach ($k in 'normalizedFacts', 'catalog', 'rules') { $em2.digests[$k] | Should -Be $script:Em.digests[$k] -Because $k }
        # Order of assets and relationships does not matter; a changed fact does.
        $copy = ConvertFrom-VsatJson (ConvertTo-VsatJson $script:Run.ev)
        [array]::Reverse($copy.assets); [array]::Reverse($copy.relationships)
        Get-VsatNormalizedFactsDigest -Evidence $copy | Should -Be $script:Em.digests.normalizedFacts
        # The definition in evidence-manifest-1.json, computed independently.
        $ids = [string[]]@($copy.assets.id); [Array]::Sort($ids, [StringComparer]::Ordinal)
        $rj = [string[]]@($copy.relationships | ForEach-Object { ConvertTo-VsatCanonicalJson $_ }); [Array]::Sort($rj, [StringComparer]::Ordinal)
        $spec = [ordered]@{ assets = @(foreach ($i in $ids) { $a = @($copy.assets | Where-Object { $_.id -ceq $i })[0]; [ordered]@{ id = $a.id; type = $a.type; facts = $a.facts } }); relationships = @($rj | ForEach-Object { ConvertFrom-VsatJson $_ }) }
        Get-VsatCanonicalHash $spec | Should -Be $script:Em.digests.normalizedFacts
        $copy.assets[0].facts.import.value.name = 'changed'
        Get-VsatNormalizedFactsDigest -Evidence $copy | Should -Not -Be $script:Em.digests.normalizedFacts
    }

    It 'lists collection failures and sign-offs' {
        $ev = New-VsatEvidence -Mode fixture
        Import-VsatFacilityEvidence -Evidence $ev -Path (Join-Path $script:Fx 'malformed')
        $ev.scope.signoffs = @([ordered]@{ ruleId = 'ESXI-SVC-SSH'; asset = '*'; decision = 'satisfied'; reviewer = 'reviewer-1'; dateUtc = '2026-12-01'; evidenceRef = 'ticket-1' })
        $out = Join-Path $TestDrive 'failures'
        $null = Write-VsatOutputs -Evidence $ev -Results (Get-TestResults $ev) -OutputDir $out
        $em = ConvertFrom-VsatJson ([IO.File]::ReadAllText((Join-Path $out 'evidence-manifest.json')))
        $bad = @($ev.collection.collectors | Where-Object { $_.status -ne 'ok' })
        $bad.Count | Should -BeGreaterThan 0
        @($em.collectionFailures.collector | Sort-Object) | Should -Be @($bad.name | Sort-Object)
        foreach ($f in $em.collectionFailures) { $f.status | Should -Not -Be 'ok'; $f.error | Should -Not -BeNullOrEmpty }
        $em.signoffs[0].reviewer | Should -Be 'reviewer-1'
    }

    It 'redacts import provenance' {
        $all = (@($script:RedZip.Values | ForEach-Object { Get-Text $_ }) -join "`n")
        foreach ($s in 'owner-canary-4417', 'approver-canary-5512', 'record-owner-canary-7710', 'site-owner-canary-3301', 'SN-CANARY-90817', 'SN-CANARY-55120', 'facilities.canary@example.com', 'netops.canary@example.com') {
            $all | Should -Not -Match ([regex]::Escape($s)) -Because $s
        }
        # The original package keeps them.
        Get-Text $script:Zip['evidence.json'] | Should -Match 'SN-CANARY-90817'
    }

    It 'redacted manifest names the parent digest and method and holds no reverse map' {
        $script:RedEm.parent.manifestSha256 | Should -Be (Get-VsatSha256 -Bytes $script:Zip['evidence-manifest.json'])
        $script:RedEm.parent.redactionMethod | Should -Be 'consistent pseudonyms (Get-VsatRedactedCopy)'
        @($script:RedEm.parent.Keys | Sort-Object) | Should -Be @('manifestSha256', 'redactionMethod')
        $script:RedEm.accessRestriction | Should -Be 'redacted copy; review before sharing'
        @($script:RedEm.files.name | Sort-Object) | Should -Be @($script:RedZip.Keys | Where-Object { $_ -ne 'evidence-manifest.json' } | Sort-Object)
        foreach ($f in $script:RedEm.files) { $f.sha256 | Should -Be (Get-VsatSha256 -Bytes $script:RedZip[$f.name]) -Because $f.name }
        $script:RedEm.digests.rawEvidence | Should -Not -Be $script:Em.digests.rawEvidence
        $all = (@($script:RedZip.Values | ForEach-Object { Get-Text $_ }) -join "`n")
        $names = @($script:Run.ev.assets | ForEach-Object { [string]$_.name } | Where-Object { $_.Length -ge 3 } | Select-Object -Unique)
        $names.Count | Should -BeGreaterThan 0
        foreach ($n in $names) { $all | Should -Not -Match ([regex]::Escape($n)) -Because $n }
    }

    It 'contains no secret canary' {
        foreach ($f in Get-ChildItem -Recurse -File $script:Run.out) {
            if ($f.Extension -eq '.zip') { continue }
            (Get-Content -Raw $f.FullName) | Should -Not -Match 'CanarySecret-8841' -Because $f.Name
        }
        foreach ($z in $script:Zip, $script:RedZip) { foreach ($k in $z.Keys) { Get-Text $z[$k] | Should -Not -Match 'CanarySecret-8841' -Because $k } }
    }

    It 'reads a v3 package as manifest-unsigned and labels only results of that evidence' {
        $pkg = Read-VsatPackage -Path (Join-Path $script:Run.out 'assessment.vsat.zip')
        $pkg.provenance.state | Should -Be 'manifest-unsigned'
        $ev = ConvertTo-VsatLiveEvidence $pkg.evidence
        (Get-TestResults $ev).provenance.state | Should -Be 'manifest-unsigned'
        # A fresh run after the read is not the package's evidence and carries no provenance.
        (Get-TestResults (New-VsatEvidence -Mode fixture)).Contains('provenance') | Should -BeFalse
        (Read-VsatPackage -Path (Join-Path $PSScriptRoot 'fixtures/compat-2.8/assessment.vsat.zip')).provenance.state | Should -Be 'legacy-unsigned'
    }

    It 'copies the replayed package''s evidence manifest into results, never into a fresh run''s' {
        # Not circular for a replay: the manifest describes the input package, not this run's files.
        $pkg = Read-VsatPackage -Path (Join-Path $script:Run.out 'assessment.vsat.zip')
        $res = Get-TestResults (ConvertTo-VsatLiveEvidence $pkg.evidence)
        $res.evidenceManifest.format | Should -Be 'vsat-evidence-manifest/1'
        foreach ($k in 'rawEvidence', 'normalizedFacts', 'results', 'catalog', 'rules') { $res.evidenceManifest.digests[$k] | Should -Be $script:Em.digests[$k] -Because $k }
        @($res.evidenceManifest.files.name) | Should -Be @($script:Em.files.name)
        (Get-TestResults (New-VsatEvidence -Mode fixture)).Contains('evidenceManifest') | Should -BeFalse
        $legacy = Read-VsatPackage -Path (Join-Path $PSScriptRoot 'fixtures/compat-2.8/assessment.vsat.zip')
        (Get-TestResults (ConvertTo-VsatLiveEvidence $legacy.evidence)).Contains('evidenceManifest') | Should -BeFalse
    }

    It 'replays a package whose evidence manifest does not parse, and says so' {
        $dir = Join-Path $TestDrive 'bad-em'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        foreach ($n in $script:Zip.Keys) { [IO.File]::WriteAllBytes((Join-Path $dir $n), $script:Zip[$n]) }
        [IO.File]::WriteAllText((Join-Path $dir 'evidence-manifest.json'), '{not json')
        $zip = Join-Path $TestDrive 'bad-em.zip'
        [System.IO.Compression.ZipFile]::CreateFromDirectory($dir, $zip)
        $pkg = Read-VsatPackage -Path $zip
        $res = Get-TestResults (ConvertTo-VsatLiveEvidence $pkg.evidence)
        $res.evidenceManifest.status | Should -Be 'unreadable'
        $res.evidenceManifest.Contains('digests') | Should -BeFalse
    }

    It 'keeps asset names out of the redacted copy of a replay' {
        $pkg = Read-VsatPackage -Path (Join-Path $script:Run.out 'assessment.vsat.zip')
        $ev = ConvertTo-VsatLiveEvidence $pkg.evidence
        $res = Get-TestResults $ev
        $res.Contains('evidenceManifest') | Should -BeTrue
        $out = Join-Path $TestDrive 'replay-redact'
        Write-VsatOutputs -Evidence $ev -Results $res -OutputDir $out -Redact | Out-Null
        $red = Get-ZipEntries (Join-Path $out 'assessment.redacted.vsat.zip')
        $all = (@($red.Values | ForEach-Object { Get-Text $_ }) -join "`n")
        $names = @($script:Run.ev.assets | ForEach-Object { [string]$_.name } | Where-Object { $_.Length -ge 3 } | Select-Object -Unique)
        foreach ($n in $names) { $all | Should -Not -Match ([regex]::Escape($n)) -Because $n }
    }
}

Describe 'Evidence report view (assets/report/views/evidence.js)' {
    It 'is embedded after the VsatViews hook, with its own stylesheet' {
        $js = Get-VsatEmbeddedText 'assets/report/report.js'
        $hook = $js.IndexOf('window.VsatViews = ')
        $reg = $js.IndexOf("window.VsatViews.register('evidence', 'Evidence'")
        $hook | Should -BeGreaterThan -1
        $reg | Should -BeGreaterThan $hook
        Get-VsatEmbeddedText 'assets/report/report.css' | Should -Match '\.ev-state \{'
    }
}
