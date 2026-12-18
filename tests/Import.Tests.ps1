BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Fx = Join-Path $PSScriptRoot 'fixtures/v3/import'
    function Get-ImportRun([string]$Dir) {
        $ev = Get-TestEvidence
        Import-VsatFacilityEvidence -Evidence $ev -Path $Dir
        return $ev
    }
    function Get-ImportCollector($Evidence, [string]$Id) { @($Evidence.collection.collectors | Where-Object { $_.name -eq "import:$Id" })[0] }
    function Get-ImportAssets($Evidence, [string]$Id) { @($Evidence.assets | Where-Object { $_.id -like "import:${Id}:*" }) }
    function Copy-ImportFixture([string]$Name) {
        $d = Join-Path $TestDrive ($Name + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        Copy-Item -LiteralPath (Join-Path $script:Fx $Name) -Destination $d -Recurse
        return $d
    }
    function Invoke-ImportCli([string[]]$CliArgs) {
        $t = @(& $script:Shell -NoProfile -File $script:VsatScript @CliArgs 2>&1 | ForEach-Object { [string]$_ }) -join "`n"
        return @{ exit = $LASTEXITCODE; text = $t }
    }
    $script:Valid = Get-ImportRun (Join-Path $script:Fx 'valid')
    $script:Malformed = Get-ImportRun (Join-Path $script:Fx 'malformed')
    # PEM and AWS key shapes are written at test time so no key-like string is committed.
    $script:SecretDir = Copy-ImportFixture 'secrets'
    [IO.File]::WriteAllText((Join-Path $script:SecretDir 'pem.json'), '[{ "id": "b3", "name": "bmc-3", "note": "-----BEGIN OPENSSH ' + 'PRIVATE KEY-----" }]')
    [IO.File]::WriteAllText((Join-Path $script:SecretDir 'aws.csv'), "id,name,note`nv1,vault-1,AKIA" + ('Q' * 16) + "`n")
    $script:Secrets = Get-ImportRun $script:SecretDir
}

Describe 'Facility import (vsat-import/1)' {
    It 'imports the canonical fixture into namespaced assets with provenance' {
        foreach ($id in 'dcim', 'netinv', 'power', 'deps') { (Get-ImportCollector $script:Valid $id).status | Should -Be 'ok' -Because $id }
        $sw = @(Get-ImportAssets $script:Valid 'netinv')
        $sw.Count | Should -Be 2
        $a = $sw | Where-Object { $_.id -eq 'import:netinv:sw-a' }
        $a.type | Should -Be 'switch'
        $a.endpoint | Should -Be 'import:netinv'
        $a.facts.import.status | Should -Be 'ok'
        $a.facts.import.value.serial | Should -Be 'SN-CANARY-90817'
        $a.provenance.sourceId | Should -Be 'netinv'
        $a.provenance.recordId | Should -Be 'sw-a'
        $a.provenance.collectedUtc | Should -Be '2026-12-02T09:30:00Z'
        $a.provenance.validUntil | Should -Be '2027-06-30T00:00:00Z'
        $a.provenance.confidence | Should -Be 'imported'
        # Same asset shape as Add-VsatAsset, plus provenance.
        $ref = Add-VsatAsset -Evidence (New-VsatEvidence -Mode fixture) -Id 'shape-check' -Type 'switch' -Endpoint 'x'
        @($a.Keys | Where-Object { $_ -ne 'provenance' }) -join ',' | Should -Be (@($ref.Keys) -join ',')
        # CSV: quoted comma and escaped quote; formula-looking text stays text.
        (@(Get-ImportAssets $script:Valid 'dcim') | Where-Object { $_.id -eq 'import:dcim:site-b' }).facts.import.value.city | Should -Be 'Lab City, North "Annex"'
        (@(Get-ImportAssets $script:Valid 'power') | Where-Object { $_.id -eq 'import:power:pdu-a1' }).facts.import.value.note | Should -Be '=1+1'
        # Dependencies become relationships, not assets.
        @(Get-ImportAssets $script:Valid 'deps').Count | Should -Be 0
        $rel = @($script:Valid.relationships | Where-Object { $_.provenance -eq 'import:deps' })
        $rel.Count | Should -Be 3
        @($rel | Where-Object { $_.type -eq 'feeds-power' }).Count | Should -Be 2
        ($rel | Where-Object { $_.props.recordId -eq 'd3' }).type | Should -Be 'depends'
        ($rel | Where-Object { $_.props.recordId -eq 'd1' }).props.sourceId | Should -Be 'deps'
        @($script:Valid.import.sources).Count | Should -Be 4
        $script:Valid.import.reconcile[0].basis | Should -Be 'serial'
        (Get-VsatImportCoverage -Evidence $script:Valid).state | Should -Be 'ASSESSED'
    }

    It 'rejects <case> as a whole file' -ForEach @(
        @{ case = 'malformed JSON'; set = 'malformed'; id = 'badjson'; msg = 'not valid JSON' }
        @{ case = 'a CSV with ragged rows'; set = 'malformed'; id = 'ragged'; msg = 'row 2 has 2 fields' }
        @{ case = 'JSON nested 40 deep'; set = 'malformed'; id = 'deep'; msg = 'deeper than 32' }
        @{ case = 'a path with ..'; set = 'malformed'; id = 'traversal'; msg = "contains '..'" }
        @{ case = 'an absolute file path'; set = 'malformed'; id = 'absolute'; msg = 'absolute' }
        @{ case = 'a record without id'; set = 'malformed'; id = 'noid'; msg = 'has no id' }
        @{ case = 'a repeated record id'; set = 'malformed'; id = 'dupid'; msg = 'appears twice' }
        @{ case = 'a format with no reader'; set = 'malformed'; id = 'noadapter'; msg = 'no reader' }
        @{ case = 'a password column with a value'; set = 'secrets'; id = 'password'; msg = "field 'password'" }
        @{ case = 'an Authorization value'; set = 'secrets'; id = 'authorization'; msg = 'Authorization' }
        @{ case = 'an SNMP community'; set = 'secrets'; id = 'community'; msg = "field 'Community'" }
        @{ case = 'a PEM private key'; set = 'secrets'; id = 'pem'; msg = 'PEM private key' }
        @{ case = 'an AWS access key'; set = 'secrets'; id = 'aws'; msg = 'AWS access key' }
    ) {
        $ev = if ($set -eq 'malformed') { $script:Malformed } else { $script:Secrets }
        $c = Get-ImportCollector $ev $id
        $c.status | Should -Be 'error'
        $c.objectCount | Should -Be 0
        $c.error | Should -Match ([regex]::Escape($msg))
        @(Get-ImportAssets $ev $id).Count | Should -Be 0
        # The rest of the folder is still read.
        (Get-ImportCollector $ev 'good').status | Should -Be 'ok'
    }

    It 'never echoes a rejected secret' {
        $all = ($script:Secrets.collection | ConvertTo-Json -Depth 8) + (@($script:VsatLog | ForEach-Object { $_.message }) -join "`n")
        $all | Should -Not -Match 'hunter2-canary|public-canary|dXNlcjpwYXNz|AKIAQQQQ'
    }

    It 'rejects 200 001 rows and a 33 MiB file, both generated at test time' {
        $d = Copy-ImportFixture 'oversize'
        $sb = [Text.StringBuilder]::new("id,name`n")
        for ($i = 1; $i -le 200001; $i++) { [void]$sb.Append("p$i,n`n") }
        [IO.File]::WriteAllText((Join-Path $d 'rows.csv'), $sb.ToString())
        $fs = [IO.File]::Create((Join-Path $d 'big.json'))
        try { $fs.SetLength(33MB) } finally { $fs.Dispose() }
        $ev = Get-ImportRun $d
        foreach ($c in @(@{ id = 'rows'; msg = 'more than 200000 rows' }, @{ id = 'big'; msg = 'larger than 32 MiB' })) {
            $col = Get-ImportCollector $ev $c.id
            $col.status | Should -Be 'error' -Because $c.id
            $col.error | Should -Match ([regex]::Escape($c.msg))
            @(Get-ImportAssets $ev $c.id).Count | Should -Be 0
        }
    }

    It 'rejects a file reached through a symlink' {
        $d = Copy-ImportFixture 'valid'
        $target = Join-Path $TestDrive ('outside-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.csv')
        Copy-Item -LiteralPath (Join-Path $d 'sites.csv') -Destination $target
        Remove-Item -LiteralPath (Join-Path $d 'sites.csv')
        try { New-Item -ItemType SymbolicLink -Path (Join-Path $d 'sites.csv') -Target $target -ErrorAction Stop | Out-Null }
        catch { Set-ItResult -Skipped -Because "this runner cannot create a symlink: $($_.Exception.Message)"; return }
        $ev = Get-ImportRun $d
        (Get-ImportCollector $ev 'dcim').error | Should -Match 'link'
        @(Get-ImportAssets $ev 'dcim').Count | Should -Be 0
        (Get-ImportCollector $ev 'netinv').status | Should -Be 'ok'
    }

    It 'refuses a bad import.json before any output (exit 3)' {
        $d = Join-Path $TestDrive 'badmanifest'
        New-Item -ItemType Directory -Path $d | Out-Null
        foreach ($m in @('{ "format": "vsat-import/2", "sources": [] }', '{ "format": "vsat-import/1", "sources": [ { "id": "a", "kind": "toaster", "file": "a.csv", "format": "csv", "collectedUtc": "2026-12-01T00:00:00Z" } ] }', '{ "format": "vsat-import/1", "sources": [ { "id": "a", "kind": "site", "file": "a.csv", "format": "csv", "collectedUtc": "2026-12-01T00:00:00Z" } ], "reconcile": [ { "a": "x", "b": "y", "basis": "ip", "approvedBy": "z" } ] }')) {
            [IO.File]::WriteAllText((Join-Path $d 'import.json'), $m)
            { Read-VsatImportManifest -Path $d } | Should -Throw
        }
        $out = Join-Path $TestDrive 'badmanifest-out'
        $all = @(Invoke-VsatMain -A @{ Demo = $true; Cli = $true; ImportEvidence = $d; NoBrowser = $true; OutputPath = $out } 6>&1)
        @($all | Where-Object { $_ -is [int] })[-1] | Should -Be 3
        ($all | Out-String) | Should -Match 'never IP address or name'
        Join-Path $out 'results.json' | Should -Not -Exist
    }

    It 'makes no network or target calls' {
        Mock Connect-VsatTarget { throw 'network' }
        Mock Invoke-VsatRest { throw 'network' }
        Mock Invoke-VsatLiveCollection { throw 'network' }
        Mock Invoke-VsatPlatformCollection { throw 'network' }
        $out = Join-Path $TestDrive 'offline'
        $all = @(Invoke-VsatMain -A @{ Demo = $true; Cli = $true; ImportEvidence = (Join-Path $script:Fx 'valid'); NoBrowser = $true; OutputPath = $out } 6>$null)
        @($all | Where-Object { $_ -is [int] })[-1] | Should -Be 1
        Should -Invoke Connect-VsatTarget -Times 0 -Exactly
        Should -Invoke Invoke-VsatRest -Times 0 -Exactly
        Should -Invoke Invoke-VsatLiveCollection -Times 0 -Exactly
        Should -Invoke Invoke-VsatPlatformCollection -Times 0 -Exactly
        $ev = (Read-VsatPackage -Path (Join-Path $out 'assessment.vsat.zip')).evidence
        @($ev.assets | Where-Object { $_.id -like 'import:*' }).Count | Should -Be 6
        $d = (Get-Content -Raw (Join-Path $out 'results.json') | ConvertFrom-Json).coverage.domains | Where-Object { $_.id -eq 'facility-import' }
        $d.state | Should -Be 'ASSESSED'
        $d.mandatory | Should -BeTrue
    }

    It 'stores redundancy groups in the shape Get-VsatImpact reads' {
        $ev = Get-TestEvidence
        $pnic = @(Get-VsatImpact -Context (New-VsatRuleContext -Evidence $ev -ProfileName standard) | Where-Object { $_.redundancy -eq 'unverified' -and $_.componentType -eq 'pnic' })[0].component
        $d = Join-Path $TestDrive 'rg'
        New-Item -ItemType Directory -Path $d | Out-Null
        [IO.File]::WriteAllText((Join-Path $d 'import.json'), '{ "format": "vsat-import/1", "sources": [ { "id": "dcim", "kind": "redundancy-group", "file": "rg.csv", "format": "csv", "collectedUtc": "2026-12-01T00:00:00Z" }, { "id": "bad", "kind": "redundancy-group", "file": "bad.csv", "format": "csv", "collectedUtc": "2026-12-01T00:00:00Z" } ] }')
        [IO.File]::WriteAllText((Join-Path $d 'rg.csv'), "id,mode,members`nrg-any,Any,`"$pnic; import:dcim:other`"`n")
        [IO.File]::WriteAllText((Join-Path $d 'bad.csv'), "id,mode,members`nrg-x,some,a;b`n")
        Import-VsatFacilityEvidence -Evidence $ev -Path $d
        $g = @($ev.assets | Where-Object { $_.id -eq 'import:dcim:rg-any' })[0]
        $g.type | Should -Be 'redundancy-group'
        $g.facts.import.value.mode | Should -Be 'any'
        @($g.facts.import.value.members) | Should -Be @($pnic, 'import:dcim:other')
        (Get-ImportCollector $ev 'bad').error | Should -Match 'needs mode all or any'
        $p = @(Get-VsatImpact -Context (New-VsatRuleContext -Evidence $ev -ProfileName standard) | Where-Object { $_.component -eq $pnic })[0]
        $p.redundancy | Should -Be 'redundant'
    }

    It 'never merges two records on IP or name' {
        $sw = @(Get-ImportAssets $script:Valid 'netinv')
        @($sw | ForEach-Object { $_.id } | Select-Object -Unique).Count | Should -Be 2
        @($sw | ForEach-Object { $_.facts.import.value.ip } | Select-Object -Unique) | Should -Be '10.20.0.1'
        @($sw | ForEach-Object { $_.name } | Select-Object -Unique) | Should -Be 'core-sw'
    }

    It 'records owner and approvedBy' {
        $sw = @(Get-ImportAssets $script:Valid 'netinv')
        ($sw | Where-Object { $_.id -eq 'import:netinv:sw-a' }).provenance.owner | Should -Be 'facilities.canary@example.com'
        ($sw | Where-Object { $_.id -eq 'import:netinv:sw-b' }).provenance.owner | Should -Be 'record-owner-canary-7710'
        $sw[0].provenance.approvedBy | Should -Be 'approver-canary-5512'
        (@(Get-ImportAssets $script:Valid 'power'))[0].provenance.approvedBy | Should -BeNullOrEmpty
        ($script:Valid.import.sources | Where-Object { $_.id -eq 'dcim' }).owner | Should -Be 'owner-canary-4417'
    }

    It 'redacts import owners, approvers, record IDs, serials and e-mail addresses' {
        $out = Join-Path $TestDrive 'redact'
        # A small evidence set: redacting the whole demo lab takes minutes and adds nothing here.
        $ev = New-VsatEvidence -Mode fixture
        Import-VsatFacilityEvidence -Evidence $ev -Path (Join-Path $script:Fx 'valid')
        $null = Write-VsatOutputs -Evidence $ev -Results (Get-TestResults $ev) -OutputDir $out -Redact
        $red = (Get-Content -Raw (Join-Path $out 'redacted/evidence.json')) + (Get-Content -Raw (Join-Path $out 'redacted/results.json')) + (Get-Content -Raw (Join-Path $out 'report.redacted.html'))
        foreach ($s in 'owner-canary-4417', 'approver-canary-5512', 'record-owner-canary-7710', 'site-owner-canary-3301', 'SN-CANARY-90817', 'SN-CANARY-55120', 'facilities.canary@example.com', 'netops.canary@example.com', 'sw-a', 'pdu-a1') {
            $red | Should -Not -Match ([regex]::Escape($s)) -Because $s
        }
        # The original package keeps them.
        Get-Content -Raw (Join-Path $out 'evidence.json') | Should -Match 'SN-CANARY-90817'
    }

    It 'a rejected file makes the run exit 2' {
        $out = Join-Path $TestDrive 'cli-rejected'
        $r = Invoke-ImportCli @('-Demo', '-Cli', '-NoBrowser', '-ImportEvidence', (Join-Path $script:Fx 'malformed'), '-OutputPath', $out)
        $r.exit | Should -Be 2
        @($r.text -split "`n" | Where-Object { $_.Trim() })[-1] | Should -Match '^ Receipt: '
        $res = Get-Content -Raw (Join-Path $out 'results.json') | ConvertFrom-Json
        $d = $res.coverage.domains | Where-Object { $_.id -eq 'facility-import' }
        $d.state | Should -Be 'INCOMPLETE'
        $d.mandatory | Should -BeTrue
        $res.status.exitCode | Should -Be 2
        # A replay of that package reproduces the incomplete state from the evidence.
        $rp = Invoke-ImportCli @('-Replay', (Join-Path $out 'assessment.vsat.zip'), '-Cli', '-NoBrowser', '-OutputPath', (Join-Path $TestDrive 'cli-rejected-replay'))
        $rp.exit | Should -Be 2
    }

    It 'is not applicable and not mandatory without imports' {
        $c = Get-VsatImportCoverage -Evidence (New-VsatEvidence -Mode fixture)
        $c.state | Should -Be 'NOT_APPLICABLE'
        $c.mandatory | Should -BeFalse
    }

    It 'keeps the code lists in step with the schema' {
        $s = Get-VsatImportSchema
        @($s['$defs'].kind.enum).Count | Should -Be 25
        foreach ($t in @($s['$defs'].record.properties.type.enum)) { $t | Should -BeIn @('contains', 'runs-on', 'connects', 'uplink', 'neighbor', 'member-of', 'enforces', 'applies-to', 'routes', 'depends', 'manages', 'stores', 'feeds-power', 'cools', 'backed-up-by', 'authorized-for', 'observed-flow') }
        $s['x-vsat-limits'].maxBytesPerFile | Should -Be $script:VsatImportLimits.maxBytes
        $s['x-vsat-limits'].maxRowsPerFile | Should -Be $script:VsatImportLimits.maxRows
    }
}

Describe 'Facility import scale' -Tag 'Slow' {
    It 'imports a 30 MiB valid JSON file within 120 s' {
        $d = Join-Path $TestDrive 'scale'
        New-Item -ItemType Directory -Path $d | Out-Null
        [IO.File]::WriteAllText((Join-Path $d 'import.json'), '{ "format": "vsat-import/1", "sources": [ { "id": "big", "kind": "passive-asset", "file": "big.json", "format": "json", "collectedUtc": "2026-12-01T00:00:00Z" } ] }')
        $pad = 'x' * 150
        $sb = [Text.StringBuilder]::new('[')
        $i = 0
        while ($sb.Length -lt 30MB) {
            if ($i) { [void]$sb.Append(',') }
            $i++
            [void]$sb.Append('{"id":"pa-').Append($i).Append('","name":"asset ').Append($i).Append('","site":"site-a","note":"').Append($pad).Append('"}')
        }
        [void]$sb.Append(']')
        [IO.File]::WriteAllText((Join-Path $d 'big.json'), $sb.ToString())
        $sb = $null
        $ev = Get-TestEvidence
        $sw = [Diagnostics.Stopwatch]::StartNew()
        Import-VsatFacilityEvidence -Evidence $ev -Path $d
        $sw.Stop()
        Write-Host ("30 MiB import: {0} records in {1:n1} s on {2} {3}" -f $i, $sw.Elapsed.TotalSeconds, $PSVersionTable.PSEdition, $PSVersionTable.PSVersion)
        (Get-ImportCollector $ev 'big').status | Should -Be 'ok'
        (Get-ImportCollector $ev 'big').objectCount | Should -Be $i
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 120
    }
}
