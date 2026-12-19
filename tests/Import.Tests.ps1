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
        @{ case = 'a CSV file given as a Redfish export'; set = 'malformed'; id = 'noadapter'; msg = 'not a redfish export' }
        @{ case = 'a password column with a value'; set = 'secrets'; id = 'password'; msg = "field 'password'" }
        @{ case = 'a column whose name ends in a secret word'; set = 'secrets'; id = 'bmc'; msg = "field 'bmc_password'" }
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

    It 'reads <name> as a secret field: <secret>' -ForEach @(
        foreach ($n in 'password', 'Community', 'bmc_password', 'snmpCommunity', 'SNMPCommunity', 'api_key', 'apiKey', 'apiToken', 'clientSecret', 'private_key', 'community_string', 'password_hash', 'aws_secret_access_key', 'passphrase') { @{ name = $n; secret = $true } }
        foreach ($n in 'password_policy', 'passwordExpiry', 'pwdLastSet', 'tokenUrl', 'secretariat', 'community_name', 'keyboard', 'name', 'site') { @{ name = $n; secret = $false } }
    ) {
        $name -match $script:VsatImportSecretField | Should -Be $secret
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
        # A dependency end that matches no asset (a host name) becomes an unknown twin node.
        $d = Copy-ImportFixture 'valid'
        [IO.File]::WriteAllText((Join-Path $d 'deps.json'), (Get-Content -Raw (Join-Path $d 'deps.json')).TrimEnd().TrimEnd(']') + ', { "id": "d4", "from": "import:netinv:sw-b", "to": "db-canary-host-4410" } ]')
        # A zone, a firewall rule naming it in a ';' list, and an 'any' redundancy group: tokens must line up.
        [IO.File]::WriteAllText((Join-Path $d 'zones.csv'), "id,name,zone`nz1,zone-host-canary,dmz-canary`nz2,zone-two-canary,LAB CITY`n")
        [IO.File]::WriteAllText((Join-Path $d 'fw.csv'), "id,name,action,from,to,port`nr1,allow-canary,allow,dmz-canary;web-canary,any,any`n")
        [IO.File]::WriteAllText((Join-Path $d 'rg.csv'), "id,name,mode,members`ng1,pdu-pair-canary,any,import:power:pdu-a1;import:power:pdu-b1`n")
        $m = Get-Content -Raw (Join-Path $d 'import.json')
        $m = $m.Replace('"sources": [', '"sources": [ { "id": "zones", "kind": "passive-asset", "file": "zones.csv", "format": "csv", "collectedUtc": "2026-12-03T10:00:00Z" }, { "id": "fw", "kind": "firewall-rule", "file": "fw.csv", "format": "csv", "collectedUtc": "2026-12-03T10:00:00Z" }, { "id": "rg", "kind": "redundancy-group", "file": "rg.csv", "format": "csv", "collectedUtc": "2026-12-03T10:00:00Z" },')
        [IO.File]::WriteAllText((Join-Path $d 'import.json'), $m)
        # A small evidence set: redacting the whole demo lab takes minutes and adds nothing here.
        $ev = New-VsatEvidence -Mode fixture
        Import-VsatFacilityEvidence -Evidence $ev -Path $d
        $res = Get-TestResults $ev
        $null = Write-VsatOutputs -Evidence $ev -Results $res -OutputDir $out -Redact
        $red = (Get-Content -Raw (Join-Path $out 'redacted/evidence.json')) + (Get-Content -Raw (Join-Path $out 'redacted/results.json')) + (Get-Content -Raw (Join-Path $out 'report.redacted.html'))
        $zip = [IO.Compression.ZipFile]::OpenRead((Join-Path $out 'assessment.redacted.vsat.zip'))
        try { foreach ($e in $zip.Entries) { $r = [IO.StreamReader]::new($e.Open()); try { $red += $r.ReadToEnd() } finally { $r.Dispose() } } } finally { $zip.Dispose() }
        # Free text in extra columns, site and rack values and unmatched dependency ends are imported values too.
        # 'Lab City' covers both city cells; 'Annex' alone is not checked: it is in the EU 2024/2690 framework name.
        foreach ($s in 'owner-canary-4417', 'approver-canary-5512', 'record-owner-canary-7710', 'site-owner-canary-3301', 'SN-CANARY-90817', 'SN-CANARY-55120', 'facilities.canary@example.com', 'netops.canary@example.com', 'sw-a', 'pdu-a1', 'Lab City', 'rack-1', 'db-canary-host-4410', 'dmz-canary', 'web-canary') {
            $red | Should -Not -Match ([regex]::Escape($s)) -Because $s
        }
        # Case-sensitive: rule text says 'north-south'.
        $red | Should -Not -MatchExactly 'North'
        # The original package keeps them.
        $orig = Get-Content -Raw (Join-Path $out 'evidence.json')
        foreach ($s in 'SN-CANARY-90817', 'Lab City', 'db-canary-host-4410') { $orig | Should -Match ([regex]::Escape($s)) -Because $s }
        # The redacted twin keeps its shape: every edge end is a node, edge kinds are unchanged.
        $twin = (Get-Content -Raw (Join-Path $out 'redacted/results.json') | ConvertFrom-Json).analysis.twin
        $ids = @($twin.nodes | ForEach-Object { $_.id })
        foreach ($e in @($twin.edges)) { $e.source | Should -BeIn $ids; $e.target | Should -BeIn $ids }
        @($twin.edges | ForEach-Object { $_.kind } | Sort-Object) | Should -Be @($res.analysis.twin.edges | ForEach-Object { $_.kind } | Sort-Object)
        @($twin.nodes | Where-Object { $_.kind -eq 'unknown' }).Count | Should -Be 1
        @($twin.redundancyGroups)[0].mode | Should -Be 'any'
        $rev = Get-Content -Raw (Join-Path $out 'redacted/evidence.json') | ConvertFrom-Json
        $rule = @($rev.assets | Where-Object { $_.type -eq 'firewall-rule' })[0].facts.import.value
        $rule.to, $rule.port | Should -Be @('any', 'any')
        $zone = @($twin.nodes | Where-Object { $_.id -like 'import:zones:*' })[0].zone
        $zone | Should -Match '^text-\d{4}$'
        ($rule.from -split ';')[0] | Should -Be $zone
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
        @($s['$defs'].kind.enum).Count | Should -Be 27
        @($s.properties.sources.items.properties.format.enum) | Should -Be @($script:VsatImportReaders.Keys | Sort-Object)
        foreach ($t in @($s['$defs'].record.properties.type.enum)) { $t | Should -BeIn @('contains', 'runs-on', 'connects', 'uplink', 'neighbor', 'member-of', 'enforces', 'applies-to', 'routes', 'depends', 'manages', 'stores', 'feeds-power', 'cools', 'backed-up-by', 'authorized-for', 'observed-flow') }
        $s['x-vsat-limits'].maxBytesPerFile | Should -Be $script:VsatImportLimits.maxBytes
        $s['x-vsat-limits'].maxRowsPerFile | Should -Be $script:VsatImportLimits.maxRows
    }
}

Describe 'Native adapters (NetBox, Redfish)' {
    BeforeAll {
        $script:NetBox = Get-ImportRun (Join-Path $script:Fx 'netbox')
        $script:Redfish = Get-ImportRun (Join-Path $script:Fx 'redfish')
        function Get-NativeAsset($Evidence, [string]$Id) { @($Evidence.assets | Where-Object { $_.id -eq $Id })[0] }
        function New-NativeDir([string]$Name, [string]$Manifest, [hashtable]$Files) {
            $d = Join-Path $TestDrive ($Name + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
            New-Item -ItemType Directory -Path $d | Out-Null
            [IO.File]::WriteAllText((Join-Path $d 'import.json'), $Manifest)
            foreach ($k in $Files.Keys) { [IO.File]::WriteAllText((Join-Path $d $k), $Files[$k]) }
            return $d
        }
    }

    It 'maps a NetBox export to sites, racks, devices and power feeds' {
        (Get-ImportCollector $script:NetBox 'nb').status | Should -Be 'ok'
        $site = Get-NativeAsset $script:NetBox 'import:nb:site-1'
        $site.type | Should -Be 'site'
        $site.name | Should -Be 'Canary Site 8812'
        $site.facts.import.value.status | Should -Be 'active'
        (Get-NativeAsset $script:NetBox 'import:nb:rack-1').type | Should -Be 'rack'
        (Get-NativeAsset $script:NetBox 'import:nb:rack-1').facts.import.value.site | Should -Be 'site-1'
        $host1 = Get-NativeAsset $script:NetBox 'import:nb:device-1'
        $host1.type | Should -Be 'dcim-device'
        $host1.site | Should -Be 'site-1'
        $v = $host1.facts.import.value
        $v.serial | Should -Be 'SN-NBCANARY-3391'
        $v.rack | Should -Be 'rack-1'
        $v.manufacturer | Should -Be 'Acme'
        $v.model | Should -Be 'R760'
        $v.role | Should -Be 'hypervisor'
        $v.primaryIp | Should -Be '10.30.0.11/24'
        # A role slug that names a VSAT kind types the device; NetBox 3.x device_role is read too.
        (Get-NativeAsset $script:NetBox 'import:nb:device-2').type | Should -Be 'pdu'
        (Get-NativeAsset $script:NetBox 'import:nb:device-3').type | Should -Be 'firewall'
        $feed = Get-NativeAsset $script:NetBox 'import:nb:power-feed-1'
        $feed.type | Should -Be 'power-feed'
        $feed.facts.import.value.feedType | Should -Be 'primary'
        $feed.provenance.sourceId | Should -Be 'nb'
        $feed.provenance.owner | Should -Be 'owner-canary-4417'
        (Get-NativeAsset $script:NetBox 'import:nb:prefix-1').type | Should -Be 'prefix'
        (Get-NativeAsset $script:NetBox 'import:nb:prefix-1').facts.import.value.vlan | Should -Be 130
        (Get-NativeAsset $script:NetBox 'import:nb:prefix-2').site | Should -Be 'site-2'
        # Connected power ports become feeds-power edges; an unconnected port adds nothing.
        $rel = @($script:NetBox.relationships | Where-Object { $_.provenance -eq 'import:nb' } | Sort-Object { $_.props.recordId })
        @($rel | ForEach-Object { "$($_.source)>$($_.target):$($_.type)" }) | Should -Be @('import:nb:power-feed-1>import:nb:device-2:feeds-power', 'import:nb:device-2>import:nb:device-1:feeds-power')
        @(Get-ImportAssets $script:NetBox 'nb').Count | Should -Be 9
        # Only mapped fields are kept: no NetBox server URL, free text or custom fields.
        $json = $script:NetBox | ConvertTo-Json -Depth 12
        $json | Should -Not -Match 'netbox\.canary\.example|Canary Road|rebuilt in Q3|cost_center|canary-site-8812'
    }

    It 'maps Redfish managers to bmc assets with managed-by dependencies' {
        (Get-ImportCollector $script:Redfish 'rf').status | Should -Be 'ok'
        $bmc = Get-NativeAsset $script:Redfish 'import:rf:manager-BMC'
        $bmc.type | Should -Be 'bmc'
        $bmc.name | Should -Be 'bmc-canary-7781'
        $bv = $bmc.facts.import.value
        $bv.firmwareVersion | Should -Be '7.10.30.00'
        $bv.uuid | Should -Be '3f1e2d4c-aaaa-4bbb-8ccc-0123456789ab'
        @($bv.network)[0].macAddress | Should -Be 'AA:BB:CC:00:11:22'
        @(@($bv.network)[0].ipv4) | Should -Be @('10.30.9.21')
        $sys = Get-NativeAsset $script:Redfish 'import:rf:system-System.Embedded.1'
        $sys.type | Should -Be 'dcim-device'
        $sys.facts.import.value.serial | Should -Be 'SN-NBCANARY-3391'
        $sys.facts.import.value.uuid | Should -Be '4c4c4544-0042-3510-8051-b4c04f4a3533'
        $sys.facts.import.value.biosVersion | Should -Be '2.3.5'
        (Get-NativeAsset $script:Redfish 'import:rf:chassis-System.Embedded.1').facts.import.value.serial | Should -Be 'CH-CANARY-2206'
        # Redfish Name is a fixed label ('Computer System Chassis'), never an asset name.
        (Get-NativeAsset $script:Redfish 'import:rf:chassis-System.Embedded.1').name | Should -Be 'import:rf:chassis-System.Embedded.1'
        # Evidence keeps the 2.x name: manages bmc -> system (the twin reads it as managed-by, C4).
        # Links from both sides (ManagerForServers and ManagedBy) give one edge each.
        $rel = @($script:Redfish.relationships | Where-Object { $_.provenance -eq 'import:rf' })
        @($rel | ForEach-Object { "$($_.source)>$($_.target):$($_.type)" } | Sort-Object) | Should -Be @('import:rf:manager-BMC>import:rf:chassis-System.Embedded.1:manages', 'import:rf:manager-BMC>import:rf:system-System.Embedded.1:manages')
        ($script:Redfish | ConvertTo-Json -Depth 12) | Should -Not -Match 'dc\.canary\.example'
    }

    It 'proposes but does not apply a reconcile when serials match' {
        $d = New-NativeDir 'both' '{ "format": "vsat-import/1", "sources": [ { "id": "nb", "kind": "dcim-device", "file": "netbox.json", "format": "netbox", "collectedUtc": "2026-12-05T07:00:00Z" }, { "id": "rf", "kind": "bmc", "file": "redfish.json", "format": "redfish", "collectedUtc": "2026-12-05T07:30:00Z" } ] }' @{
            'netbox.json' = (Get-Content -Raw (Join-Path $script:Fx 'netbox/netbox.json'))
            'redfish.json' = (Get-Content -Raw (Join-Path $script:Fx 'redfish/redfish.json'))
        }
        $ev = Get-ImportRun $d
        $c = @($ev.importCandidates)
        $c.Count | Should -Be 1
        $c[0].a | Should -Be 'import:nb:device-1'
        $c[0].b | Should -Be 'import:rf:system-System.Embedded.1'
        $c[0].basis | Should -Be 'serial'
        $c[0].status | Should -Be 'proposed'
        # Both stay separate assets; nothing is merged.
        Get-NativeAsset $ev 'import:nb:device-1' | Should -Not -BeNullOrEmpty
        Get-NativeAsset $ev 'import:rf:system-System.Embedded.1' | Should -Not -BeNullOrEmpty
        # Once approved in import.json the pair is marked approved, still not merged.
        [IO.File]::WriteAllText((Join-Path $d 'import.json'), ((Get-Content -Raw (Join-Path $d 'import.json')).TrimEnd().TrimEnd('}') + ', "reconcile": [ { "a": "import:rf:system-System.Embedded.1", "b": "import:nb:device-1", "basis": "serial", "approvedBy": "ops" } ] }'))
        $ev2 = Get-ImportRun $d
        @($ev2.importCandidates)[0].status | Should -Be 'approved'
        @($ev2.assets | Where-Object { $_.id -in 'import:nb:device-1', 'import:rf:system-System.Embedded.1' }).Count | Should -Be 2
        # Same IP or name in two sources is never a candidate (the canonical fixture shares both).
        @($script:Valid.importCandidates).Count | Should -Be 0
    }

    It 'rejects <case>' -ForEach @(
        @{ case = 'a NetBox page with more pages to come'; fmt = 'netbox'; body = '{ "dcim/sites": { "count": 3, "next": "https://nb/api/dcim/sites/?offset=1", "results": [ { "id": 1, "name": "a" } ] } }'; msg = 'next is set' }
        @{ case = 'a NetBox list shorter than its count'; fmt = 'netbox'; body = '{ "dcim/sites": { "count": 3, "next": null, "results": [ { "id": 1, "name": "a" } ] } }'; msg = '1 of 3' }
        @{ case = 'a NetBox list the adapter does not read'; fmt = 'netbox'; body = '{ "dcim/interfaces": { "count": 0, "next": null, "results": [] } }'; msg = 'dcim/interfaces' }
        @{ case = 'a password in NetBox custom fields'; fmt = 'netbox'; body = '{ "dcim/sites": { "count": 1, "next": null, "results": [ { "id": 1, "name": "a", "custom_fields": { "password": "hunter2-canary" } } ] } }'; msg = "field 'password'" }
        @{ case = 'a bmc_password in NetBox custom fields'; fmt = 'netbox'; body = '{ "dcim/sites": { "count": 1, "next": null, "results": [ { "id": 1, "name": "a", "custom_fields": { "bmc_password": "hunter2-canary" } } ] } }'; msg = "field 'bmc_password'" }
        @{ case = 'a password key spelled with JSON escapes'; fmt = 'redfish'; body = '{ "Managers": { "Members": [ { "@odata.id": "/redfish/v1/Managers/1", "Oem": { "pass\u0077ord": "hunter2-canary" } } ] } }'; msg = "field 'password'" }
        @{ case = 'a NetBox array instead of an export object'; fmt = 'netbox'; body = '[ { "id": 1 } ]'; msg = 'not a netbox export' }
        @{ case = 'a Redfish collection that is not expanded'; fmt = 'redfish'; body = '{ "Systems": { "Members@odata.count": 1, "Members": [ { "@odata.id": "/redfish/v1/Systems/1" } ] } }'; msg = 'not expanded' }
        @{ case = 'a Redfish collection shorter than its count'; fmt = 'redfish'; body = '{ "Managers": { "Members@odata.count": 2, "Members": [ { "@odata.id": "/redfish/v1/Managers/1", "Id": "1" } ] } }'; msg = '1 of 2' }
    ) {
        $d = New-NativeDir 'bad' ('{ "format": "vsat-import/1", "sources": [ { "id": "x", "kind": "dcim-device", "file": "x.json", "format": "' + $fmt + '", "collectedUtc": "2026-12-05T07:00:00Z" } ] }') @{ 'x.json' = $body }
        $ev = Get-ImportRun $d
        $col = Get-ImportCollector $ev 'x'
        $col.status | Should -Be 'error'
        $col.error | Should -Match ([regex]::Escape($msg))
        @(Get-ImportAssets $ev 'x').Count | Should -Be 0
        ($col.error + ($script:VsatLog | ForEach-Object { $_.message }) -join ' ') | Should -Not -Match 'hunter2-canary'
    }

    It 'redacts NetBox and Redfish names, host names, serials and addresses' {
        $d = New-NativeDir 'redact-native' '{ "format": "vsat-import/1", "sources": [ { "id": "nb", "kind": "dcim-device", "file": "netbox.json", "format": "netbox", "collectedUtc": "2026-12-05T07:00:00Z" }, { "id": "rf", "kind": "bmc", "file": "redfish.json", "format": "redfish", "collectedUtc": "2026-12-05T07:30:00Z" }, { "id": "nb6", "kind": "dcim-device", "file": "nb6.json", "format": "netbox", "collectedUtc": "2026-12-05T07:00:00Z" } ] }' @{
            'netbox.json' = (Get-Content -Raw (Join-Path $script:Fx 'netbox/netbox.json'))
            'redfish.json' = (Get-Content -Raw (Join-Path $script:Fx 'redfish/redfish.json'))
            'nb6.json' = '{ "dcim/devices": { "count": 1, "next": null, "results": [ { "id": 9, "name": "v6-canary-host", "status": { "value": "active" }, "primary_ip": { "address": "2001:db8:cafe::21/64" } } ] } }'
        }
        $out = Join-Path $TestDrive 'redact-native-out'
        $ev = New-VsatEvidence -Mode fixture
        Import-VsatFacilityEvidence -Evidence $ev -Path $d
        $null = Write-VsatOutputs -Evidence $ev -Results (Get-TestResults $ev) -OutputDir $out -Redact
        $red = (Get-Content -Raw (Join-Path $out 'redacted/evidence.json')) + (Get-Content -Raw (Join-Path $out 'redacted/results.json')) + (Get-Content -Raw (Join-Path $out 'report.redacted.html'))
        foreach ($s in 'Canary Site 8812', 'nb-canary-host-6620', 'SN-NBCANARY-3391', 'CH-CANARY-2206', 'bmc-canary-7781', 'esx-canary-5530', '10.30.9.21', 'AA:BB:CC:00:11:22', '3f1e2d4c-aaaa-4bbb-8ccc-0123456789ab', 'System.Embedded.1', 'v6-canary-host', '2001:db8:cafe::21') {
            $red | Should -Not -Match ([regex]::Escape($s)) -Because $s
        }
        # Timestamps are not IPv6 addresses.
        $red | Should -Match ([regex]::Escape('2026-12-05T07:00:00Z'))
        # The original package keeps them, so the import did happen.
        $orig = Get-Content -Raw (Join-Path $out 'evidence.json')
        foreach ($s in 'SN-NBCANARY-3391', 'bmc-canary-7781', 'AA:BB:CC:00:11:22') { $orig | Should -Match ([regex]::Escape($s)) -Because $s }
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
    It 'imports a 30 MiB NetBox export within 120 s' {
        $d = Join-Path $TestDrive 'scale-netbox'
        New-Item -ItemType Directory -Path $d | Out-Null
        [IO.File]::WriteAllText((Join-Path $d 'import.json'), '{ "format": "vsat-import/1", "sources": [ { "id": "nb", "kind": "dcim-device", "file": "nb.json", "format": "netbox", "collectedUtc": "2026-12-01T00:00:00Z" } ] }')
        $sb = [Text.StringBuilder]::new()
        $i = 0
        while ($sb.Length -lt 30MB) {
            if ($i) { [void]$sb.Append(',') }
            $i++
            [void]$sb.Append('{"id":').Append($i).Append(',"url":"https://nb.example/api/dcim/devices/').Append($i).Append('/","name":"dev-').Append($i).Append('","device_type":{"id":4,"manufacturer":{"id":2,"name":"Acme","slug":"acme"},"model":"R760"},"role":{"id":1,"name":"Server","slug":"server"},"serial":"SN').Append($i).Append('","site":{"id":1,"name":"Site A"},"rack":{"id":1,"name":"R01"},"status":{"value":"active","label":"Active"},"custom_fields":{}}')
        }
        [IO.File]::WriteAllText((Join-Path $d 'nb.json'), '{ "dcim/devices": { "count": ' + $i + ', "next": null, "results": [' + $sb.ToString() + '] } }')
        $sb = $null
        $ev = Get-TestEvidence
        $sw = [Diagnostics.Stopwatch]::StartNew()
        Import-VsatFacilityEvidence -Evidence $ev -Path $d
        $sw.Stop()
        Write-Host ("30 MiB NetBox import: {0} devices in {1:n1} s on {2} {3}" -f $i, $sw.Elapsed.TotalSeconds, $PSVersionTable.PSEdition, $PSVersionTable.PSVersion)
        (Get-ImportCollector $ev 'nb').status | Should -Be 'ok'
        (Get-ImportCollector $ev 'nb').objectCount | Should -Be $i
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 120
    }
}
