BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Out = Join-Path ([IO.Path]::GetTempPath()) ('vsat-test-' + [guid]::NewGuid().ToString('N'))
    $script:Ev = Get-TestEvidence
    $script:Res = Get-TestResults $script:Ev
    Register-VsatSecret 'CanarySecret-7731'
    Write-VsatLog -Level debug -Message 'login failed for user with password=CanarySecret-7731 token x-xsrf-token: abcdefghijkl'
    $script:Files = Write-VsatOutputs -Evidence $script:Ev -Results $script:Res -OutputDir $script:Out -Redact
}
AfterAll { Remove-Item -Recurse -Force $script:Out -ErrorAction SilentlyContinue }

Describe 'Outputs' {
    It 'writes all artifacts' { foreach ($f in 'report.html', 'results.json', 'evidence.json', 'findings.csv', 'worklist.csv', 'collection.log', 'manifest.json', 'assessment.vsat.zip', 'report.redacted.html', 'assessment.redacted.vsat.zip') { Join-Path $script:Out $f | Should -Exist } }
    It 'neutralizes spreadsheet formulas in CSV' {
        $csv = Get-Content -Raw (Join-Path $script:Out 'findings.csv')
        $csv | Should -Match ([regex]::Escape('"''=cmd|'))
        $csv | Should -Not -Match ',"=cmd'
        ConvertTo-VsatCsvCell '+1' | Should -Be '"''+1"'
        ConvertTo-VsatCsvCell '@SUM(A1)' | Should -Be '"''@SUM(A1)"'
        ConvertTo-VsatCsvCell "-2" | Should -Be '"''-2"'
    }
    It 'embeds report data without raw markup and with a hash-based CSP' {
        $html = Get-Content -Raw (Join-Path $script:Out 'report.html')
        $m = [regex]::Match($html, '<script id="vsat-data" type="application/json">(.*?)</script>', 'Singleline')
        $m.Success | Should -BeTrue
        $m.Groups[1].Value | Should -Not -Match '<'
        $html | Should -Match "script-src 'sha256-"
        $html | Should -Not -Match "unsafe-inline|unsafe-eval"
        $html | Should -Not -Match 'https?://(?!www\.w3\.org)'
    }
    It 'report has the Blast radius view, a list fallback and no external resources' {
        $html = Get-Content -Raw (Join-Path $script:Out 'report.html')
        $html | Should -Match 'data-view="blast"'
        $html | Should -Match 'id="entry"'
        $html | Should -Match 'Break the most paths'
        $html | Should -Not -Match '(src|href)="https?://'
        $html | Should -Not -Match 'innerHTML\s*='
    }
    It 'CSP hash matches the inline script' {
        $html = Get-Content -Raw (Join-Path $script:Out 'report.html')
        $js = Get-VsatEmbeddedText 'assets/report/report.js'
        $html | Should -Match ([regex]::Escape("sha256-$(Get-VsatSha256Base64 $js)"))
    }
    It 'keeps secrets out of logs and every output' {
        foreach ($f in Get-ChildItem -Recurse -File $script:Out) {
            if ($f.Extension -eq '.zip') { continue }
            (Get-Content -Raw $f.FullName) | Should -Not -Match 'CanarySecret-7731' -Because $f.Name
        }
        Protect-VsatText 'Authorization: Basic dXNlcjpwYXNz' | Should -Not -Match 'dXNlcjpwYXNz'
    }
    It 'masks the secret part of <text>' -TestCases @(
        @{ text = 'Cookie: JSESSIONID=abc123def'; secret = 'abc123def' }
        @{ text = 'JSESSIONID=abc123def'; secret = 'abc123def' }
        @{ text = 'failed with Bearer eyJhbGciOi.x.y here'; secret = 'eyJhbGciOi' }
        @{ text = 'api_key=K1234567'; secret = 'K1234567' }
        @{ text = 'x-api-key: K1234567'; secret = 'K1234567' }
        @{ text = 'proxy https://user:pa55@proxy.test:8080 refused'; secret = 'user:pa55' }
        @{ text = 'vmware-api-session-id: 0f1e2d3c'; secret = '0f1e2d3c' }
        @{ text = 'Proxy-Authorization: Basic dXNlcjpwYXNz'; secret = 'dXNlcjpwYXNz' }
    ) { Protect-VsatText $text | Should -Not -Match ([regex]::Escape($secret)) }
    It 'strips terminal control characters from untrusted text' {
        Protect-VsatText ("evil" + [char]27 + "[31mred") | Should -Not -Match ([char]27)
    }
    It 'produces a manifest whose hashes match' {
        $m = Get-Content -Raw (Join-Path $script:Out 'manifest.json') | ConvertFrom-Json
        foreach ($f in $m.files) { (Get-VsatSha256 -Path (Join-Path $script:Out $f.name)) | Should -Be $f.sha256 }
    }
    It 'redacts names, addresses and principals consistently while preserving graph relationships' {
        $red = Get-Content -Raw (Join-Path $script:Out 'redacted/results.json')
        foreach ($s in 'esx01.example.local', 'vc01.example.local', 'nsx01.example.local', '10.10.3.11', 'EXAMPLE\\j.doe', 'db01') { $red | Should -Not -Match ([regex]::Escape($s)) }
        $r = $red | ConvertFrom-Json
        $ids = @{}; foreach ($a in $r.assets) { $ids[$a.id] = $true }
        @($r.relationships | Where-Object { -not $ids.ContainsKey($_.source) -or -not $ids.ContainsKey($_.target) }).Count | Should -Be 0
        @($r.findings).Count | Should -Be @($script:Res.findings).Count
    }
}

Describe 'Evidence package import safety' {
    BeforeAll { Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem }
    It 'round-trips and verifies integrity' {
        $p = Read-VsatPackage -Path (Join-Path $script:Out 'assessment.vsat.zip')
        $p.integrity | Should -Match 'verified'
        @($p.evidence.assets).Count | Should -Be @($script:Ev.assets).Count
    }
    It 'rejects a tampered evidence.json' {
        $z = Join-Path $script:Out 'tampered.zip'
        Copy-Item (Join-Path $script:Out 'assessment.vsat.zip') $z
        $zip = [IO.Compression.ZipFile]::Open($z, 'Update')
        $zip.GetEntry('evidence.json').Delete()
        $e = $zip.CreateEntry('evidence.json'); $s = $e.Open(); $b = [Text.Encoding]::UTF8.GetBytes('{"schemaVersion":"2.0","assets":[]}'); $s.Write($b, 0, $b.Length); $s.Dispose(); $zip.Dispose()
        { Read-VsatPackage -Path $z } | Should -Throw '*integrity*'
    }
    It 'rejects path traversal entries (zip-slip)' {
        $z = Join-Path $script:Out 'slip.zip'
        $zip = [IO.Compression.ZipFile]::Open($z, 'Create'); $e = $zip.CreateEntry('../evil.ps1'); $s = $e.Open(); $s.WriteByte(65); $s.Dispose(); $e2 = $zip.CreateEntry('evidence.json'); $s = $e2.Open(); $s.WriteByte(123); $s.Dispose(); $zip.Dispose()
        { Read-VsatPackage -Path $z } | Should -Throw '*unsafe path*'
    }
    It 'rejects decompression bombs' {
        $z = Join-Path $script:Out 'bomb.zip'
        $zip = [IO.Compression.ZipFile]::Open($z, 'Create'); $e = $zip.CreateEntry('evidence.json', 'Optimal'); $s = $e.Open(); $buf = New-Object byte[] (1MB); for ($i = 0; $i -lt 40; $i++) { $s.Write($buf, 0, $buf.Length) }; $s.Dispose(); $zip.Dispose()
        { Read-VsatPackage -Path $z } | Should -Throw '*ratio*'
    }
    It 'rejects unsupported schema versions' {
        $z = Join-Path $script:Out 'schema.zip'
        $zip = [IO.Compression.ZipFile]::Open($z, 'Create'); $e = $zip.CreateEntry('evidence.json'); $s = $e.Open(); $b = [Text.Encoding]::UTF8.GetBytes('{"schemaVersion":"1.0"}'); $s.Write($b, 0, $b.Length); $s.Dispose(); $zip.Dispose()
        { Read-VsatPackage -Path $z } | Should -Throw '*schema*'
    }
    It 'rejects a package with duplicate entry names' {
        # Without the check the second evidence.json silently wins.
        $z = Join-Path $script:Out 'dup.zip'
        $zip = [IO.Compression.ZipFile]::Open($z, 'Create')
        foreach ($v in '2.3', '3.0') { $e = $zip.CreateEntry('evidence.json'); $s = $e.Open(); $b = [Text.Encoding]::UTF8.GetBytes('{"schemaVersion":"' + $v + '","assets":[]}'); $s.Write($b, 0, $b.Length); $s.Dispose() }
        $zip.Dispose()
        { Read-VsatPackage -Path $z } | Should -Throw '*duplicate entry*'
    }
    It 'accepts schema 3.x and 2.x, rejects 4.0' {
        foreach ($v in '2.3', '3.0', '3.7', '4.0') {
            $z = Join-Path $script:Out "schema-$v.zip"
            $zip = [IO.Compression.ZipFile]::Open($z, 'Create'); $e = $zip.CreateEntry('evidence.json'); $s = $e.Open(); $b = [Text.Encoding]::UTF8.GetBytes('{"schemaVersion":"' + $v + '","assets":[]}'); $s.Write($b, 0, $b.Length); $s.Dispose(); $zip.Dispose()
            if ($v -eq '4.0') { { Read-VsatPackage -Path $z } | Should -Throw '*schema*' }
            else {
                $p = Read-VsatPackage -Path $z
                [string]$p.evidence.schemaVersion | Should -Be $v
                @($p.entries) | Should -Be @('evidence.json')
            }
        }
    }
    It 'writes evidence schema 3.1' {
        # New evidence and every results.json carry 3.1 (3.2.0 added the endpoint certificate fields). Replayed
        # and demo evidence keep the schema they were collected under (the demo fixture stays 3.0 until regenerated).
        (New-VsatEvidence -Mode live).schemaVersion | Should -Be '3.1'
        (Get-Content -Raw (Join-Path $script:Out 'results.json') | ConvertFrom-Json).schemaVersion | Should -Be '3.1'
    }
}

Describe 'v3 seams' {
    It 'writes registered output files before the manifest and the zip' {
        $out = Join-Path $script:Out 'writer'
        $script:VsatOutputWriters.Add(@{ name = 'v3-test.json'; order = 50; write = { param($Evidence, $Results) 'stray'; '{"rules":' + @($Results.rules).Count + '}' } })
        $script:VsatOutputWriters.Add(@{ name = 'v3-broken.json'; order = 40; write = { param($Evidence, $Results) throw 'writer bug' } })
        $script:VsatOutputWriters.Add(@{ name = 'results.json'; order = 45; write = { param($Evidence, $Results) '{}' } })
        $script:VsatOutputWriters.Add(@{ name = 'evidence-manifest.json'; order = 46; write = { param($Evidence, $Results) '{}' } })
        try { $files = Write-VsatOutputs -Evidence $script:Ev -Results $script:Res -OutputDir $out }
        finally { 1..4 | ForEach-Object { $script:VsatOutputWriters.RemoveAt($script:VsatOutputWriters.Count - 1) } }
        # A failing or clashing writer loses only its own file; the package and receipt are still written.
        Join-Path $out 'v3-broken.json' | Should -Not -Exist
        (Get-Content -Raw (Join-Path $out 'results.json') | ConvertFrom-Json).findings | Should -Not -BeNullOrEmpty
        $script:VsatLastReceipt | Should -Match '^VSAT-'
        $files | Should -Contain 'v3-test.json'
        (Get-Content -Raw (Join-Path $out 'v3-test.json') | ConvertFrom-Json).rules | Should -Be @($script:Res.rules).Count
        (Get-Content -Raw (Join-Path $out 'manifest.json') | ConvertFrom-Json).files.name | Should -Contain 'v3-test.json'
        (Read-VsatPackage -Path (Join-Path $out 'assessment.vsat.zip')).entries | Should -Contain 'v3-test.json'
        (Get-Content -Raw (Join-Path $out 'evidence-manifest.json') | ConvertFrom-Json).format | Should -Be 'vsat-evidence-manifest/1'
    }
    It 'runs registered analyzers in order and survives one that throws' {
        $script:VsatAnalyzers.Add(@{ name = 'seam-b'; order = 20; run = { param($Evidence, $Results) throw "seam-a ran first: $($Results.analysis.Contains('seam-a'))" } })
        $script:VsatAnalyzers.Add(@{ name = 'seam-a'; order = 10; run = { param($Evidence, $Results, $Eval, $Graph, $Blast) $Results.analysis['seam-a'] = [ordered]@{ edges = @($Graph.edges).Count -gt 0; paths = $null -ne $Blast }; 'stray'; 42 } })
        try { $all = @(Get-TestResults); $r = $all[0] }
        finally { $script:VsatAnalyzers.RemoveAt($script:VsatAnalyzers.Count - 1); $script:VsatAnalyzers.RemoveAt($script:VsatAnalyzers.Count - 1) }
        $all.Count | Should -Be 1
        $r | Should -BeOfType [System.Collections.Specialized.OrderedDictionary]
        $r.analysis['seam-a'].edges | Should -BeTrue
        $r.analysis['seam-a'].paths | Should -BeTrue
        $r.analysis['seam-b'].status | Should -Be 'error'
        $r.analysis['seam-b'].error | Should -Match 'seam-a ran first: True'
        $r.status.exitCode | Should -Be $script:Res.status.exitCode
        @($r.findings).Count | Should -Be @($script:Res.findings).Count
    }
    It 'calls the mode hooks in order and stops on an exit code' {
        $seen = [System.Collections.Generic.List[string]]::new()
        $script:VsatModeHandlers['Scenario'] = @{
            # Each hook also emits stray output (an int, a string); none of it may stop or change the run.
            validate = { param($A) $seen.Add('validate'); 'stray' }.GetNewClosure()
            beforeAnalysis = { param($A, $Evidence) $seen.Add("before:$(@($Evidence.assets).Count -gt 0)"); 0 }.GetNewClosure()
            afterPackage = { param($A, $OutputDir, $Results) $seen.Add("after:$(Test-Path (Join-Path $OutputDir 'assessment.vsat.zip')):$($Results.status.exitCode):pack=$(Test-Path (Join-Path $OutputDir 'audit-pack'))"); 4 }.GetNewClosure()
        }
        $savedVerify = $script:VsatModeHandlers['VerifyEvidence']
        $script:VsatModeHandlers['VerifyEvidence'] = @{ validate = { param($A) }; beforeReplay = { param($A, $OutputDir) 7; @{ exitCode = 2 } } }
        $script:VsatSummaryLines.Add({ param($Results) 'stray summary'; 3 })
        $key = Join-Path $script:Out 'scenario.json'; [IO.File]::WriteAllText($key, '{}')
        try {
            $demo = @(Invoke-VsatMain -A @{ Demo = $true; Cli = $true; Scenario = $key; AuditPack = $true; NoBrowser = $true; OutputPath = (Join-Path $script:Out 'hooks') } 6>$null)
            $ver = @(Invoke-VsatMain -A @{ VerifyEvidence = (Join-Path $PSScriptRoot 'fixtures/compat-2.8/assessment.vsat.zip'); Cli = $true; NoBrowser = $true; OutputPath = (Join-Path $script:Out 'hooks-v') } 6>$null)
        }
        finally { $script:VsatModeHandlers.Remove('Scenario'); $script:VsatModeHandlers['VerifyEvidence'] = $savedVerify; $script:VsatSummaryLines.RemoveAt($script:VsatSummaryLines.Count - 1) }
        @($demo | Where-Object { $_ -isnot [System.Management.Automation.InformationRecord] }) | Should -Be @(1)
        @($ver | Where-Object { $_ -isnot [System.Management.Automation.InformationRecord] }) | Should -Be @(2)
        # afterPackage (signing) runs after the zip and before the audit pack, which then copies it.
        @($seen) | Should -Be @('validate', 'before:True', 'after:True:1:pack=False')
        Join-Path $script:Out 'hooks/audit-pack' | Should -Exist
        @($ver | Where-Object { $_ -is [int] })[-1] | Should -Be 2
        Join-Path $script:Out 'hooks-v/results.json' | Should -Not -Exist
    }
    It 'report script exposes the VsatViews hook' {
        $js = Get-VsatEmbeddedText 'assets/report/report.js'
        $js | Should -Match 'window\.VsatViews = '
        $js | Should -Match 'register: function \(pageId, label, render\)'
        # Views are composed after report.js and register themselves (Task 8: the twin view).
        $js.IndexOf('window.VsatViews.register(''twin''') | Should -BeGreaterThan $js.IndexOf('window.VsatViews = ')
        $js.IndexOf('window.VsatViews.register(''attack''') | Should -BeGreaterThan $js.IndexOf('window.VsatViews = ')
        $js.IndexOf('window.VsatViews.register(''simulate''') | Should -BeGreaterThan $js.IndexOf('window.VsatViews = ')
        (Get-VsatEmbeddedText 'assets/report/report.css') | Should -Match '\.tw-e-unknown \{[^}]*stroke-dasharray'
    }
}

Describe 'v3 CLI contract' {
    BeforeAll {
        $script:Cli = Join-Path $script:Out 'cli'
        $script:DemoText = @(& $script:Shell -NoProfile -File $script:VsatScript -Demo -Cli -NoBrowser -OutputPath (Join-Path $script:Cli 'demo') 2>&1 | ForEach-Object { [string]$_ })
        $script:DemoExit = $LASTEXITCODE
        $script:Key = Join-Path $script:Out 'key'
        [IO.File]::WriteAllText($script:Key, 'not a key')
        function Invoke-CliRun([string[]]$CliArgs) {
            $t = @(& $script:Shell -NoProfile -File $script:VsatScript @CliArgs 2>&1 | ForEach-Object { [string]$_ }) -join "`n"
            return @{ exit = $LASTEXITCODE; text = $t }
        }
    }
    It 'keeps the receipt as the last CLI line' {
        $script:DemoExit | Should -Be 1
        @($script:DemoText | Where-Object { $_.Trim() })[-1] | Should -Match '^ Receipt: [0-9A-Z-]+'
    }
    It 'refuses -SignEvidence and -TrustedSigners without a mode that uses them' {
        $r = Invoke-CliRun @('-SignEvidence', $script:Key, '-NoBrowser', '-OutputPath', (Join-Path $script:Cli 'sign'))
        $r.exit | Should -Be 3
        $r.text | Should -Match '-SignEvidence needs -Cli, -Replay or -VerifyEvidence'
        $r = Invoke-CliRun @('-Demo', '-Cli', '-TrustedSigners', $script:Key, '-NoBrowser', '-OutputPath', (Join-Path $script:Cli 'trust'))
        $r.exit | Should -Be 3
        $r.text | Should -Match '-TrustedSigners is used only with'
        Join-Path $script:Cli 'trust/assessment.vsat.zip' | Should -Not -Exist
    }
    It 'refuses -ImportEvidence with -Replay' {
        $r = Invoke-CliRun @('-Replay', (Join-Path $PSScriptRoot 'fixtures/compat-2.8/assessment.vsat.zip'), '-ImportEvidence', $script:Out, '-Cli', '-NoBrowser', '-OutputPath', (Join-Path $script:Cli 'imp'))
        $r.exit | Should -Be 3
        $r.text | Should -Match 'cannot be combined with -Replay'
        Join-Path $script:Cli 'imp/results.json' | Should -Not -Exist
    }
    It 'refuses -VerifyEvidence with another mode and a missing path' {
        $r = Invoke-CliRun @('-VerifyEvidence', (Join-Path $PSScriptRoot 'fixtures/compat-2.8/assessment.vsat.zip'), '-Demo', '-Cli', '-NoBrowser', '-OutputPath', (Join-Path $script:Cli 'ver'))
        $r.exit | Should -Be 3
        $r.text | Should -Match 'runs alone.*remove -Demo'
        # Options that would change the replayed result are refused too (allow-list, not deny-list).
        $r = Invoke-CliRun @('-VerifyEvidence', (Join-Path $PSScriptRoot 'fixtures/compat-2.8/assessment.vsat.zip'), '-ScopeFile', $script:Key, '-Cli', '-NoBrowser', '-OutputPath', (Join-Path $script:Cli 'ver2'))
        $r.exit | Should -Be 3
        $r.text | Should -Match 'runs alone.*remove -ScopeFile'
        $r = Invoke-CliRun @('-Demo', '-Cli', '-Scenario', (Join-Path $script:Out 'missing.json'), '-NoBrowser', '-OutputPath', (Join-Path $script:Cli 'scn'))
        $r.exit | Should -Be 3
        $r.text | Should -Match 'not found'
    }
    It 'reports a feature that is not in this build with exit 3 before any output' {
        $out = Join-Path $script:Cli 'stub'
        $saved = $script:VsatModeHandlers['Scenario']
        $script:VsatModeHandlers.Remove('Scenario')
        try { $all = @(Invoke-VsatMain -A @{ Demo = $true; Cli = $true; Scenario = $script:Key; NoBrowser = $true; OutputPath = $out } 6>&1) }
        finally { if ($saved) { $script:VsatModeHandlers['Scenario'] = $saved } }
        @($all | Where-Object { $_ -is [int] })[-1] | Should -Be 3
        ($all | Out-String) | Should -Match 'not available in this build'
        Join-Path $out 'results.json' | Should -Not -Exist
    }
}

Describe 'Replay and drift' {
    It 'replay re-evaluates to identical findings' {
        $p = Read-VsatPackage -Path (Join-Path $script:Out 'assessment.vsat.zip')
        $ev = ConvertTo-VsatLiveEvidence $p.evidence
        $r = Get-TestResults $ev
        (@($r.findings | ForEach-Object { "$($_.key)=$($_.result)" }) -join "`n") | Should -Be (@($script:Res.findings | ForEach-Object { "$($_.key)=$($_.result)" }) -join "`n")
    }
    It 'missing facts in replayed evidence never become passes' {
        $ev = Get-TestEvidence
        foreach ($h in @($ev.assets | Where-Object { $_.type -eq 'host' })) { $h.facts.Remove('advanced') }
        $r = Get-TestResults $ev
        @(Get-TestFinding $r 'ESXI-DCUI-TIMEOUT' | Where-Object { $_.result -eq 'PASS' }) | Should -BeNullOrEmpty
    }
    It 'reports resolved, new and unassessed items; removed access is not resolved' {
        $base = Get-TestEvidence
        $cur = Get-TestEvidence
        ((Get-TestAsset $cur 'esx02.example.local' 'host').facts.services.value | Where-Object { $_.key -eq 'TSM-SSH' }).running = $false
        ((Get-TestAsset $cur 'esx02.example.local' 'host').facts.services.value | Where-Object { $_.key -eq 'TSM-SSH' }).policy = 'off'
        (Get-TestAsset $cur 'esx05.example.local' 'host').facts.advanced = [ordered]@{ status = 'denied'; value = $null }
        ((Get-TestAsset $cur 'esx04.example.local' 'host').facts.services.value | Where-Object { $_.key -eq 'TSM-SSH' }).running = $true
        $cur.assets = New-VsatList @($cur.assets | Where-Object { $_.name -ne 'db01' })
        $r = Get-TestResults -Evidence $cur -Baseline $base
        $d = $r.analysis.drift
        @($d.items | Where-Object { $_.ruleId -eq 'ESXI-SVC-SSH' -and $_.assetName -eq 'esx02.example.local' })[0].change | Should -Be 'resolved'
        @($d.items | Where-Object { $_.ruleId -eq 'ESXI-SVC-SSH' -and $_.assetName -eq 'esx04.example.local' })[0].change | Should -Be 'new'
        @($d.items | Where-Object { $_.ruleId -eq 'ESXI-ACCOUNT-LOCK' -and $_.assetName -eq 'esx05.example.local' })[0].change | Should -Be 'unassessed'
        @($d.items | Where-Object { $_.assetName -eq 'db01' -and $_.change -eq 'resolved' }) | Should -BeNullOrEmpty
        @($d.items | Where-Object { $_.assetName -eq 'db01' -and $_.change -eq 'unassessed' }).Count | Should -BeGreaterThan 0
    }
}

Describe 'Analysis features' {
    It 'models failure impact with redundancy and honest notes' {
        $i = @($script:Res.analysis.impact)
        $dmzHost = $i | Where-Object { $_.componentType -eq 'host' -and $_.component -eq 'ep-vc01:host-40' }
        $dmzHost.redundancy | Should -Be 'none'          # cl-dmz has HA disabled
        ($i | Where-Object { $_.componentType -eq 'host' -and $_.component -eq 'ep-vc01:host-10' }).redundancy | Should -Be 'redundant'
        ($i | Where-Object { $_.componentType -eq 'nsx-edge-cluster' }).redundancy | Should -Be 'unverified'
        ($i | Where-Object { $_.componentType -eq 'host' } | Select-Object -First 1).notes -join ' ' | Should -Match 'not proof'
    }
    It 'never infers redundancy from two devices' {
        $i = @($script:Res.analysis.impact)
        $pair = @($i | Where-Object { $_.componentType -eq 'pnic' -and @($_.affected | Where-Object { $_.effect -eq 'degraded' }).Count })
        $pair.Count | Should -BeGreaterThan 0
        foreach ($x in $pair) {
            $x.redundancy | Should -Be 'unverified'
            $x.reason | Should -Match '^\d+ uplinks observed; no redundancy group declared'
        }
        $ec = @($i | Where-Object { $_.componentType -eq 'nsx-edge-cluster' })[0]
        $ec.reason | Should -Match '^\d+ edge nodes observed; no redundancy group declared'
        @($ec.affected | Where-Object { $_.effect -ne 'degraded' }) | Should -BeNullOrEmpty
        @($i | Where-Object { $_.componentType -eq 'pnic' -and @($_.affected | Where-Object { $_.effect -eq 'outage' }).Count } | Where-Object { $_.redundancy -ne 'none' }) | Should -BeNullOrEmpty
    }
    It 'reads redundancy only from a declared any-group that covers the component' {
        $ev = Get-TestEvidence
        $ctx = New-VsatRuleContext -Evidence $ev -ProfileName standard
        $pnic = @(Get-VsatImpact -Context $ctx | Where-Object { $_.redundancy -eq 'unverified' -and $_.componentType -eq 'pnic' })[0].component
        $ec = @($ev.assets | Where-Object { $_.type -eq 'nsx-edge-cluster' })[0].id
        $ev.assets.Add([ordered]@{ id = 'import:dcim:rg-any'; type = 'redundancy-group'; name = 'rg-any'; facts = @{ import = @{ status = 'ok'; value = @{ mode = 'any'; members = @($pnic, 'import:dcim:other') } } } })
        $ev.assets.Add([ordered]@{ id = 'import:dcim:rg-all'; type = 'redundancy-group'; name = 'rg-all'; facts = @{ import = @{ status = 'ok'; value = @{ mode = 'all'; members = @($ec) } } } })
        $i = @(Get-VsatImpact -Context (New-VsatRuleContext -Evidence $ev -ProfileName standard))
        $p = @($i | Where-Object { $_.component -eq $pnic })[0]
        $p.redundancy | Should -Be 'redundant'
        $p.reason | Should -Match 'declared redundancy group import:dcim:rg-any'
        @($i | Where-Object { $_.component -eq $ec })[0].redundancy | Should -Be 'unverified'
    }
    It 'groups remediation into work packages with rollback and validation' {
        foreach ($w in $script:Res.analysis.workPackages) { $w.rollback | Should -Not -BeNullOrEmpty; $w.validation | Should -Not -BeNullOrEmpty }
    }
    It 'shows three separate dimensions (findings, coverage, confidence)' {
        $script:Res.summary.severity | Should -Not -BeNullOrEmpty
        $script:Res.coverage.domains | Should -Not -BeNullOrEmpty
        $script:Res.summary.confidence.inferred | Should -BeGreaterThan 0
    }
}
