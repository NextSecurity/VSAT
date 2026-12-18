BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    # Frozen VSAT 2.8.0 demo package (tests/fixtures/compat-2.8/README.md). The current code must
    # replay it with its receipt and reproduce the same finding keys and results.
    $script:Fix = Join-Path $PSScriptRoot 'fixtures/compat-2.8'
    $script:Zip = Join-Path $script:Fix 'assessment.vsat.zip'
    $script:Code = ([IO.File]::ReadAllText((Join-Path $script:Fix 'receipt.txt'))).Trim()
    $script:Out = Join-Path ([IO.Path]::GetTempPath()) ('vsat-compat-' + [guid]::NewGuid().ToString('N'))
    & $script:Shell -NoProfile -File $script:VsatScript -Replay $script:Zip -Receipt $script:Code -Cli -NoBrowser -OutputPath $script:Out *> $null
    $script:Exit = $LASTEXITCODE
    $script:Results = ConvertFrom-VsatJson ([IO.File]::ReadAllText((Join-Path $script:Out 'results.json')))
    $script:Frozen = ConvertFrom-VsatJson ([IO.File]::ReadAllText((Join-Path $script:Fix 'results.json')))
}
AfterAll { Remove-Item -Recurse -Force $script:Out -ErrorAction SilentlyContinue }

Describe 'VSAT 2.8.0 compatibility' {
    It 'fixture zip matches the recorded sha256' {
        $readme = [IO.File]::ReadAllText((Join-Path $script:Fix 'README.md'))
        $m = [regex]::Match($readme, 'assessment\.vsat\.zip sha256: `([0-9a-f]{64})`')
        $m.Success | Should -BeTrue
        Get-VsatSha256 -Path $script:Zip | Should -Be $m.Groups[1].Value
    }
    It 'replays the frozen 2.8.0 package with its receipt' {
        $script:Exit | Should -Be 1
        $script:Results.receiptVerification.verified | Should -BeTrue
        $script:Results.receiptVerification.code | Should -Be $script:Code
    }
    It 'reproduces the 2.8.0 finding keys and results' {
        $now = @($script:Results.findings | ForEach-Object { '{0}|{1}' -f $_.key, $_.result } | Sort-Object)
        $then = @($script:Frozen.findings | ForEach-Object { '{0}|{1}' -f $_.key, $_.result } | Sort-Object)
        $now.Count | Should -Be $then.Count
        @(Compare-Object $then $now) | Should -BeNullOrEmpty
    }
    It 'reproduces every 2.8 primary edge label except the port-only one' {
        # Task 3 (C1): an SSH label now needs a running SSH service on the target, not port 22 alone.
        $now = @{}; foreach ($e in @($script:Results.analysis.blastRadius.edges)) { $now[[string]$e.id] = $e }
        @($script:Frozen.analysis.blastRadius.edges).Count | Should -BeGreaterThan 0
        foreach ($e in @($script:Frozen.analysis.blastRadius.edges)) {
            $now.ContainsKey([string]$e.id) | Should -BeTrue -Because "edge $($e.id) $($e.kind)"
            $old = [string]$e.attack.technique; $new = [string]$now[[string]$e.id].attack.technique
            if ($e.kind -eq 'mgmt-reach' -and $old -eq 'T1021.004' -and @($now[[string]$e.id].attackNeedsEvidence | Where-Object { $_.technique -eq 'T1021.004' }).Count) { $new | Should -Be 'T1021'; continue }
            $new | Should -Be $old -Because "edge $($e.id) $($e.kind)"
        }
    }
    It 'marks the package provenance unverified (legacy, unsigned)' {
        $script:Results.provenance.state | Should -Be 'legacy-unsigned'
    }
}
