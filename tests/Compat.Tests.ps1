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
    It 'marks the package provenance unverified (legacy, unsigned)' -Skip:$true {
        # Task 12 adds results.provenance and removes this skip.
        $script:Results.provenance.state | Should -Be 'legacy-unsigned'
    }
}
