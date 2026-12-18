BeforeAll { . (Join-Path $PSScriptRoot 'TestHelpers.ps1') }

Describe 'Single-file build' {
    It 'parses without errors' {
        $t = $null; $e = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($script:VsatScript, [ref]$t, [ref]$e)
        $e.Count | Should -Be 0
    }
    It 'is up to date with src/ (deterministic build)' {
        $out = Join-Path ([IO.Path]::GetTempPath()) ("vsat-build-" + [guid]::NewGuid().ToString('N') + '.ps1')
        & pwsh -NoProfile -File (Join-Path $script:RepoRoot 'build/Build-Vsat.ps1') -OutFile $out | Out-Null
        $a = [IO.File]::ReadAllText($out).Replace("`r`n", "`n")
        $b = [IO.File]::ReadAllText($script:VsatScript).Replace("`r`n", "`n")
        Remove-Item $out -Force
        $a | Should -BeExactly $b
    }
    It 'embeds all rule packs, advisory data, report and UI assets' {
        $names = Get-VsatEmbeddedNames
        foreach ($n in 'rules/pack.json', 'data/advisories.json', 'assets/report/report.js', 'assets/ui/app.js', 'fixtures/demo-evidence.json') { $names | Should -Contain $n }
    }
    It 'contains no dynamic code execution on data' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:VsatScript, [ref]$null, [ref]$null)
        $bad = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -in @('Invoke-Expression', 'iex', 'Invoke-WebRequest', 'Invoke-RestMethod', 'Start-BitsTransfer', 'Install-Module', 'Save-Module', 'Update-Module') }, $true)
        @($bad).Count | Should -Be 0
    }
    It 'is saved with a UTF-8 BOM so Windows PowerShell 5.1 decodes its non-ASCII text' {
        $b = [IO.File]::ReadAllBytes($script:VsatScript)
        ($b[0], $b[1], $b[2]) -join ',' | Should -Be '239,187,191'
    }
    It 'has a UTF-8 BOM on every test script with non-ASCII bytes (Windows PowerShell 5.1 reads BOM-less files as ANSI)' {
        $missing = foreach ($f in Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.ps1' -Recurse) {
            $b = [IO.File]::ReadAllBytes($f.FullName)
            if ([Text.Encoding]::GetEncoding(28591).GetString($b) -match '[^\x00-\x7F]' -and -not ($b.Length -ge 3 -and $b[0] -eq 239 -and $b[1] -eq 187 -and $b[2] -eq 191)) { $f.Name }
        }
        @($missing) | Should -BeNullOrEmpty
    }
    It 'release workflow attests every release asset' {
        $y = Get-Content -Raw (Join-Path $script:RepoRoot '.github/workflows/release.yml')
        $y | Should -Match 'uses: actions/attest-build-provenance@[0-9a-f]{40}\b'
        $y | Should -Match "subject-path: '\./release/\*'"
        $y | Should -Match 'id-token: write'
        $y | Should -Match 'attestations: write'
        $at = $y.IndexOf('actions/attest-build-provenance@')
        $at | Should -BeGreaterThan $y.IndexOf('name: Assemble release assets')
        $at | Should -BeLessThan $y.IndexOf('name: Publish GitHub release')
        Get-Content -Raw (Join-Path $script:RepoRoot 'build/Get-ReleaseNotes.ps1') | Should -Match 'gh attestation verify vsat\.ps1 --repo NextSecurity/VSAT'
    }
    It 'reports its version' {
        $out = & $script:Shell -NoProfile -File $script:VsatScript -Version
        $ver = (Get-Content -Raw (Join-Path $script:RepoRoot 'build/version.json') | ConvertFrom-Json).version
        $out | Should -Match ('^VSAT ' + [regex]::Escape($ver) + ' ')
    }
}
