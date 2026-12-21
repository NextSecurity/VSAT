BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    # Hand-written docs. docs/coverage.md is generated from the rule pack and left out.
    $script:DocFiles = @('README.md', 'CHANGELOG.md') +
        @(Get-ChildItem (Join-Path $script:Root 'docs') -Filter '*.md' | Where-Object Name -ne 'coverage.md' | ForEach-Object { "docs/$($_.Name)" }) +
        @(Get-ChildItem (Join-Path $script:Root 'docs/architecture') -Filter '*.md' | ForEach-Object { "docs/architecture/$($_.Name)" })
    $script:Read = { param($f) [IO.File]::ReadAllText((Join-Path $script:Root $f)) }
}

Describe 'Docs stay honest' {
    It 'README rule count matches docs/coverage.md' {
        $cov = & $script:Read 'docs/coverage.md'
        $total = [regex]::Match($cov, '\|\s*\*\*total\*\*\s*\|\s*\*\*(\d+)\*\*').Groups[1].Value
        $total | Should -Not -BeNullOrEmpty
        & $script:Read 'README.md' | Should -Match "\b$total in total\b"
    }

    It 'has no em dash in the hand-written docs' {
        $dash = [string][char]0x2014
        foreach ($f in $script:DocFiles) { (& $script:Read $f).Contains($dash) | Should -BeFalse -Because "$f contains an em dash" }
    }

    It 'changed docs make no detection or certification claim' {
        # Lines added since v2.8.0. Lines naming NSX (existing NSX-detection wording) or
        # "no detection validation" are allowed. \bcertif also matches "certificate": reword such lines.
        # Inline code spans are left out: they quote error text and commands verbatim, not claims.
        $null = & git -C $script:Root rev-parse --verify --quiet 'v2.8.0^{commit}' 2>$null
        $LASTEXITCODE | Should -Be 0 -Because 'the v2.8.0 tag must be fetched (actions/checkout fetch-depth: 0)'
        $diff = & git -C $script:Root diff v2.8.0 -U0 -- $script:DocFiles
        $claim = '(?i)\bdetects\b|detection coverage|\bcertif|\bcompliant\b'
        $bad = @($diff | Where-Object { $_ -match '^\+(?!\+\+)' -and ($_ -replace '`[^`]*`', '') -match $claim -and $_ -notmatch 'NSX|no detection validation' })
        $bad | Should -BeNullOrEmpty
    }

    It 'docs call every ATT&CK and crosswalk mapping proposed' {
        foreach ($f in 'README.md', 'docs/limitations.md') {
            & $script:Read $f | Should -Match '(?i)ATT&CK and crosswalk mapping[^.\n]*\bproposed\b' -Because $f
        }
        # README and CHANGELOG say every mapping ships proposed with 0 reviewed: hold the shipped records to it.
        @((& $script:Read 'data/attack/mappings.json' | ConvertFrom-Json).mappings | Where-Object status -ne 'proposed') | Should -BeNullOrEmpty
        $rules = foreach ($p in Get-ChildItem (Join-Path $script:Root 'rules') -Filter '*.json') { (& $script:Read "rules/$($p.Name)" | ConvertFrom-Json).rules }
        @($rules | Where-Object { $_.attack -and $_.attack.status -ne 'proposed' }) | Should -BeNullOrEmpty -Because 'rule attack blocks become the mitigation mapping records'
    }

    It 'has no TODO marker left in the hand-written docs' {
        $left = foreach ($f in $script:DocFiles) { if ((& $script:Read $f) -match '<!--\s*TODO') { $f } }
        @($left) | Should -BeNullOrEmpty
    }

    It 'the overview diagram loads no external resource and runs no script' {
        # Licence notices in <metadata> name URLs as text; only href, src and url() would load anything.
        $svg = & $script:Read 'docs/architecture/overview.svg'
        $svg | Should -Not -Match '(?i)(href|src)\s*=\s*["'']\s*(https?:)?//|url\(\s*["'']?\s*(https?:)?//|<script'
    }

    It 'example commands use only parameters vsat.ps1 declares' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:Root 'src/00-Header.ps1'), [ref]$null, [ref]$null)
        $known = @{}
        foreach ($p in $ast.ParamBlock.Parameters) {
            $known[$p.Name.VariablePath.UserPath] = $true
            foreach ($a in $p.Attributes | Where-Object { $_.TypeName.Name -eq 'Alias' }) { foreach ($v in $a.PositionalArguments) { $known[$v.Value] = $true } }
        }
        $known.Remove('LibraryMode')
        $bad = foreach ($f in $script:DocFiles) {
            foreach ($line in (& $script:Read $f) -split "`n") {
                foreach ($seg in $line -split '[;|`]') {
                    # vsat.ps1 as the command (optionally through pwsh or &), not as an argument of Get-FileHash and the like.
                    $m = [regex]::Match($seg, '^\s*(?:pwsh(?:\s+-\w+)*\s+|&\s*)?\.[\\/]vsat\.ps1(?<args>[^#]*)')
                    if (-not $m.Success) { continue }
                    foreach ($t in [regex]::Matches($m.Groups['args'].Value, '(?<=^|\s)-([A-Za-z][A-Za-z0-9]*)')) {
                        if (-not $known.ContainsKey($t.Groups[1].Value)) { "$f : -$($t.Groups[1].Value) in: $($seg.Trim())" }
                    }
                }
            }
        }
        @($bad) | Should -BeNullOrEmpty
    }
}

Describe 'Troubleshooting docs match the diagnosis' {
    BeforeAll {
        . (Join-Path $script:Root 'tests/TestHelpers.ps1')
        $script:Quick = & $script:Read 'docs/quickstart.md'
        $script:Step8 = $script:Quick.Substring($script:Quick.IndexOf('## Step 8: Troubleshooting'))
    }

    It 'quickstart troubleshooting points at the end-of-run diagnosis and troubleshooting.txt' {
        $script:Step8 | Should -Match 'WHAT FAILED AND WHAT TO RUN NEXT'
        $script:Step8 | Should -Match 'troubleshooting\.txt'
        $script:Step8 | Should -Match 'VSAT-ERR-'
    }

    It 'the sample block in quickstart is what Format-VsatDiagnosis prints today' {
        $sample = [regex]::Match($script:Step8, '(?s)```text\r?\n(.*?)\r?\n```').Groups[1].Value -split '\r?\n'
        Mock Test-VsatIsWindows { $true }
        $p = [ordered]@{ marker = 'VSAT-ERR-0001'; phase = 'connect'; target = 'nsx01.corp.example.com'; targetType = 'nsx'
            message = 'Connection to nsx01.corp.example.com:443 failed: No connection could be made because the target machine actively refused it.' }
        $dir = 'C:\vsat-output\20261221-101500'
        $lines = Format-VsatDiagnosis -Blocks (Get-VsatDiagnosis -Problems @($p) -A @{ NsxServer = @('nsx01.corp.example.com'); Cli = $true }) -OutputDir $dir
        # The doc shows Windows paths; on macOS and Linux [IO.Path]::Combine joins them with '/'.
        @($lines | ForEach-Object { $_.Replace("$dir/", "$dir\") }) | Should -Be $sample
    }

    It 'collect-only docs say troubleshooting.txt appears only after a failure' {
        foreach ($f in 'docs/usage.md', 'docs/migration-from-2x.md') { & $script:Read $f | Should -Match 'troubleshooting\.txt' -Because $f }
        & $script:Read 'docs/usage.md' | Should -Match '(?m)^\| `troubleshooting\.txt` \|'
    }

    It 'every runtime error the quickstart table lists is recognized by the catalog' {
        $rows = [regex]::Matches($script:Step8, '(?m)^\| `([^`]+)`') | ForEach-Object { $_.Groups[1].Value }
        $rows.Count | Should -BeGreaterThan 10
        # Raised by PowerShell before VSAT runs, or by VSAT before 2.8.0: the catalog cannot see these.
        $skip = 'TreatControlCAsInput|Invalid URI|not digitally signed|could not be loaded|is ambiguous|cannot be found that matches parameter name|Collection aborted'
        foreach ($r in @($rows | Where-Object { $_ -notmatch $skip })) {
            $ph = if ($r -match '^-Guided|Invalid -TrustedThumbprint') { 'arguments' } else { 'connect' }
            $p = [ordered]@{ marker = 'VSAT-ERR-0001'; phase = $ph; target = 'h'; targetType = 'nsx'; message = $r; text = $r; facts = @{} }
            (Get-VsatDiagnosis -Problems @($p) -A @{})[0].id | Should -Not -Be 'unknown' -Because $r
        }
    }

    It 'every catalog id reachable from a runtime error has a quickstart row or is listed as console-only' {
        # Adding a catalog entry forces a choice: a quickstart row tagged <!-- vsat:id -->, or this list.
        $consoleOnly = 'receipt', 'output-folder', 'tls-expired', 'proxy', 'role', 'scope-file', 'language-mode', 'pin-mismatch', 'refused', 'timeout', 'login', 'powercli', 'package', 'signing', 'ssh', 'winrm', 'evaluator'
        foreach ($id in @($script:VsatDiagnosisCatalog | ForEach-Object { $_.id } | Where-Object { $_ -notin $consoleOnly })) {
            $script:Step8 | Should -Match "<!-- vsat:$id -->" -Because $id
        }
    }

    It 'quickstart keeps the rows for errors raised before VSAT code runs' {
        foreach ($t in 'not digitally signed', 'could not be loaded', "parameter name 'Nsx' is ambiguous", 'cannot be found that matches parameter name') {
            $script:Step8 | Should -Match ([regex]::Escape($t)) -Because $t
        }
    }

    It 'README has a Troubleshooting section that points at troubleshooting.txt and quickstart Step 8' {
        $r = & $script:Read 'README.md'
        $r | Should -Match '(?m)^## Troubleshooting$'
        $r | Should -Match 'troubleshooting\.txt'
        $r | Should -Match 'quickstart\.md#step-8-troubleshooting'
    }

    It 'the offline package ships quickstart.md and SUPPORT.md, so Step 8 and its links work in an air gap' {
        $b = & $script:Read 'build/New-OfflinePackage.ps1'
        $b | Should -Match "'quickstart\.md'"
        $b | Should -Match "'SUPPORT\.md'"
    }
}
