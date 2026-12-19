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
        $null = & git -C $script:Root rev-parse --verify --quiet 'v2.8.0^{commit}' 2>$null
        $LASTEXITCODE | Should -Be 0 -Because 'the v2.8.0 tag must be fetched (actions/checkout fetch-depth: 0)'
        $diff = & git -C $script:Root diff v2.8.0 -U0 -- $script:DocFiles
        $claim = '(?i)\bdetects\b|detection coverage|\bcertif|\bcompliant\b'
        $bad = @($diff | Where-Object { $_ -match '^\+(?!\+\+)' -and $_ -match $claim -and $_ -notmatch 'NSX|no detection validation' })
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
