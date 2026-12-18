BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    function Get-V3SafetyHits([IO.FileInfo[]]$Files) {
        # Modules 59 (import), 72 (twin), 81 (scenario), 82 (plan) and 85 (evidence signature) work on
        # files and in-memory evidence only. 85 may run ssh-keygen, and only inside Invoke-VsatSshKeygen.
        $deny = '^(Invoke-VsatRest|Connect-VIServer|Invoke-WebRequest|Invoke-RestMethod|Start-Process|Invoke-Command|New-PSSession|ssh|ssh\.exe|scp|scp\.exe|virsh|iwr|irm|curl|wget)$'
        foreach ($f in $Files) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            foreach ($c in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
                $name = [string]$c.GetCommandName()
                if ($name -match $deny) { "$($f.Name):$($c.Extent.StartLineNumber) $name" }
                if ($name -eq 'New-Object' -and $c.Extent.Text -match '(?i)WebClient|HttpClient|TcpClient|Sockets') { "$($f.Name):$($c.Extent.StartLineNumber) $($c.Extent.Text)" }
            }
            foreach ($t in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.TypeExpressionAst] -or $n -is [System.Management.Automation.Language.TypeConstraintAst] }, $true)) {
                if ($t.Extent.Text -match '(?i)WebClient|HttpClient|WebRequest|TcpClient|Sockets') { "$($f.Name):$($t.Extent.StartLineNumber) $($t.Extent.Text)" }
            }
            # Process starts (the C20 pattern) and the ssh-keygen name are allowed only inside Invoke-VsatSshKeygen.
            foreach ($s in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] -or $n -is [System.Management.Automation.Language.CommandAst] -or $n -is [System.Management.Automation.Language.TypeExpressionAst] }, $true)) {
                $text = if ($s -is [System.Management.Automation.Language.CommandAst]) { [string]$s.GetCommandName() } elseif ($s -is [System.Management.Automation.Language.TypeExpressionAst]) { $s.Extent.Text } else { [string]$s.Value }
                if ($text -notmatch '(?i)ssh-keygen|Diagnostics\.Process|ProcessStartInfo') { continue }
                $fn = $s.Parent
                while ($fn -and $fn -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $fn = $fn.Parent }
                if (-not $fn -or $fn.Name -ne 'Invoke-VsatSshKeygen') { "$($f.Name):$($s.Extent.StartLineNumber) $text outside Invoke-VsatSshKeygen" }
            }
        }
    }
}

Describe 'v3 module safety' {
    It 'new v3 modules make no transport, web or process calls' {
        $files = @(Get-ChildItem -LiteralPath (Join-Path $script:RepoRoot 'src') -Filter '*.ps1' | Where-Object { $_.Name -match '^(59|72|81|82|85)-' })
        @(Get-V3SafetyHits $files) | Should -BeNullOrEmpty
    }
    It 'the module guard fires on a web call and on ssh-keygen outside its wrapper' {
        $dir = Join-Path ([IO.Path]::GetTempPath()) ('vsat-guard-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        try {
            [IO.File]::WriteAllText((Join-Path $dir '59-Bad.ps1'), "function Get-X { Invoke-WebRequest -Uri 'https://example.invalid' }")
            [IO.File]::WriteAllText((Join-Path $dir '85-Bad.ps1'), "function Invoke-VsatSshKeygen { & ssh-keygen -Y verify; [System.Diagnostics.Process]::Start(`$psi) }`nfunction Test-Y { & ssh-keygen -Y sign }`nfunction Test-Z { New-Object System.Diagnostics.ProcessStartInfo; [Diagnostics.Process]::Start('curl') }")
            $hits = @(Get-V3SafetyHits @(Get-ChildItem -LiteralPath $dir -Filter '*.ps1'))
        }
        finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
        @($hits | Where-Object { $_ -match 'Invoke-WebRequest' }).Count | Should -Be 1
        @($hits | Where-Object { $_ -match '85-Bad.ps1:2 ssh-keygen outside' }).Count | Should -BeGreaterThan 0
        @($hits | Where-Object { $_ -match '85-Bad.ps1:3 .*ProcessStartInfo outside' }).Count | Should -BeGreaterThan 0
        @($hits | Where-Object { $_ -match '85-Bad.ps1:3 .*Diagnostics\.Process\] outside' }).Count | Should -BeGreaterThan 0
        @($hits | Where-Object { $_ -match '85-Bad.ps1:1 ' }) | Should -BeNullOrEmpty
    }
}

Describe 'Offline modes' {
    It 'replay, verify, scenario and plan modes reach no collector' {
        # Verify, scenario and plan register their handlers in later tasks; each extends this run.
        Mock Connect-VsatTarget { throw 'network' }
        Mock Invoke-VsatRest { throw 'network' }
        Mock Invoke-VsatLiveCollection { throw 'network' }
        Mock Invoke-VsatPlatformCollection { throw 'network' }
        $out = Join-Path ([IO.Path]::GetTempPath()) ('vsat-offline-' + [guid]::NewGuid().ToString('N'))
        try {
            $all = @(Invoke-VsatMain -A @{ Replay = (Join-Path $PSScriptRoot 'fixtures/compat-2.8/assessment.vsat.zip'); Cli = $true; NoBrowser = $true; OutputPath = $out } 6>$null)
            # -VerifyEvidence of the same 2.8 package: legacy, replayed, exit 2 (never the findings exit 1).
            $ver = @(Invoke-VsatMain -A @{ VerifyEvidence = (Join-Path $PSScriptRoot 'fixtures/compat-2.8/assessment.vsat.zip'); Cli = $true; NoBrowser = $true; OutputPath = "$out-verify" } 6>$null)
            (ConvertFrom-VsatJson ([IO.File]::ReadAllText("$out-verify/verify.json"))).outcome | Should -Be 'legacy'
        }
        finally { Remove-Item -LiteralPath $out, "$out-verify" -Recurse -Force -ErrorAction SilentlyContinue }
        @($all | Where-Object { $_ -is [int] })[-1] | Should -Be 1
        @($ver | Where-Object { $_ -is [int] })[-1] | Should -Be 2
        Should -Invoke Connect-VsatTarget -Times 0 -Exactly
        Should -Invoke Invoke-VsatRest -Times 0 -Exactly
        Should -Invoke Invoke-VsatLiveCollection -Times 0 -Exactly
        Should -Invoke Invoke-VsatPlatformCollection -Times 0 -Exactly
    }
}
