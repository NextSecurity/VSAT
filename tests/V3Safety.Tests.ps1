BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
}

Describe 'v3 module safety' {
    It 'new v3 modules make no transport, web or process calls' {
        # Modules 59 (import), 72 (twin), 81 (scenario), 82 (plan) and 85 (evidence signature) work on
        # files and in-memory evidence only. 85 may run ssh-keygen, and only inside Invoke-VsatSshKeygen.
        $deny = '^(Invoke-VsatRest|Connect-VIServer|Invoke-WebRequest|Invoke-RestMethod|Start-Process|Invoke-Command|New-PSSession|ssh|ssh\.exe|scp|scp\.exe|virsh|iwr|irm|curl|wget)$'
        $files = @(Get-ChildItem -LiteralPath (Join-Path $script:RepoRoot 'src') -Filter '*.ps1' | Where-Object { $_.Name -match '^(59|72|81|82|85)-' })
        $hits = foreach ($f in $files) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            foreach ($c in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
                $name = [string]$c.GetCommandName()
                if ($name -match $deny) { "$($f.Name):$($c.Extent.StartLineNumber) $name" }
                if ($name -eq 'New-Object' -and $c.Extent.Text -match '(?i)WebClient|HttpClient|TcpClient|Sockets') { "$($f.Name):$($c.Extent.StartLineNumber) $($c.Extent.Text)" }
            }
            foreach ($t in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.TypeExpressionAst] -or $n -is [System.Management.Automation.Language.TypeConstraintAst] }, $true)) {
                if ($t.Extent.Text -match '(?i)WebClient|HttpClient|WebRequest|TcpClient|Sockets') { "$($f.Name):$($t.Extent.StartLineNumber) $($t.Extent.Text)" }
            }
            foreach ($s in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] -or $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
                $text = if ($s -is [System.Management.Automation.Language.CommandAst]) { [string]$s.GetCommandName() } else { [string]$s.Value }
                if ($text -notmatch 'ssh-keygen') { continue }
                $fn = $s.Parent
                while ($fn -and $fn -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $fn = $fn.Parent }
                if (-not $fn -or $fn.Name -ne 'Invoke-VsatSshKeygen') { "$($f.Name):$($s.Extent.StartLineNumber) ssh-keygen outside Invoke-VsatSshKeygen" }
            }
        }
        @($hits) | Should -BeNullOrEmpty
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
        try { $all = @(Invoke-VsatMain -A @{ Replay = (Join-Path $PSScriptRoot 'fixtures/compat-2.8/assessment.vsat.zip'); Cli = $true; NoBrowser = $true; OutputPath = $out } 6>$null) }
        finally { Remove-Item -LiteralPath $out -Recurse -Force -ErrorAction SilentlyContinue }
        @($all | Where-Object { $_ -is [int] })[-1] | Should -Be 1
        Should -Invoke Connect-VsatTarget -Times 0 -Exactly
        Should -Invoke Invoke-VsatRest -Times 0 -Exactly
        Should -Invoke Invoke-VsatLiveCollection -Times 0 -Exactly
        Should -Invoke Invoke-VsatPlatformCollection -Times 0 -Exactly
    }
}
