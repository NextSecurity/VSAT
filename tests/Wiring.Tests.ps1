BeforeAll { . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Cred = [pscredential]::new('vsat-reader', (ConvertTo-SecureString 'y' -AsPlainText -Force)) }
Describe 'Failure wiring' {
    BeforeEach { Mock Write-Host { }; Reset-VsatProblems; $script:VsatAccountNames.Clear(); $script:VsatProbedHosts = @{} }
    It 'keeps the exception chain and the REST operation on a transport failure' {
        $s = New-VsatRestSession -Address '127.0.0.1:1' -Kind nsx
        try { Invoke-VsatRest -Session $s -Path '/api/v1/node?x=1' } catch { $e = $_.Exception }
        $e.Message | Should -Match '^Connection to 127\.0\.0\.1:1 failed: '
        $e.InnerException | Should -Not -BeNullOrEmpty
        $e.Data['vsat.operation'] | Should -Be 'GET /api/v1/node'
        $e.Data['vsat.attempt'] | Should -Be 1
    }
    It 'records a connect failure with a marker and probes the host once on a TLS error' {
        Mock Connect-VsatNsx { throw [System.Exception]::new('Connection to nsx01.test failed: RemoteCertificateNameMismatch') }
        Mock Get-VsatCertificateInfo { [ordered]@{ sha256 = ('ab' * 32); subject = 'CN=a'; issuer = 'CN=a'; notAfter = '2030-01-01T00:00:00Z'; policyErrors = 'RemoteCertificateNameMismatch'; trusted = $false; sansRaw = '' } }
        $ev = New-VsatEvidence -Mode live
        $ep = Connect-VsatTarget -Evidence $ev -Target @{ type = 'nsx'; address = 'nsx01.test'; credential = $script:Cred }
        $ep.status | Should -Be 'failed'
        $script:VsatProblems[0].marker | Should -Be 'VSAT-ERR-0001'
        $script:VsatProblems[0].phase | Should -Be 'connect'
        $script:VsatProblems[0].facts.sha256 | Should -Be ('ab' * 32)
        [void](Connect-VsatTarget -Evidence $ev -Target @{ type = 'nsx'; address = 'nsx01.test'; credential = $script:Cred })
        Should -Invoke Get-VsatCertificateInfo -Exactly 1
    }
    It 'keeps the connect error, not the probe error, when the certificate read also fails' {
        Mock Connect-VsatNsx { throw 'Connection to nsx01.test failed: RemoteCertificateNameMismatch' }
        Mock Get-VsatCertificateInfo { throw 'probe broke' }
        [void](Connect-VsatTarget -Evidence (New-VsatEvidence -Mode live) -Target @{ type = 'nsx'; address = 'nsx01.test'; credential = $script:Cred })
        $script:VsatProblems[0].text | Should -Match 'RemoteCertificateNameMismatch'
        $script:VsatProblems[0].text | Should -Not -Match 'probe broke'
    }
    It 'masks the login account in the log entry of a connect failure' {
        Mock Connect-VsatNsx { throw 'NSX rejected the login for CORP\jdoe-adm' }
        $c = [pscredential]::new('CORP\jdoe-adm', (ConvertTo-SecureString 'y' -AsPlainText -Force))
        [void](Connect-VsatTarget -Evidence (New-VsatEvidence -Mode live) -Target @{ type = 'nsx'; address = 'nsx01.test'; credential = $c })
        $script:VsatLog[-1].message | Should -Not -Match 'jdoe'
        $script:VsatProblems[0].message | Should -Not -Match 'jdoe'
    }
    It 'continues the run when the logger cannot build detail' {
        Mock Get-VsatErrorDetail { throw 'broken' }
        Mock Connect-VsatNsx { throw 'No such host is known.' }
        $ep = Connect-VsatTarget -Evidence (New-VsatEvidence -Mode live) -Target @{ type = 'nsx'; address = 'nsx01.test'; credential = $script:Cred }
        $ep.status | Should -Be 'failed'
    }
    It 'names the collector problem by endpoint address and type, and skips unsupported' {
        $ev = New-VsatEvidence -Mode live
        $ep = Add-VsatEndpoint -Evidence $ev -Type nsx -Address 'nsx01.test'
        Invoke-VsatCollector -Evidence $ev -Name 'nsx.x' -Endpoint $ep.id -Script { throw 'HTTP 403 Forbidden on /api/x' }
        Invoke-VsatCollector -Evidence $ev -Name 'nsx.y' -Endpoint $ep.id -Script { throw 'HTTP 404 Not Found on /api/y' }
        $script:VsatProblems.Count | Should -Be 1
        $script:VsatProblems[0].target | Should -Be 'nsx01.test'
        $script:VsatProblems[0].targetType | Should -Be 'nsx'
        $script:VsatProblems[0].status | Should -Be 'denied'
    }
    It 'adds an arguments problem for -Guided without a console and still returns 3' {
        Invoke-VsatGuidedPins -A @{ Server = @('vc01.test') } | Should -Be 3
        $script:VsatProblems[0].id | Should -Be 'arguments'
    }
    It 'marks parameter throws with phase arguments' {
        try { Register-VsatPins @('bad') } catch { $e = $_.Exception }
        $e.Message | Should -Match "^Invalid -TrustedThumbprint 'bad'"
        $e.Data['vsat.phase'] | Should -Be 'arguments'
    }
    It 'lists the last REST calls of the session in the detail block' {
        $script:VsatRestOperations.Clear()
        'GET nsx01.test/api/v1/node', 'GET nsx01.test/policy/api/v1/infra/segments' | ForEach-Object { $script:VsatRestOperations.Add($_) }
        try { throw 'boom' } catch { Write-VsatLog -Level error -Message 'x' -ErrorRecord $_ -Target 'nsx01.test' -TargetType nsx }
        $script:VsatLog[-1].detail | Should -Match '(?m)^recent calls: GET nsx01\.test/api/v1/node, GET nsx01\.test/policy/api/v1/infra/segments$'
    }
    It 'does not list calls to other hosts' {
        $script:VsatRestOperations.Clear(); $script:VsatRestOperations.Add('GET other.test/api/v1/node')
        try { throw 'boom' } catch { Write-VsatLog -Level error -Message 'x' -ErrorRecord $_ -Target 'nsx01.test' -TargetType nsx }
        $script:VsatLog[-1].detail | Should -Not -Match 'other\.test'
        $script:VsatLog[-1].detail | Should -Not -Match 'recent calls'
    }
    It 'writes nothing extra when no problem occurred' {
        $out = Join-Path $TestDrive 'ok'
        @(Invoke-VsatMain -A @{ Demo = $true; Cli = $true; CollectOnly = $true; NoBrowser = $true; OutputPath = $out }) | Should -Be 0
        @(Get-ChildItem -LiteralPath $out -Force | ForEach-Object Name | Sort-Object) | Should -Be @('assessment.vsat.zip', 'collection.log', 'manifest.json')
    }
    It 'returns exactly one object for a demo run and for a failing live run' {
        @(Invoke-VsatMain -A @{ Demo = $true; Cli = $true; NoBrowser = $true; OutputPath = (Join-Path $TestDrive 'one') }).Count | Should -Be 1
        Mock Read-Host { '' }
        $r = @(Invoke-VsatMain -A @{ Cli = $true; NoBrowser = $true; NsxServer = @('127.0.0.1:1'); NsxCredential = $script:Cred; Server = @(); OutputPath = (Join-Path $TestDrive 'live') })
        $r.Count | Should -Be 1
        $r[0] | Should -BeOfType [int]
        Join-Path $TestDrive 'live/troubleshooting.txt' | Should -Exist
    }
    It 'prints the diagnosis just before the receipt line, and the receipt stays last' {
        $script:Lines = [System.Collections.Generic.List[string]]::new()
        Mock Write-Host { $script:Lines.Add("$Object") }
        Mock Set-VsatEngagementWindow { Add-VsatProblem -Phase connect -Message 'No such host is known.' -Target 'nsx01.test' -TargetType nsx }
        [void](Invoke-VsatMain -A @{ Demo = $true; Cli = $true; NoBrowser = $true; OutputPath = (Join-Path $TestDrive 'order') })
        $d = $script:Lines.FindIndex([Predicate[string]] { param($l) $l -like '*WHAT FAILED AND WHAT TO RUN NEXT*' })
        $r = $script:Lines.FindIndex([Predicate[string]] { param($l) $l -like ' Receipt:*' })
        $d | Should -BeGreaterOrEqual 0
        $d | Should -BeLessThan $r
        @($script:Lines | Select-Object -Skip ($r + 1) | Where-Object { $_.Trim() }).Count | Should -Be 0
    }
}
Describe 'Skip certificate check wiring' {
    BeforeEach { Mock Write-Host { }; Reset-VsatProblems; $script:VsatPins = @{} }
    AfterEach { $script:VsatSkipCertAll = $false; $script:VsatSkipWarned = $false; $script:VsatPins = @{} }
    It 'declares -SkipCertificateCheck as a switch' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:RepoRoot 'src/00-Header.ps1'), [ref]$null, [ref]$null)
        $p = @($ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'SkipCertificateCheck' })
        $p.Count | Should -Be 1
        $p[0].StaticType | Should -Be ([switch])
    }
    It 'forwards -SkipCertificateCheck into Invoke-VsatMain' {
        $line = @(Get-Content (Join-Path $script:RepoRoot 'build/Build-Vsat.ps1') | Where-Object { $_ -match 'foreach \(\$vsatOpt in' })
        $line.Count | Should -Be 1
        $line[0] | Should -Match "'SkipCertificateCheck'"
    }
    It 'refuses -Guided with -SkipCertificateCheck' {
        Invoke-VsatMain -A @{ Guided = $true; SkipCertificateCheck = $true; Server = @('vc01.test'); OutputPath = $TestDrive } | Should -Be 3
        $script:VsatProblems[-1].message | Should -Match '-Guided checks each certificate with you and -SkipCertificateCheck turns that check off'
    }
    It 'clears the run flags at the start of every Invoke-VsatMain' {
        $script:VsatSkipCertAll = $true; $script:VsatSkipWarned = $true
        [void](Invoke-VsatMain -A @{ Version = $true })
        $script:VsatSkipCertAll | Should -BeFalse
        $script:VsatSkipWarned | Should -BeFalse
    }
}
