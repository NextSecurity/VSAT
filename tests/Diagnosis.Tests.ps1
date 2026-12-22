BeforeAll { . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Pre = if ($IsWindows -or $PSVersionTable.PSEdition -eq 'Desktop') { '.\vsat.ps1' } else { './vsat.ps1' }
    function New-P { param($text, $target = 'nsx01.test', $type = 'nsx', $phase = 'connect', $facts = @{}, $id, $status)
        [ordered]@{ marker = 'VSAT-ERR-0001'; phase = $phase; target = $target; targetType = $type; operation = 'op'; message = $text; text = $text; status = $status; facts = $facts; id = $id } } }
Describe 'Rerun command' {
    AfterEach { Remove-Item Env:\VSAT_HOME -ErrorAction SilentlyContinue }
    It 'keeps passed parameters in a fixed order and drops credentials, Port and default Profile' {
        $cred = [pscredential]::new('u', (ConvertTo-SecureString 'p' -AsPlainText -Force))
        Get-VsatRerunCommand -A @{ NsxServer = @('nsx01.test'); Server = @('vc01.test'); Cli = $true; Credential = $cred; Port = 0; Profile = 'standard'; Guided = $false } |
            Should -BeExactly "$script:Pre -Server vc01.test -NsxServer nsx01.test -Cli"
    }
    It 'merges pins as PowerShell array items' {
        Get-VsatRerunCommand -A @{ Server = @('vc01.test'); TrustedThumbprint = @("vc01.test=$('cd' * 32)") } -Set @{ TrustedThumbprint = "nsx01.test=$('ab' * 32)" } |
            Should -Match ([regex]::Escape("-TrustedThumbprint 'vc01.test=$('cd' * 32)','nsx01.test=$('ab' * 32)'"))
    }
    It 'replaces an older pin for the same host' {
        $c = Get-VsatRerunCommand -A @{ TrustedThumbprint = @("nsx01.test=$('cd' * 32)") } -Set @{ TrustedThumbprint = "nsx01.test=$('ab' * 32)" }
        $c | Should -Not -Match ('cd' * 32)
        $c | Should -Match ('ab' * 32)
    }
    It 'uses VSAT.cmd, double quotes and one comma-joined pin value in the offline package' {
        $env:VSAT_HOME = 'C:\VSAT\'
        $c = Get-VsatRerunCommand -A @{ Server = @('vc01.test'); TrustedThumbprint = @("vc01.test=$('cd' * 32)") } -Set @{ TrustedThumbprint = "nsx01.test=$('ab' * 32)" }
        $c | Should -Match '^\.\\VSAT\.cmd -Server vc01\.test '
        $c | Should -Match ([regex]::Escape("-TrustedThumbprint `"vc01.test=$('cd' * 32),nsx01.test=$('ab' * 32)`""))
    }
    It 'quotes values with spaces and escapes single quotes' {
        Get-VsatRerunCommand -A @{} -Set @{ OutputPath = "C:\o'k dir" } | Should -Match ([regex]::Escape("-OutputPath 'C:\o''k dir'"))
    }
    It 'keeps replay parameters' {
        Get-VsatRerunCommand -A @{ Replay = 'a.vsat.zip'; Receipt = 'VSAT-AAAA-BBBB-CCCC-DDDD'; Cli = $true } | Should -Match '-Replay a\.vsat\.zip -Receipt VSAT-AAAA-BBBB-CCCC-DDDD -Cli'
    }
    It 'keeps OutputPath and removes named parameters' {
        Get-VsatRerunCommand -A @{ Server = @('vc01.test'); Guided = $true; OutputPath = 'C:\old' } -Set @{ Cli = $true } -Remove 'Guided' |
            Should -BeExactly "$script:Pre -Server vc01.test -OutputPath C:\old -Cli"
    }
}
Describe 'Catalog' {
    It 'matches <id> for <text>' -TestCases @(
        @{ id = 'tls-name'; text = 'RemoteCertificateNameMismatch, RemoteCertificateChainErrors' }
        @{ id = 'tls-untrusted'; text = 'The remote certificate is invalid according to the validation procedure: RemoteCertificateChainErrors' }
        @{ id = 'tls-untrusted'; text = 'The underlying connection was closed: Could not establish trust relationship for the SSL/TLS secure channel.' }   # Windows PowerShell 5.1
        @{ id = 'stale-session'; text = 'Cannot find an overload for "Probe" and the argument count: "4".' }
        @{ id = 'dns'; text = 'No such host is known.' }
        @{ id = 'dns'; text = 'nodename nor servname provided, or not known' }
        @{ id = 'dns'; text = 'The remote name could not be resolved: ''nsx01.test'' | NameResolutionFailure' }                                        # 5.1
        @{ id = 'refused'; text = 'No connection could be made because the target machine actively refused it. | ConnectionRefused' }
        @{ id = 'timeout'; text = 'TCP connect timeout' }
        @{ id = 'timeout'; text = 'The request was canceled due to the configured HttpClient.Timeout of 60 seconds elapsing.' }
        @{ id = 'proxy'; text = 'HTTP 407 Proxy Authentication Required' }
        @{ id = 'login'; text = 'NSX rejected the login. Check the password and the user name format' }
        @{ id = 'login'; text = 'Cannot complete login due to an incorrect user name or password.' }
        @{ id = 'pin-mismatch'; text = 'Certificate presented by vc01.test does not match the approved fingerprint; refusing to connect.' }
        @{ id = 'powercli'; text = 'PowerCLI is required for vCenter/ESXi collection. Run .\vsat.ps1 -Doctor.'; type = 'vcenter' }
        @{ id = 'tls-helper'; text = 'A certificate pin was supplied for vc01.test but the TLS helper is unavailable; refusing to connect without the requested pin.' }
        @{ id = 'arguments'; text = "Invalid -TrustedThumbprint 'x'. Expected host=SHA256HEX."; phase = 'arguments' }
    ) {
        $t = if ($type) { $type } else { 'nsx' }; $ph = if ($phase) { $phase } else { 'connect' }
        (Get-VsatDiagnosis -Problems @(New-P $text -type $t -phase $ph) -A @{ NsxServer = @('nsx01.test'); Cli = $true })[0].id | Should -Be $id
    }
    It 'uses a forced id, and phase output for the output folder' {
        (Get-VsatDiagnosis -Problems @(New-P 'Receipt mismatch' -phase receipt -id receipt -target $null -type $null) -A @{})[0].id | Should -Be 'receipt'
        $t = (Format-VsatDiagnosis -Blocks (Get-VsatDiagnosis -Problems @(New-P 'Access denied' -phase output -target 'C:\nope' -type $null) -A @{ Demo = $true; OutputPath = 'C:\nope' })) -join "`n"
        $t | Should -Match '-Demo -OutputPath'
    }
    It 'matches on probe policy errors even when the message is localized' {
        (Get-VsatDiagnosis -Problems @(New-P 'Das Remotezertifikat ist laut Validierungsverfahren ungueltig.' -facts @{ policyErrors = 'RemoteCertificateNameMismatch, RemoteCertificateChainErrors'; expired = $false }) -A @{})[0].id | Should -Be 'tls-name'
    }
    It 'does not read an expired password as an expired certificate, nor a proxy word as a proxy error' {
        (Get-VsatDiagnosis -Problems @(New-P 'Your password has expired') -A @{})[0].id | Should -Not -Be 'tls-expired'
        (Get-VsatDiagnosis -Problems @(New-P 'Reverse proxy returned an error page') -A @{})[0].id | Should -Not -Be 'proxy'
    }
    It 'picks tls-expired from probe facts' {
        (Get-VsatDiagnosis -Problems @(New-P 'RemoteCertificateChainErrors' -facts @{ expired = $true; notAfter = '2025-01-01T00:00:00Z'; policyErrors = 'RemoteCertificateChainErrors' }) -A @{})[0].id | Should -Be 'tls-expired'
    }
    It 'picks role for a denied collector' {
        (Get-VsatDiagnosis -Problems @(New-P 'HTTP 403 Forbidden on /policy/api/v1/infra/segments' -phase collector -status denied) -A @{})[0].id | Should -Be 'role'
    }
    It 'gives a KVM host key mismatch an SSH fix, port 22, and no -Guided or -Doctor' {
        $t = (Format-VsatDiagnosis -Blocks (Get-VsatDiagnosis -Problems @(New-P 'SSH host key of kvm01.test does not match the approved fingerprint; refusing to connect.' -target 'kvm01.test' -type kvm) -A @{ KvmServer = @('kvm01.test'); KvmUser = 'audit'; Cli = $true })) -join "`n"
        $t | Should -Match 'SHA256:'
        $t | Should -Not -Match '-Guided|-Doctor'
    }
    It 'uses port 22 for a KVM timeout' {
        ((Format-VsatDiagnosis -Blocks (Get-VsatDiagnosis -Problems @(New-P 'TCP connect timeout' -target 'kvm01.test' -type kvm) -A @{})) -join "`n") | Should -Match '\b22\b'
    }
    It 'falls back to unknown with the marker, and offers a retry only for connect and collector problems' {
        $t = (Format-VsatDiagnosis -Blocks (Get-VsatDiagnosis -Problems @(New-P 'Something odd') -A @{ Cli = $true }) -OutputDir 'X:\out') -join "`n"
        $t | Should -Match 'VSAT-ERR-0001'
        $t | Should -Match 'once more'
        $u = (Format-VsatDiagnosis -Blocks (Get-VsatDiagnosis -Problems @(New-P 'Something odd' -phase fatal) -A @{ Cli = $true })) -join "`n"
        $u | Should -Not -Match 'once more'
    }
    It 'groups duplicate problems' {
        $p = 'vc01.test', 'vc02.test', 'vc03.test' | ForEach-Object { New-P 'Cannot complete login due to an incorrect user name or password.' -target $_ -type vcenter }
        $b = @(Get-VsatDiagnosis -Problems $p -A @{ Server = @('vc01.test', 'vc02.test', 'vc03.test'); Cli = $true })
        $b.Count | Should -Be 1
        $b[0].targets.Count | Should -Be 3
    }
    It 'prints the pin command and "import the CA" first for name mismatch with chain errors' {
        $p = New-P 'x' -facts @{ sha256 = ('ab' * 32); sansRaw = 'DNS:nsx-mgr01.corp.test'; policyErrors = 'RemoteCertificateNameMismatch, RemoteCertificateChainErrors'; expired = $false }
        $t = (Format-VsatDiagnosis -Blocks (Get-VsatDiagnosis -Problems @($p) -A @{ Server = @('vc01.test'); NsxServer = @('nsx01.test'); Cli = $true }) -OutputDir 'X:\out') -join "`n"
        $t | Should -Match ([regex]::Escape("-TrustedThumbprint 'nsx01.test=$('ab' * 32)'"))
        $t | Should -Match 'import the CA'
        $t | Should -Match 'nsx-mgr01\.corp\.test'
        $t | Should -Match '-Guided'
        $t | Should -Match 'VSAT support contact'
        $t | Should -Not -Match ([char]0x2014)
    }
    It 'offers the rename command when the SANs list a DNS name' {
        Mock ConvertTo-VsatSanList { @{ text = 'DNS:nsx-mgr01.corp.test, IP:10.20.0.15'; dns = @('nsx-mgr01.corp.test'); parsed = $true } }
        $p = New-P 'x' -facts @{ sha256 = ('ab' * 32); sansRaw = 'raw'; policyErrors = 'RemoteCertificateNameMismatch, RemoteCertificateChainErrors'; expired = $false }
        $t = (Format-VsatDiagnosis -Blocks (Get-VsatDiagnosis -Problems @($p) -A @{ Server = @('vc01.test'); NsxServer = @('nsx01.test'); Cli = $true })) -join "`n"
        $t | Should -Match ([regex]::Escape("$script:Pre -Server vc01.test -NsxServer nsx-mgr01.corp.test -Cli"))
        $t | Should -Match 'nsx-mgr01\.corp\.test and 10\.20\.0\.15, not nsx01\.test'
    }
    It 'points at -Doctor for the fingerprint when the probe did not get one' {
        $t = (Format-VsatDiagnosis -Blocks (Get-VsatDiagnosis -Problems @(New-P 'RemoteCertificateChainErrors') -A @{ NsxServer = @('nsx01.test'); Cli = $true })) -join "`n"
        $t | Should -Match ([regex]::Escape("$script:Pre -NsxServer nsx01.test -Doctor"))
    }
    It 'skips the alternate-name step when the SANs do not parse' {
        $p = New-P 'x' -facts @{ sha256 = ('ab' * 32); sansRaw = '?? unreadable ??'; policyErrors = 'RemoteCertificateNameMismatch'; expired = $false }
        $t = (Format-VsatDiagnosis -Blocks (Get-VsatDiagnosis -Problems @($p) -A @{ NsxServer = @('nsx01.test'); Cli = $true })) -join "`n"
        $t | Should -Match ([regex]::Escape('?? unreadable ??'))
        $t | Should -Not -Match '(?m)-NsxServer \S+ -Cli$'
    }
    It 'Show-VsatDiagnosis writes troubleshooting.txt once, is silent with no problems or on cancel, and emits nothing' {
        Mock Write-Host { }
        $script:VsatUiMode = $false; $script:VsatDiagnosisShown = $false
        $script:VsatProblems = [System.Collections.Generic.List[object]]::new()
        $script:VsatLogFile = Join-Path $TestDrive 'collection.log'
        @(Show-VsatDiagnosis -A @{}).Count | Should -Be 0
        Join-Path $TestDrive 'troubleshooting.txt' | Should -Not -Exist
        $script:VsatProblems.Add((New-P 'No such host is known.'))
        Show-VsatDiagnosis -A @{ Cli = $true } -ExitCode 4
        Join-Path $TestDrive 'troubleshooting.txt' | Should -Not -Exist
        @(Show-VsatDiagnosis -A @{ Cli = $true } -ExitCode 2).Count | Should -Be 0
        Join-Path $TestDrive 'troubleshooting.txt' | Should -Exist
        Show-VsatDiagnosis -A @{ Cli = $true } -ExitCode 2
        Should -Invoke Write-Host -Exactly 1 -ParameterFilter { "$Object" -like '*WHAT FAILED AND WHAT TO RUN NEXT*' }
    }
    It 'tells the browser user to fix it on the page instead of a command' {
        $script:VsatUiMode = $true
        try { ((Format-VsatDiagnosis -Blocks (Get-VsatDiagnosis -Problems @(New-P 'No such host is known.') -A @{})) -join "`n") | Should -Match 'browser page' }
        finally { $script:VsatUiMode = $false }
    }
}
Describe 'Verifier findings before 3.1.0' {
    BeforeAll { function Get-T { param($Problems, $A) (Format-VsatDiagnosis -Blocks (Get-VsatDiagnosis -Problems @($Problems) -A $A)) -join "`n" } }
    AfterEach { $script:VsatUiMode = $false }
    It 'routes a name mismatch to tls-untrusted when the certificate already lists the host' {
        $p = New-P 'x' -target '127.0.0.1:18443' -facts @{ sha256 = ('ab' * 32); sansRaw = 'DNS Name=localhost, IP Address=127.0.0.1'; policyErrors = 'RemoteCertificateNameMismatch, RemoteCertificateChainErrors'; expired = $false }
        $b = @(Get-VsatDiagnosis -Problems @($p) -A @{ NsxServer = @('127.0.0.1:18443'); Cli = $true })
        $b[0].id | Should -Be 'tls-untrusted'
        (Get-T $p @{ NsxServer = @('127.0.0.1:18443'); Cli = $true }) | Should -Not -Match 'not 127\.0\.0\.1'
        $p.facts.sansRaw = 'DNS:NSX01.test'
        (Get-VsatDiagnosis -Problems @(New-P 'x' -facts $p.facts) -A @{ Cli = $true })[0].id | Should -Be 'tls-untrusted'
        $p.facts.policyErrors = 'RemoteCertificateNameMismatch'
        (Get-VsatDiagnosis -Problems @(New-P 'x' -facts $p.facts) -A @{ Cli = $true })[0].id | Should -Be 'tls-untrusted'
    }
    It 'gives one rerun command that pins every untrusted host: <Case>' -TestCases @(
        @{ Case = 'self-signed vCenter and NSX'; VcIssuer = 'CN=vc01.test' }
        @{ Case = 'VMCA-issued vCenter, self-signed NSX'; VcIssuer = 'CN=CA, OU=VMware Engineering' }
    ) {
        $vc = New-P 'Invalid server certificate. Use Set-PowerCLIConfiguration to set the value for the InvalidCertificateAction option to Prompt' -target 'vc01.test' -type vcenter -facts @{ sha256 = ('CD' * 32); policyErrors = 'RemoteCertificateChainErrors'; issuer = $VcIssuer; subject = 'CN=vc01.test'; expired = $false }
        $nsx = New-P 'RemoteCertificateChainErrors' -facts @{ sha256 = ('ab' * 32); policyErrors = 'RemoteCertificateChainErrors'; issuer = 'CN=nsx01.test'; subject = 'CN=nsx01.test'; expired = $false }
        $lines = @((Get-T @($vc, $nsx) @{ Server = @('vc01.test'); NsxServer = @('nsx01.test'); Cli = $true }) -split "`n")
        $pinLines = @($lines | Where-Object { $_.Trim().StartsWith($script:Pre) -and $_ -match '-TrustedThumbprint' })
        $pinLines.Count | Should -Be 1
        $pinLines[0].Trim() | Should -BeExactly "$script:Pre -Server vc01.test -NsxServer nsx01.test -Cli -TrustedThumbprint 'vc01.test=$('cd' * 32)','nsx01.test=$('ab' * 32)'"
        @($lines | Where-Object { $_ -match '-Guided$' }).Count | Should -Be 1
        foreach ($h in 'vc01.test', 'nsx01.test') { ($lines -join ' ') | Should -Match "Compare this fingerprint with what your browser shows for\s+https://$([regex]::Escape($h)):" }
    }
    It 'never adds a mismatched pin to the combined command' {
        $vc = New-P 'Certificate presented by vc01.test does not match the approved fingerprint; refusing to connect.' -target 'vc01.test' -type vcenter -facts @{ sha256 = ('cd' * 32); policyErrors = 'RemoteCertificateChainErrors' }
        $nsx = New-P 'RemoteCertificateChainErrors' -facts @{ sha256 = ('ab' * 32); policyErrors = 'RemoteCertificateChainErrors' }
        $t = Get-T @($vc, $nsx) @{ Server = @('vc01.test'); NsxServer = @('nsx01.test'); Cli = $true }
        $t | Should -Not -Match ('cd' * 32)
        $t | Should -Match ([regex]::Escape("-TrustedThumbprint 'nsx01.test=$('ab' * 32)'"))
    }
    It 'gives a mistyped -Replay path the package fix with Test-Path' {
        $p = New-P "Cannot find path '/data/missing.vsat.zip' because it does not exist." -phase run -target $null -type $null
        $b = @(Get-VsatDiagnosis -Problems @($p) -A @{ Replay = '/data/missing.vsat.zip'; Cli = $true })
        $b[0].id | Should -Be 'package'
        ($b[0].steps -join "`n") | Should -Match "Test-Path -LiteralPath '/data/missing\.vsat\.zip'"
    }
    It 'an unknown problem in a replay or the browser starts its steps without a dangling "Then"' {
        foreach ($case in @(@{ ui = $false; A = @{ Replay = 'a.zip'; Cli = $true } }, @{ ui = $true; A = @{} })) {
            $script:VsatUiMode = $case.ui
            $b = @(Get-VsatDiagnosis -Problems @(New-P 'Something odd' -phase fatal) -A $case.A)
            $b[0].steps[0] | Should -Match '^Send collection\.log and troubleshooting\.txt'
        }
    }
    It 'tells a browser user to restart VSAT with -OutputPath for an output folder problem' {
        $script:VsatUiMode = $true
        $t = Get-T (New-P 'Access denied' -phase output -target 'C:\nope' -type $null) @{ OutputPath = 'C:\nope' }
        $t | Should -Not -Match 'browser page'
        $t | Should -Match 'Ctrl\+C'
        $t | Should -Match '-OutputPath'
    }
    It 'says privileges.md lists rights by area, not by read name' {
        $p = New-P '1 read was refused' -phase collector -status denied -facts @{ count = 1; names = @('idsClusters') }
        $t = Get-T $p @{ NsxServer = @('nsx01.test'); Cli = $true }
        $t | Should -Not -Match 'which right each read needs|look up the names'
        $t | Should -Match 'area'
    }
    It 'asks for the receipt code again instead of reusing the wrong one' {
        $t = Get-T (New-P 'Receipt mismatch' -phase receipt -id receipt -target $null -type $null) @{ Replay = 'a.vsat.zip'; Receipt = 'VSAT-AAAA-BBBB-CCCC-DDDD'; Cli = $true }
        $t | Should -Match ([regex]::Escape("-Receipt '<receipt code>'"))
        $t | Should -Not -Match 'VSAT-AAAA'
    }
    It 'gives a rerun command for a generic parameter error' {
        $t = Get-T (New-P "Invalid -TrustedThumbprint 'x'." -phase arguments -target $null -type $null) @{ Server = @('vc01.test'); Cli = $true }
        $t | Should -Match ([regex]::Escape("$script:Pre -Server vc01.test -Cli"))
    }
    It 'shows the plain message, not the VSAT stopped prefix or the .NET method wrapper' {
        (Get-VsatDiagnosis -Problems @(New-P 'VSAT stopped: Package is not a readable zip file (x)' -phase run -target $null -type $null) -A @{ Replay = 'a.vsat.zip' })[0].why | Should -MatchExactly '^Package is not a readable zip file'
        $m = 'Exception calling "WriteAllText" with "3" argument(s): "Access to the path ''/o/report.html'' is denied."'
        (Get-VsatDiagnosis -Problems @(New-P $m -phase output -target $null -type $null) -A @{})[0].why | Should -BeExactly "Access to the path '/o/report.html' is denied."
    }
    It 'keeps the host fix for a failed read in the browser, and never says the page fixes a network problem' {
        $script:VsatUiMode = $true
        $r = (Get-VsatDiagnosis -Problems @(New-P '1 read failed. The first error: sh: virsh: not found' -target 'kvm01.test' -type kvm -phase collector -status error -facts @{ count = 1; names = @('libvirt') }) -A @{})[0]
        $r.id | Should -Be 'reads'
        ($r.steps -join "`n") | Should -Match 'fix it there\. Then, on the browser page, press Start over'
        ((Get-VsatDiagnosis -Problems @(New-P 'TCP connect timeout') -A @{})[0].steps -join "`n") | Should -Not -Match 'Fix this on the browser page'
    }
    It 'says what a DNS check error means' {
        (Get-VsatDiagnosis -Problems @(New-P 'No such host is known.') -A @{ NsxServer = @('nsx01.test'); Cli = $true })[0].steps[0] | Should -Match 'If this shows an error, the name is wrong or the DNS server does not know it\.'
    }
    It 'does not repeat the Doctor command in the PowerCLI block of a -Doctor run' {
        $b = @(Get-VsatDiagnosis -Problems @(New-P 'VMware.VimAutomation.Core not found' -phase doctor -type vcenter -target $null) -A @{ Doctor = $true })
        $cmds = @($b[0].steps | ForEach-Object { @("$_" -split "`n" | Select-Object -Skip 1) })
        @($cmds | Select-Object -Unique).Count | Should -Be $cmds.Count
    }
}

Describe 'Last-resort -SkipCertificateCheck step' {
    BeforeAll {
        $script:Sha = 'ab' * 32
        $script:Chain = 'The remote certificate is invalid according to the validation procedure: RemoteCertificateChainErrors'
        function New-Tls([string]$Kind, [string]$Target = 'vc01.test', [switch]$NoSha) {
            $f = @{ policyErrors = 'RemoteCertificateChainErrors'; issuer = "CN=$Target"; subject = "CN=$Target"; expired = $false }
            if ($Kind -eq 'name') { $f.policyErrors = 'RemoteCertificateNameMismatch' }
            if ($Kind -eq 'expired') { $f.expired = $true; $f.notAfter = '2025-01-01T00:00:00Z' }
            if (-not $NoSha) { $f.sha256 = $script:Sha }
            New-P $script:Chain -target $Target -type vcenter -facts $f
        }
    }
    AfterEach { Remove-Item Env:\VSAT_HOME -ErrorAction SilentlyContinue; $script:VsatUiMode = $false }
    It 'keeps -SkipCertificateCheck in a rerun the operator started with it' {
        Get-VsatRerunCommand -A @{ Server = @('vc01.test'); SkipCertificateCheck = $true } | Should -Match ' -SkipCertificateCheck( |$)'
        $env:VSAT_HOME = 'C:\VSAT\'
        Get-VsatRerunCommand -A @{ Server = @('vc01.test'); SkipCertificateCheck = $true } | Should -Match '^\.\\VSAT\.cmd .* -SkipCertificateCheck( |$)'
    }
    It 'tls-untrusted, tls-name and tls-expired end with the skip step' {
        foreach ($k in 'untrusted', 'name', 'expired') {
            $b = @(Get-VsatDiagnosis -Problems @(New-Tls $k) -A @{ Server = @('vc01.test'); Cli = $true })[0]
            $b.id | Should -Be "tls-$k"
            $b.steps[-1] | Should -Match 'Last resort'
            $b.steps[-1] | Should -Match '-SkipCertificateCheck'
            $pin = [array]::FindIndex([string[]]$b.steps, [Predicate[string]] { param($x) $x -match '-TrustedThumbprint' })
            $pin | Should -BeGreaterOrEqual 0
            $pin | Should -BeLessThan ($b.steps.Count - 1)
        }
    }
    It 'no skip step when the operator already used the switch' {
        $b = @(Get-VsatDiagnosis -Problems @(New-Tls 'untrusted') -A @{ Server = @('vc01.test'); Cli = $true; SkipCertificateCheck = $true })
        @($b.steps | Where-Object { $_ -match 'Last resort' }).Count | Should -Be 0
    }
    It 'no skip step for a host that already has a pin' {
        $b = @(Get-VsatDiagnosis -Problems @(New-Tls 'untrusted') -A @{ Server = @('vc01.test'); Cli = $true; TrustedThumbprint = @("vc01.test=$('cd' * 32)") })
        @($b.steps | Where-Object { $_ -match '-SkipCertificateCheck' }).Count | Should -Be 0
    }
    It 'no -Guided suggestion carries -SkipCertificateCheck' {
        $A = @{ Server = @('vc01.test'); Cli = $true; SkipCertificateCheck = $true; TrustedThumbprint = @("vc01.test=$('cd' * 32)") }
        $mm = New-P 'Certificate presented by vc01.test does not match the approved fingerprint; refusing to connect.' -target 'vc01.test' -type vcenter
        $all = foreach ($p in @($mm, (New-Tls 'untrusted'), (New-Tls 'untrusted' -NoSha))) { @(Get-VsatDiagnosis -Problems @($p) -A $A) | ForEach-Object { $_.steps } }
        @($all | Where-Object { $_ -match '-Guided' }).Count | Should -BeGreaterThan 0
        @($all | Where-Object { $_ -match '-Guided' -and $_ -match '-SkipCertificateCheck' }).Count | Should -Be 0
    }
    It 'the doctor step drops -SkipCertificateCheck' {
        Get-VsatDoctorStep @{ A = @{ Server = @('vc01.test'); SkipCertificateCheck = $true } } | Should -Not -Match 'SkipCertificateCheck'
    }
    It 'UI mode points at the checkbox' {
        $script:VsatUiMode = $true
        $blocks = @(Get-VsatDiagnosis -Problems @((New-Tls 'untrusted' -Target 'vc01.test'), (New-Tls 'untrusted' -Target 'vc02.test')) -A @{})
        $blocks.Count | Should -Be 2
        foreach ($b in $blocks) {
            $b.steps[-1] | Should -Match 'Continue without checking the certificate'
            $b.steps[-1] | Should -Match ([regex]::Escape($b.targets[0]))
            $b.steps[-1] | Should -Not -Match 'vsat\.ps1|VSAT\.cmd|-SkipCertificateCheck'
        }
    }
}
