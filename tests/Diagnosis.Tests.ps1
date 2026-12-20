BeforeAll { . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    if (-not (Get-Command ConvertTo-VsatSanList -ErrorAction SilentlyContinue)) { function script:ConvertTo-VsatSanList { param($Raw) @{ text = $Raw; dns = @(); parsed = $false } } }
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
    It 'drops the old OutputPath and removes named parameters' {
        Get-VsatRerunCommand -A @{ Server = @('vc01.test'); Guided = $true; OutputPath = 'C:\old' } -Set @{ Cli = $true } -Remove 'Guided' |
            Should -BeExactly "$script:Pre -Server vc01.test -Cli"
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
        $b = Get-VsatDiagnosis -Problems $p -A @{ Server = @('vc01.test', 'vc02.test', 'vc03.test'); Cli = $true }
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
    It 'gives a hint for a known message and nothing for an unknown one' {
        Get-VsatFixHint -Message 'No such host is known.' | Should -Match 'cannot find'
        Get-VsatFixHint -Message 'Something odd' | Should -BeNullOrEmpty
    }
}
