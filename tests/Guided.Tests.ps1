BeforeAll { . (Join-Path $PSScriptRoot 'TestHelpers.ps1') }

Describe '-Guided start' {
    BeforeEach {
        $script:VsatPins = @{}
        Mock Write-Host { }
        Mock Get-Credential { throw 'credentials must not be requested here' }
        $untrusted = [ordered]@{ sha256 = ('ab' * 32); subject = 'CN=vc01.test'; issuer = 'CN=vc01.test'; notAfter = '2030-01-01T00:00:00Z'; policyErrors = 'RemoteCertificateChainErrors'; trusted = $false }
        $trusted = [ordered]@{ sha256 = ('cd' * 32); subject = 'CN=vc01.test'; issuer = 'CN=Corp CA'; notAfter = '2030-01-01T00:00:00Z'; policyErrors = 'None'; trusted = $true }
    }

    It 'pins an untrusted certificate only after YES' {
        Mock Get-VsatCertificateInfo { $untrusted }
        Mock Read-Host { 'YES' }
        $A = @{ Server = @('https://VC01.test/ui'); NsxDeclaredAbsent = $true }
        Invoke-VsatGuidedPins -A $A -Interactive | Should -BeNullOrEmpty
        $script:VsatPins['vc01.test'] | Should -Be ('ab' * 32)
        Should -Invoke Get-VsatCertificateInfo -Times 1 -ParameterFilter { $HostName -eq 'vc01.test' }
        Should -Invoke Get-Credential -Times 0
    }

    It 'stops with exit 4 on anything but YES, without pinning or asking for credentials' {
        Mock Get-VsatCertificateInfo { $untrusted }
        Mock Read-Host { 'yes' }
        $A = @{ Server = @('vc01.test'); NsxServer = @('nsx01.test:8443') }
        Invoke-VsatGuidedPins -A $A -Interactive | Should -Be 4
        $script:VsatPins.Count | Should -Be 0
        Should -Invoke Get-VsatCertificateInfo -Times 2
        Should -Invoke Get-Credential -Times 0
    }

    It 'asks for missing addresses and accepts host:port and https://host' {
        Mock Get-VsatCertificateInfo { $untrusted }
        Mock Read-Host { 'https://vc01.test:4443/' } -ParameterFilter { $Prompt -like 'vCenter*' }
        Mock Read-Host { 'nsx01.test:8443' } -ParameterFilter { $Prompt -like 'NSX*' }
        Mock Read-Host { 'YES' } -ParameterFilter { $Prompt -like 'Type YES*' }
        $A = @{}
        Invoke-VsatGuidedPins -A $A -Interactive | Should -BeNullOrEmpty
        $A.Server | Should -Be 'https://vc01.test:4443/'
        $A.NsxServer | Should -Be 'nsx01.test:8443'
        $script:VsatPins['vc01.test:4443'] | Should -Be ('ab' * 32)
        $script:VsatPins['nsx01.test:8443'] | Should -Be ('ab' * 32)
    }

    It "records 'none' as NSX declared absent" {
        Mock Get-VsatCertificateInfo { $trusted }
        Mock Read-Host { 'none' } -ParameterFilter { $Prompt -like 'NSX*' }
        $A = @{ Server = @('vc01.test') }
        Invoke-VsatGuidedPins -A $A -Interactive | Should -BeNullOrEmpty
        $A.NsxDeclaredAbsent | Should -BeTrue
        Should -Invoke Get-VsatCertificateInfo -Times 1
    }

    It 'skips the YES prompt and pins nothing when every certificate is trusted' {
        Mock Get-VsatCertificateInfo { $trusted }
        Mock Read-Host { throw 'no prompt expected' }
        Invoke-VsatGuidedPins -A @{ Server = @('vc01.test'); NsxDeclaredAbsent = $true } -Interactive | Should -BeNullOrEmpty
        $script:VsatPins.Count | Should -Be 0
    }

    It 'stops with exit 3 when the TLS helper is unavailable' {
        Mock Get-VsatCertificateInfo { $null }
        Mock Read-Host { throw 'no prompt expected' }
        Invoke-VsatGuidedPins -A @{ Server = @('vc01.test'); NsxDeclaredAbsent = $true } -Interactive | Should -Be 3
        Should -Invoke Write-Host -ParameterFilter { "$Object" -like 'Cannot check certificate fingerprints*' }
    }

    It 'stops with exit 3 when an endpoint cannot be reached' {
        Mock Get-VsatCertificateInfo { throw 'TCP connect timeout' }
        Invoke-VsatGuidedPins -A @{ Server = @('vc01.test'); NsxDeclaredAbsent = $true } -Interactive | Should -Be 3
        $script:VsatPins.Count | Should -Be 0
    }

    It 'stops with exit 3 without an interactive console, before any probe' {
        Mock Get-VsatCertificateInfo { $untrusted }
        Invoke-VsatGuidedPins -A @{ Server = @('vc01.test') } | Should -Be 3
        Should -Invoke Get-VsatCertificateInfo -Times 0
        Should -Invoke Write-Host -ParameterFilter { "$Object" -like '-Guided needs an interactive console*' }
    }

    It 'never prints control bytes from a hostile certificate subject' {
        $evil = [ordered]@{ sha256 = ('ab' * 32); subject = "CN=x$([char]27)[2Jy"; issuer = 'CN=x'; notAfter = '2030-01-01T00:00:00Z'; policyErrors = 'RemoteCertificateNameMismatch'; trusted = $false }
        Mock Get-VsatCertificateInfo { $evil }
        Mock Read-Host { 'no' }
        Invoke-VsatGuidedPins -A @{ Server = @('vc01.test'); NsxDeclaredAbsent = $true } -Interactive | Should -Be 4
        Should -Invoke Write-Host -Times 0 -ParameterFilter { "$Object" -match [char]27 }
    }
}

Describe '-Guided wiring in Invoke-VsatMain' {
    BeforeEach {
        $d = Join-Path ([IO.Path]::GetTempPath()) ('vsat-guided-' + [guid]::NewGuid().ToString('N'))
        Mock Write-Host { }
        Mock Get-Credential { throw 'credentials must not be requested' }
    }
    AfterEach { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }

    It 'stops before target and credential prompts when the operator does not confirm' {
        Mock Invoke-VsatGuidedPins { 4 }
        Mock Get-VsatCliTargets { throw 'must not run' }
        Invoke-VsatMain -A @{ Guided = $true; OutputPath = $d } | Should -Be 4
        Should -Invoke Get-VsatCliTargets -Times 0
    }

    It 'refuses Hyper-V and KVM targets with the real reason, before any probe' -TestCases @(@{ k = 'HyperVServer' }, @{ k = 'KvmEvidence' }) {
        Mock Invoke-VsatGuidedPins { throw 'must not run' }
        Invoke-VsatMain -A @{ Guided = $true; $k = @('hv01.test'); OutputPath = $d } | Should -Be 3
        Should -Invoke Invoke-VsatGuidedPins -Times 0
        Should -Invoke Write-Host -ParameterFilter { "$Object" -like '-Guided supports vCenter and NSX targets*' }
        Should -Invoke Write-Host -Times 0 -ParameterFilter { "$Object" -like '*interactive console*' }
    }

    It 'continues to the credential prompts without asking for addresses again' {
        Mock Invoke-VsatGuidedPins { $A.Server = @('vc01.test'); $A.NsxDeclaredAbsent = $true }
        Mock Get-VsatCliTargets { throw 'targets reached' }
        { Invoke-VsatMain -A @{ Guided = $true; OutputPath = $d } } | Should -Throw 'targets reached'
        Should -Invoke Get-VsatCliTargets -Times 1 -ParameterFilter { -not $Interactive -and $Servers -eq 'vc01.test' -and $Scope.nsxDeclaredAbsent }
    }
}

Describe '-Guided in the generated script' {
    It 'is a parameter of vsat.ps1' {
        (Get-Command $script:VsatScript).Parameters.Keys | Should -Contain 'Guided'
    }
    It 'exits 3 with a clear message when input is redirected' {
        $d = Join-Path ([IO.Path]::GetTempPath()) ('vsat-guided-' + [guid]::NewGuid().ToString('N'))
        $out = '' | & $script:Shell -NoProfile -File $script:VsatScript -Guided -Server vc01.invalid -NsxDeclaredAbsent -OutputPath $d *>&1
        $LASTEXITCODE | Should -Be 3
        ($out -join "`n") | Should -Match '-Guided needs an interactive console'
        Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue
    }
}
