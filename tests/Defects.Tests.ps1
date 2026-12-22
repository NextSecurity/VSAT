# Regression tests for the defects identified in VSAT 1.x (plan section 2).
BeforeAll { . (Join-Path $PSScriptRoot 'TestHelpers.ps1') }

Describe '1.x defect: static ESXi 7.0.3 VIB equality used as patch assessment' {
    It 'evaluates build ranges per fix line (8.0 U2 vs U3) instead of VIB equality' {
        $a = [ordered]@{ id = 'h'; name = 'h'; type = 'host'; endpoint = 'e'; observedUtc = 'x'; version = '8.0.2'; build = '24585300'; props = [ordered]@{}; facts = [ordered]@{} }
        $ctx = @{ now = [datetime]'2026-09-23' }
        $rule = (Get-VsatRulePack).rules | Where-Object { $_.id -eq 'ESXI-PATCH-ADV' }
        $f = Invoke-VsatCheckAdvisory -Rule $rule -Asset $a -Check $rule.check -Context $ctx
        # 8.0 U2d (24585300) fixes VMSA-2025-0004 on the U2 line but is below U2e for VMSA-2025-0013.
        $f.result | Should -Be 'FAIL'
        $f.observed | Should -Match 'VMSA-2025-0013'
        $f.observed | Should -Not -Match 'VMSA-2025-0004'
    }
    It 'passes a fully patched host within the snapshot' {
        $a = [ordered]@{ id = 'h'; name = 'h'; type = 'host'; endpoint = 'e'; observedUtc = 'x'; version = '8.0.3'; build = '25595708'; props = [ordered]@{}; facts = [ordered]@{} }
        $rule = (Get-VsatRulePack).rules | Where-Object { $_.id -eq 'ESXI-PATCH-ADV' }
        (Invoke-VsatCheckAdvisory -Rule $rule -Asset $a -Check $rule.check -Context @{ now = [datetime]::UtcNow }).result | Should -Be 'PASS'
    }
    It 'returns UNKNOWN (not PASS) for a branch without advisory data (e.g. a future ESX 10.0)' {
        $a = [ordered]@{ id = 'h'; name = 'h'; type = 'host'; endpoint = 'e'; observedUtc = 'x'; version = '10.0.0'; build = '99999999'; props = [ordered]@{}; facts = [ordered]@{} }
        $rule = (Get-VsatRulePack).rules | Where-Object { $_.id -eq 'ESXI-PATCH-ADV' }
        (Invoke-VsatCheckAdvisory -Rule $rule -Asset $a -Check $rule.check -Context @{ now = [datetime]::UtcNow }).result | Should -Be 'UNKNOWN'
    }
    It 'treats a line with no public fix as exposed' {
        $a = [ordered]@{ id = 'h'; name = 'h'; type = 'host'; endpoint = 'e'; observedUtc = 'x'; version = '7.0.3'; build = '99999999'; props = [ordered]@{}; facts = [ordered]@{} }
        $rule = (Get-VsatRulePack).rules | Where-Object { $_.id -eq 'ESXI-PATCH-ADV' }
        (Invoke-VsatCheckAdvisory -Rule $rule -Asset $a -Check $rule.check -Context @{ now = [datetime]::UtcNow }).observed | Should -Match 'no public fix'
    }
}

Describe '1.x defect: boolean adminDisabled compared with normal/strict strings' {
    It 'uses the lockdownMode enum: <Mode> => <Expected>' -ForEach @(
        @{ Mode = 'lockdownDisabled'; Expected = 'FAIL' }, @{ Mode = 'lockdownNormal'; Expected = 'PASS' }, @{ Mode = 'lockdownStrict'; Expected = 'PASS' }
    ) {
        $ev = Get-TestEvidence
        (Get-TestAsset $ev 'esx01.example.local' 'host').facts.lockdown.value.mode = $Mode
        (Get-TestFinding (Get-TestResults $ev) 'ESXI-LOCKDOWN' 'esx01.example.local').result | Should -Be $Expected
    }
    It 'reports UNKNOWN when lockdownMode is not exposed' {
        $ev = Get-TestEvidence
        (Get-TestAsset $ev 'esx01.example.local' 'host').facts.lockdown = [ordered]@{ status = 'unsupported'; value = $null }
        (Get-TestFinding (Get-TestResults $ev) 'ESXI-LOCKDOWN' 'esx01.example.local').result | Should -Be 'UNKNOWN'
    }
}

Describe '1.x defect: distributed-switch checks relied on object existence' {
    It 'detects an effective per-port promiscuous override' {
        $r = Get-TestResults
        (Get-TestFinding $r 'NET-VDS-PORT-OVERRIDES' 'dvpg-app').result | Should -Be 'FAIL'
        (Get-TestFinding $r 'NET-VDS-PORT-OVERRIDES' 'dvpg-web').result | Should -Be 'PASS'
    }
    It 'evaluates effective standard port group policy (override merged over vSwitch)' {
        (Get-TestFinding (Get-TestResults) 'NET-VSS-PROMISC' 'esx04.example.local DMZ-Trunk').result | Should -Be 'FAIL'
    }
    It 'ignores uplink port groups' {
        (Get-TestFinding (Get-TestResults) 'NET-VDS-PROMISC' 'dvs-prod-uplinks').result | Should -Be 'NOT_APPLICABLE'
    }
}

Describe '1.x defect: hardcoded native VLAN 1' {
    It 'returns UNKNOWN without operator scope or neighbor evidence' {
        $ev = Get-TestEvidence
        $ev.scope.nativeVlans = @()
        $ev.relationships = New-VsatList @($ev.relationships | Where-Object { $_.type -ne 'neighbor' })
        @(Get-TestFinding (Get-TestResults $ev) 'NET-VLAN-NATIVE' | Where-Object { $_.result -ne 'UNKNOWN' }) | Should -BeNullOrEmpty
    }
    It 'uses operator-scoped native VLAN when supplied' {
        $ev = Get-TestEvidence
        $ev.scope.nativeVlans = @(@{ switch = '*'; vlan = 10 })
        (Get-TestFinding (Get-TestResults $ev) 'NET-VLAN-NATIVE' 'esx01.example.local Management Network').result | Should -Be 'FAIL'
    }
    It 'uses CDP/LLDP neighbor evidence as inferred when no scope is supplied' {
        $ev = Get-TestEvidence
        $ev.scope.nativeVlans = @()
        $f = Get-TestFinding (Get-TestResults $ev) 'NET-VLAN-NATIVE' 'esx01.example.local Management Network'
        $f.result | Should -Be 'PASS'; $f.confidence | Should -Be 'inferred'
    }
}

Describe '1.x defect: zero-object loops returned success' {
    It 'marks an empty but successfully collected scope as assessed with an explicit empty-scope note, not a pass' {
        $ev = Get-TestEvidence
        $ev.assets = New-VsatList @($ev.assets | Where-Object { $_.type -ne 'datastore' })
        $r = Get-TestResults $ev
        $d = $r.coverage.domains | Where-Object { $_.id -eq 'storage' }
        $d.detail | Should -Match 'not a pass|object\(s\)'
    }
    It 'marks a denied collector as incomplete coverage (exit code 2)' {
        $ev = Get-TestEvidence
        ($ev.collection.collectors | Where-Object { $_.name -eq 'vsphere.vms' }).status = 'denied'
        $r = Get-TestResults $ev
        ($r.coverage.domains | Where-Object { $_.id -eq 'vm' }).state | Should -Be 'INCOMPLETE'
        $r.status.exitCode | Should -Be 2
    }
    It 'returns NOT_APPLICABLE for hosts without iSCSI adapters instead of PASS' {
        (Get-TestFinding (Get-TestResults) 'ESXI-ISCSI-CHAP' 'esx02.example.local').result | Should -Be 'NOT_APPLICABLE'
    }
}

Describe '1.x defect: persistent PowerCLI certificate-policy change' {
    It 'contains no user/all-users scope PowerCLI configuration change' {
        $src = [IO.File]::ReadAllText($script:VsatScript)
        $src | Should -Not -Match 'Set-PowerCLIConfiguration[^\r\n]*-Scope\s+(User|AllUsers)'
    }
}

Describe 'vCenter without a pin: inherited PowerCLI certificate policy' {
    BeforeAll {
        # PowerCLI is not installed on the test runners: stubs, so the cmdlets can be mocked.
        function Get-PowerCLIConfiguration { param($Scope) }
        function Set-PowerCLIConfiguration { [CmdletBinding(SupportsShouldProcess)] param($Scope, $InvalidCertificateAction) }
        function Connect-VIServer { [CmdletBinding()] param($Server, $Port, $Credential, $Protocol, [switch]$NotDefault) }
        $script:Cred = [pscredential]::new('u', (ConvertTo-SecureString 'p' -AsPlainText -Force))
    }
    BeforeEach {
        $script:VsatPins = @{}
        $script:Order = [System.Collections.Generic.List[string]]::new()
        Mock Import-VsatPowerCli { $true }
        Mock Initialize-VsatTls { $true }
        # A User-scope Warn left by VSAT 1.x shows through as the session value.
        Mock Get-PowerCLIConfiguration { [pscustomobject]@{ InvalidCertificateAction = 'Warn' } }
        Mock Set-PowerCLIConfiguration { $script:Order.Add("$Scope=$InvalidCertificateAction") }
        Mock Connect-VIServer { $script:Order.Add('connect'); 'conn' }
    }
    It 'sets Fail at Session scope before connecting, then restores the old session value' {
        Connect-VsatVSphere -Address 'vc01.test' -Credential $script:Cred | Should -Be 'conn'
        @($script:Order) | Should -Be @('Session=Fail', 'connect', 'Session=Warn')
    }
    It 'restores the old value when the connect fails, and the failure gets the untrusted-certificate fix' {
        $m = 'Invalid server certificate. Use Set-PowerCLIConfiguration to set the value for the InvalidCertificateAction option to Prompt if you''d like to connect once.'
        Mock Connect-VIServer { throw $m }
        { Connect-VsatVSphere -Address 'vc01.test' -Credential $script:Cred } | Should -Throw '*Invalid server certificate*'
        @($script:Order) | Should -Be @('Session=Fail', 'Session=Warn')
        $p = [ordered]@{ marker = 'VSAT-ERR-0001'; phase = 'connect'; target = 'vc01.test'; targetType = 'vcenter'; message = $m; text = $m; facts = @{} }
        (Get-VsatDiagnosis -Problems @($p) -A @{ Server = @('vc01.test'); Cli = $true })[0].id | Should -Be 'tls-untrusted'
    }
    It 'does not connect when it cannot set Fail' {
        Mock Set-PowerCLIConfiguration { throw 'denied' } -ParameterFilter { $InvalidCertificateAction -eq 'Fail' }
        { Connect-VsatVSphere -Address 'vc01.test' -Credential $script:Cred } | Should -Throw '*denied*'
        Should -Invoke Connect-VIServer -Exactly 0
    }
    It 'skip sets Session Ignore, connects, restores, and records the fingerprint' {
        Mock Get-VsatCertificateInfo { @{ sha256 = 'cd' * 32 } }
        $rec = @{}
        Connect-VsatVSphere -Address 'vc01.test' -Credential $script:Cred -SkipCertificateCheck -CertRecord $rec | Should -Be 'conn'
        @($script:Order) | Should -Be @('Session=Ignore', 'connect', 'Session=Warn')
        $rec.sha256 | Should -Be ('cd' * 32)
        $rec.ContainsKey('check') | Should -BeFalse
    }
    It 'skip keeps the fingerprint when Connect-VIServer throws, and restores' {
        Mock Get-VsatCertificateInfo { @{ sha256 = 'cd' * 32 } }
        Mock Connect-VIServer { throw 'Cannot complete login due to an incorrect user name or password.' }
        $rec = @{}
        { Connect-VsatVSphere -Address 'vc01.test' -Credential $script:Cred -SkipCertificateCheck -CertRecord $rec } | Should -Throw '*incorrect user name*'
        $rec.sha256 | Should -Be ('cd' * 32)
        @($script:Order) | Should -Be @('Session=Ignore', 'Session=Warn')
    }
    It 'logs a warning when the restore fails' {
        Mock Get-VsatCertificateInfo { @{ sha256 = 'cd' * 32 } }
        Mock Set-PowerCLIConfiguration { Write-Error 'denied' } -ParameterFilter { $InvalidCertificateAction -eq 'Warn' }
        $script:VsatLog.Clear()
        Connect-VsatVSphere -Address 'vc01.test' -Credential $script:Cred -SkipCertificateCheck | Should -Be 'conn'
        @($script:VsatLog | Where-Object { $_.level -eq 'warn' -and $_.source -eq 'tls' -and $_.message -match 'Could not restore PowerCLI InvalidCertificateAction' }).Count | Should -Be 1
    }
    It 'pin mismatch refuses even with skip' {
        $script:VsatPins['vc01.test'] = 'ab' * 32
        Mock Get-VsatCertificateInfo { @{ sha256 = 'cd' * 32 } }
        { Connect-VsatVSphere -Address 'vc01.test' -Credential $script:Cred -SkipCertificateCheck } | Should -Throw '*does not match the approved fingerprint*'
        Should -Invoke Connect-VIServer -Exactly 0
    }
    It 'skip works without the TLS helper' {
        Mock Get-VsatCertificateInfo { $null }
        $rec = @{ sha256 = $null }
        Connect-VsatVSphere -Address 'vc01.test' -Credential $script:Cred -SkipCertificateCheck -CertRecord $rec | Should -Be 'conn'
        Should -Invoke Connect-VIServer -Exactly 1
        $rec.sha256 | Should -BeNullOrEmpty
    }
    It 'warns when the process-wide callback is set after the restore (Windows PowerShell 5.1)' -Skip:($PSVersionTable.PSEdition -ne 'Desktop') {
        Mock Get-VsatCertificateInfo { @{ sha256 = 'cd' * 32 } }
        $script:VsatLog.Clear()
        try {
            Mock Connect-VIServer { [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }; 'conn' }
            Connect-VsatVSphere -Address 'vc01.test' -Credential $script:Cred -SkipCertificateCheck | Should -Be 'conn'
            @($script:VsatLog | Where-Object { $_.level -eq 'warn' -and $_.source -eq 'tls' -and $_.message -match 'process-wide' }).Count | Should -Be 1
        }
        finally { [Net.ServicePointManager]::ServerCertificateValidationCallback = $null }
    }
}

Describe 'Self-signed vCenter and NSX in one run' {
    It 'writes one rerun command with both real fingerprints to the console and troubleshooting.txt' {
        $out = Join-Path $TestDrive 'selfsigned'
        $cred = [pscredential]::new('u', (ConvertTo-SecureString 'x' -AsPlainText -Force))
        $script:VsatProbedHosts = @{}
        Mock Connect-VsatVSphere { throw 'Invalid server certificate. Use Set-PowerCLIConfiguration to set the value for the InvalidCertificateAction option to Prompt if you''d like to connect once.' }
        Mock Connect-VsatNsx { throw 'The SSL connection could not be established. The remote certificate is invalid according to the validation procedure: RemoteCertificateChainErrors' }
        Mock Get-VsatCertificateInfo { @{ sha256 = $(if ($HostName -like 'vc01*') { 'c1' * 32 } else { 'a2' * 32 }); policyErrors = 'RemoteCertificateChainErrors'; issuer = "CN=$HostName"; subject = "CN=$HostName"; expired = $false; trusted = $false } }
        # Not Out-String: Windows PowerShell 5.1 wraps its output at the host width and splits the long command.
        $text = @(Invoke-VsatMain -A @{ Cli = $true; Server = @('vc01.test'); NsxServer = @('nsx01.test'); Credential = $cred; NsxCredential = $cred; OutputPath = $out } 6>&1 | ForEach-Object { "$_" }) -join "`n"
        $file = [IO.File]::ReadAllText((Join-Path $out 'troubleshooting.txt'))
        foreach ($t in $text, $file) {
            $cmds = @($t -split '\r?\n' | Where-Object { $_ -match '^\s*\S*vsat\S* .*-TrustedThumbprint' })
            $cmds.Count | Should -Be 1
            $cmds[0] | Should -Match ([regex]::Escape("-TrustedThumbprint 'vc01.test=$('c1' * 32)','nsx01.test=$('a2' * 32)'"))
            ($t -replace '\s+', ' ') | Should -Match 'Compare this fingerprint with what your browser shows for https://vc01\.test:'
            ($t -replace '\s+', ' ') | Should -Match 'Compare this fingerprint with what your browser shows for https://nsx01\.test:'
            # One last-resort skip command for the run, after the one pin command.
            $lines = @($t -split '\r?\n')
            $skips = @($lines | Where-Object { $_ -match '^\s*\S*vsat\S* .*-SkipCertificateCheck' })
            $skips.Count | Should -Be 1
            [array]::IndexOf($lines, $skips[0]) | Should -BeGreaterThan ([array]::IndexOf($lines, $cmds[0]))
        }
    }
}

Describe 'CLI collection abort' {
    It 'names the supplied endpoints and the cause instead of "No endpoints were supplied"' {
        $out = Join-Path ([IO.Path]::GetTempPath()) ('vsat-abort-' + [guid]::NewGuid())
        $cred = [pscredential]::new('u', (ConvertTo-SecureString 'x' -AsPlainText -Force))
        Mock Invoke-VsatLiveCollection { throw 'The handle is invalid.' }
        try {
            $text = Invoke-VsatMain -A @{ Cli = $true; Server = @('vc01.test'); NsxServer = @('nsx01.test'); Credential = $cred; NsxCredential = $cred; OutputPath = $out } 6>&1 | Out-String
        }
        finally { Remove-Item -LiteralPath $out -Recurse -Force -ErrorAction SilentlyContinue }
        $text | Should -Not -Match 'No endpoints were supplied'
        $text | Should -Match 'vcenter vc01\.test: failed - Collection aborted: The handle is invalid'
        $text | Should -Match 'nsx nsx01\.test: failed - Collection aborted: The handle is invalid'
    }
}

Describe 'Endpoint address forms (Invalid URI: hostname could not be parsed)' {
    BeforeAll {
        $script:Cred = [pscredential]::new('u', (ConvertTo-SecureString 'p' -AsPlainText -Force))
    }
    It 'passes <In> to the connect path as <Out>' -TestCases @(
        @{ In = 'vc01.lab.local'; Out = 'vc01.lab.local'; HostName = 'vc01.lab.local'; Port = 443 }
        @{ In = 'vc01.lab.local:8443'; Out = 'vc01.lab.local:8443'; HostName = 'vc01.lab.local'; Port = 8443 }
        @{ In = '10.0.0.5'; Out = '10.0.0.5'; HostName = '10.0.0.5'; Port = 443 }
        @{ In = 'https://VC01.lab.local'; Out = 'vc01.lab.local'; HostName = 'vc01.lab.local'; Port = 443 }
        @{ In = 'https://vc01.lab.local:8443'; Out = 'vc01.lab.local:8443'; HostName = 'vc01.lab.local'; Port = 8443 }
        @{ In = 'https://vc01.lab.local/'; Out = 'vc01.lab.local'; HostName = 'vc01.lab.local'; Port = 443 }
        @{ In = 'https://vc01.lab.local/ui/?x=1'; Out = 'vc01.lab.local'; HostName = 'vc01.lab.local'; Port = 443 }
        @{ In = 'http://vc01.lab.local'; Out = 'vc01.lab.local'; HostName = 'vc01.lab.local'; Port = 443 }
        @{ In = 'https://[fd00::1]:8443/'; Out = '[fd00::1]:8443'; HostName = 'fd00::1'; Port = 8443 }
    ) {
        $t = (Get-VsatCliTargets -Servers @($In) -NsxServers @($In) -Credential $script:Cred -NsxCred $script:Cred).targets
        @($t | ForEach-Object { $_.address }) | Should -Be @($Out, $Out)
        $hp = Split-VsatAddress $t[0].address
        $hp.host | Should -Be $HostName
        $hp.port | Should -Be $Port
        { [UriBuilder]::new('https', $hp.host, $hp.port).Uri } | Should -Not -Throw
    }
    It 'rejects an address with no host' {
        { ConvertTo-VsatEndpointAddress 'https://' } | Should -Throw '*Expected host*'
    }
    It 'splits a comma list that pwsh -File passes as one string' {
        $t = (Get-VsatCliTargets -Servers @('https://vc01.lab.local, vc02.lab.local:8443,') -Credential $script:Cred).targets
        @($t | ForEach-Object { $_.address }) | Should -Be @('vc01.lab.local', 'vc02.lab.local:8443')
    }
    It 'builds one target when the same host is given in two forms' {
        $t = (Get-VsatCliTargets -Servers @('https://VC01.lab.local/', 'vc01.lab.local') -Credential $script:Cred).targets
        @($t).Count | Should -Be 1
    }
    It 'matches a pin whether the pin or the server carries the scheme' {
        $hex = 'ab' * 32
        Register-VsatPins @("https://vc02.lab.local=$hex", "vc03.lab.local:8443=$hex")
        $a2 = ConvertTo-VsatEndpointAddress 'vc02.lab.local'
        $a3 = ConvertTo-VsatEndpointAddress 'https://VC03.lab.local:8443/'
        $script:VsatPins[$a2.ToLowerInvariant()] | Should -Be $hex
        $script:VsatPins[$a3.ToLowerInvariant()] | Should -Be $hex
    }
}

Describe 'Windows PowerShell 5.1: TLS 1.2 for NSX/vCenter connections' {
    It 'Initialize-VsatTls adds TLS 1.2 on Windows PowerShell (Desktop) only, without removing protocols or disabling validation' {
        $src = [IO.File]::ReadAllText((Join-Path $script:RepoRoot 'src/30-Transport.ps1'))
        $fn = [regex]::Match($src, '(?s)function Initialize-VsatTls \{.*?\n\}').Value
        $fn | Should -Match 'PSEdition -eq ''Desktop''\) \{ \[Net\.ServicePointManager\]::SecurityProtocol = \[Net\.ServicePointManager\]::SecurityProtocol -bor \[Net\.SecurityProtocolType\]::Tls12 \}'
        # No source file assigns the process-wide callback; reading it (the 5.1 check after PowerCLI) is fine.
        foreach ($f in Get-ChildItem (Join-Path $script:RepoRoot 'src') -Filter '*.ps1') {
            [IO.File]::ReadAllText($f.FullName) | Should -Not -Match 'ServerCertificateValidationCallback\s*=(?!=)|set_ServerCertificateValidationCallback\s*\(' -Because $f.Name
        }
    }
    It 'the certificate probe (-Doctor, pin check) pins TLS 1.2 only on Windows PowerShell (Desktop) and never names Tls13' {
        $src = [IO.File]::ReadAllText((Join-Path $script:RepoRoot 'src/30-Transport.ps1'))
        $src | Should -Match 'if \(tls12\) ssl\.AuthenticateAsClient\(host, null, SslProtocols\.Tls12, false\); else ssl\.AuthenticateAsClient\(host\);'
        $src | Should -Match '\$script:VsatTlsType::Probe\(\$a\.host, \$Port, 8000, \(\$PSVersionTable\.PSEdition -eq ''Desktop''\)\)'
        $src | Should -Not -Match 'Tls13'
    }
    It 'names the .NET Framework 4.7.1 requirement when the pinning callback does not compile' {
        # Fresh child process: the VsatTls type is not loaded there yet. The Add-Type function shadows the cmdlet.
        $code = ". '$($script:VsatScript)' -LibraryMode; `$script:VsatQuiet = `$true; function Add-Type { throw 'error CS1061: ''HttpClientHandler'' does not contain a definition for ''ServerCertificateCustomValidationCallback''' }; " +
            '"ok=$(Initialize-VsatTls)"; $script:VsatLog | ForEach-Object { $_.message }'
        # -EncodedCommand: Windows PowerShell 5.1 strips embedded double quotes from native arguments.
        $out = (& $script:Shell -NoProfile -EncodedCommand ([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code)))) -join "`n"
        $out | Should -Match 'ok=False'
        $out | Should -Match 'Certificate pinning needs \.NET Framework 4\.7\.1 or later on Windows PowerShell 5\.1 \(this machine has .+\)\. Install it, or use PowerShell 7\.4\+\.'
        $out | Should -Match 'OS trust store is still enforced'
    }
    It 'vCenter (PowerCLI) runs Initialize-VsatTls before Connect-VIServer, with or without a pin' {
        $src = [IO.File]::ReadAllText((Join-Path $script:RepoRoot 'src/40-CollectVSphere.ps1'))
        $src | Should -Match '\[void\]\(Initialize-VsatTls\)[^\n]*\n\s*\$conn = Connect-VIServer'
    }
}

Describe 'Stale TLS helper from an older VSAT' {
    It 'probes with the 3.1 helper when a 2.7-shaped VsatTls is already loaded' {
        $old = 'public static class VsatTls { public static string[] Probe(string host, int port, int timeoutMs) { return new string[] { "old" }; } }'
        $code = "Add-Type -TypeDefinition '$old'; . '$($script:VsatScript)' -LibraryMode; `$script:VsatQuiet = `$true; " +
            'try { [void](Get-VsatCertificateInfo -HostName "127.0.0.1:1"); "probe=ok" } catch { "probe=" + $_.Exception.Message }; "type=" + $script:VsatTlsType.Name'
        $out = (& $script:Shell -NoProfile -EncodedCommand ([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code)))) -join "`n"
        $out | Should -Not -Match 'Cannot find an overload'
        $out | Should -Match 'type=VsatTls_[0-9a-f]{12}'
    }
    It 'logs the operator-approved pin when an NSX session uses one' {
        $saved = $script:VsatPins
        try {
            $script:VsatPins = @{ 'nsx01.test' = ('ab' * 32) }
            if (Initialize-VsatTls) {
                $s = New-VsatRestSession -Address 'nsx01.test' -Kind nsx
                ($script:VsatLog | Select-Object -Last 1).message | Should -Be 'Using operator-approved TLS certificate pin for nsx01.test (this session only).'
                $s.client.Dispose()
            }
        }
        finally { $script:VsatPins = $saved }
    }
}
Describe 'Doctor endpoint message keeps the given port' {
    It 'prints host:port once' {
        Mock Get-VsatCertificateInfo { throw 'boom' }
        $c = @(Invoke-VsatDoctor -Endpoints @('nsx01.test:8443')) | Where-Object { $_.name -eq 'Endpoint nsx01.test:8443' }
        $c.detail | Should -Be 'Cannot reach nsx01.test:8443 - boom'
    }
    It 'names the SANs the certificate carries on a name mismatch' {
        Mock Get-VsatCertificateInfo { [ordered]@{ sha256 = ('ab' * 32); subject = 'CN=other'; issuer = 'CN=ca'; notAfter = 'x'; policyErrors = 'RemoteCertificateNameMismatch'; trusted = $false; sansRaw = 'DNS Name=other.test' } }
        $c = @(Invoke-VsatDoctor -Endpoints @('nsx01.test')) | Where-Object { $_.name -eq 'Endpoint nsx01.test' }
        $c.detail | Should -Match 'It names: DNS:other\.test\.$'
    }
}
