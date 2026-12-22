BeforeAll { . (Join-Path $PSScriptRoot 'TestHelpers.ps1') }

Describe 'Mandatory NSX coverage states' {
    It 'NSX discovered and accessible => ASSESSED' {
        $r = Get-TestResults
        ($r.coverage.domains | Where-Object { $_.id -eq 'nsx' }).state | Should -Be 'ASSESSED'
    }
    It 'NSX detected but no access => INCOMPLETE: NSX NOT ASSESSED, other results preserved, exit 2' {
        $ev = Get-TestEvidence; Remove-TestNsx $ev
        $r = Get-TestResults $ev
        $d = $r.coverage.domains | Where-Object { $_.id -eq 'nsx' }
        $d.state | Should -Be 'INCOMPLETE'
        $r.status.label | Should -Be 'INCOMPLETE: NSX NOT ASSESSED'
        $r.status.exitCode | Should -Be 2
        @($d.missing -join ' ') | Should -Match 'nsx01.example.local'
        @($r.findings | Where-Object { $_.domain -eq 'esxi' -and $_.result -eq 'FAIL' }).Count | Should -BeGreaterThan 0
    }
    It 'NSX state cannot be determined => UNKNOWN and no clean completion' {
        $ev = Get-TestEvidence; Remove-TestNsx $ev
        (Get-TestAsset $ev 'vc01.example.local' 'vcenter').facts.extensions = [ordered]@{ status = 'denied'; value = $null }
        foreach ($p in @($ev.assets | Where-Object { $_.type -eq 'dvportgroup' })) { $p.props.segmentId = $null; $p.props.backingType = 'standard'; $p.props.logicalSwitchUuid = $null }
        $r = Get-TestResults $ev
        ($r.coverage.domains | Where-Object { $_.id -eq 'nsx' }).state | Should -Be 'UNKNOWN'
        $r.status.overall | Should -Be 'incomplete'
    }
    It 'operator declares absent without sufficient evidence => REVIEW' {
        $ev = Get-TestEvidence; Remove-TestNsx $ev
        $ev.scope.nsxDeclaredAbsent = $true
        (Get-TestAsset $ev 'vc01.example.local' 'vcenter').facts.extensions = [ordered]@{ status = 'denied'; value = $null }
        foreach ($p in @($ev.assets | Where-Object { $_.type -eq 'dvportgroup' })) { $p.props.segmentId = $null; $p.props.backingType = 'standard'; $p.props.logicalSwitchUuid = $null }
        $r = Get-TestResults $ev
        ($r.coverage.domains | Where-Object { $_.id -eq 'nsx' }).state | Should -Be 'REVIEW'
        $r.status.exitCode | Should -Be 2
    }
    It 'operator declares absent but discovery finds NSX => INCOMPLETE (declaration conflicts)' {
        $ev = Get-TestEvidence; Remove-TestNsx $ev
        $ev.scope.nsxDeclaredAbsent = $true
        ($r = Get-TestResults $ev) | Out-Null
        ($r.coverage.domains | Where-Object { $_.id -eq 'nsx' }).state | Should -Be 'INCOMPLETE'
    }
    It 'NSX confirmed absent => NOT APPLICABLE: NSX NOT DEPLOYED with evidence (not a pass)' {
        $ev = Get-TestEvidence; Remove-TestNsx $ev
        $vc = Get-TestAsset $ev 'vc01.example.local' 'vcenter'
        $vc.facts.extensions.value = @($vc.facts.extensions.value | Where-Object { $_.key -notlike 'com.vmware.nsx*' })
        foreach ($p in @($ev.assets | Where-Object { $_.type -eq 'dvportgroup' })) { $p.props.segmentId = $null; $p.props.backingType = 'standard'; $p.props.logicalSwitchUuid = $null }
        $r = Get-TestResults $ev
        $d = $r.coverage.domains | Where-Object { $_.id -eq 'nsx' }
        $d.state | Should -Be 'NOT_APPLICABLE'
        $d.label | Should -Be 'NOT APPLICABLE: NSX NOT DEPLOYED'
        @($d.evidence).Count | Should -BeGreaterThan 0
        @($r.findings | Where-Object { $_.domain -eq 'nsx' -and $_.result -eq 'PASS' }) | Should -BeNullOrEmpty
    }
    It 'partially authorized NSX => PARTIAL with affected scope listed' {
        $ev = Get-TestEvidence
        ($ev.collection.collectors | Where-Object { $_.name -eq 'nsx.groups' }).status = 'denied'
        foreach ($g in @($ev.assets | Where-Object { $_.type -eq 'nsx-group' })) { $g.facts.members = [ordered]@{ status = 'denied'; value = $null } }
        $r = Get-TestResults $ev
        $d = $r.coverage.domains | Where-Object { $_.id -eq 'nsx' }
        $d.state | Should -Be 'PARTIAL'
        ($d.missing -join ' ') | Should -Match 'nsx.groups'
        (Get-TestFinding $r 'NSX-DFW-EMPTY-GROUP' 'decom-app-access').result | Should -Be 'UNKNOWN'
    }
    It 'NSX endpoint failed to connect => INCOMPLETE' {
        $ev = Get-TestEvidence
        ($ev.scope.endpoints | Where-Object { $_.type -eq 'nsx' }).status = 'failed'
        ($r = Get-TestResults $ev) | Out-Null
        ($r.coverage.domains | Where-Object { $_.id -eq 'nsx' }).state | Should -Be 'INCOMPLETE'
    }
    It 'undisclosed NSX manager registered in vCenter => PARTIAL' {
        $ev = Get-TestEvidence
        $vc = Get-TestAsset $ev 'vc01.example.local' 'vcenter'
        $vc.facts.extensions.value[0].urls = @('https://nsx01.example.local/', 'https://nsx-dr.example.local/')
        ($r = Get-TestResults $ev) | Out-Null
        $d = $r.coverage.domains | Where-Object { $_.id -eq 'nsx' }
        $d.state | Should -Be 'PARTIAL'; ($d.missing -join ' ') | Should -Match 'nsx-dr.example.local'
    }
}

Describe 'NSX policy analysis' {
    BeforeAll { $script:R = Get-TestResults }
    It 'flags the default layer-3 ALLOW rule' { (Get-TestFinding $script:R 'NSX-DFW-DEFAULT').result | Should -Be 'FAIL' }
    It 'flags any-any-any allows only' {
        (Get-TestFinding $script:R 'NSX-DFW-ANYANY' 'temp-any-any').result | Should -Be 'FAIL'
        (Get-TestFinding $script:R 'NSX-DFW-ANYANY' 'web-https').result | Should -Be 'PASS'
    }
    It 'detects rules shadowed by earlier rules in category order (conflicting action)' {
        $f = Get-TestFinding $script:R 'NSX-DFW-SHADOW' 'jump-ssh-to-db'
        $f.result | Should -Be 'FAIL'; $f.confidence | Should -Be 'inferred'; $f.observed | Should -Match 'deny-dmz-to-data'
    }
    It 'flags rules referencing groups without effective members' { (Get-TestFinding $script:R 'NSX-DFW-EMPTY-GROUP' 'decom-app-access').result | Should -Be 'FAIL' }
    It 'flags exclusion list members' { (Get-TestFinding $script:R 'NSX-DFW-EXCLUDE').result | Should -Be 'FAIL' }
    It 'flags NAT firewall bypass' { (Get-TestFinding $script:R 'NSX-NAT-BYPASS' 't1-dmz').result | Should -Be 'FAIL' }
    It 'respects applied-to scope when modeling paths and honours earlier DROP rules' {
        $p = @($script:R.analysis.attackPaths | Where-Object { ($script:R.assets | Where-Object id -eq $_.source).name -eq 'jump01' -and ($script:R.assets | Where-Object id -eq $_.target).name -eq 'db01' })
        $p.Count | Should -Be 1
        $p[0].decision | Should -Be 'deny'
        $p[0].confidence | Should -Be 'configuration-inferred'
    }
    It 'ranks chokepoint rules that enable the most paths' {
        $script:R.analysis.chokepoints[0].name | Should -Be 'temp-any-any'
    }
    It 'never merges separate NSX managers (stable namespaced ids)' {
        $ids = @($script:R.assets | Where-Object { $_.type -like 'nsx-*' } | ForEach-Object { $_.id })
        @($ids | Where-Object { $_ -notlike 'ep-nsx01:*' }) | Should -BeNullOrEmpty
    }
    It 'marks group membership unknown => path decision unknown, not allow/deny' {
        $ev = Get-TestEvidence
        foreach ($g in @($ev.assets | Where-Object { $_.type -eq 'nsx-group' })) { $g.facts.members = [ordered]@{ status = 'error'; value = $null } }
        $r = Get-TestResults $ev
        @($r.analysis.attackPaths | Where-Object { $_.decision -eq 'deny' }) | Should -BeNullOrEmpty
    }
}

Describe 'NSX compute-manager collection' {
    It 'computeManagers collected with username but no credential material' {
        Mock Invoke-VsatRest {
            if ($Path -like '/api/v1/fabric/compute-managers*') {
                return [ordered]@{ result_count = 1; results = @([ordered]@{
                            id = 'cm-1'; display_name = 'vc01'; server = 'vc01.example.local'; origin_type = 'vCenter'; origin_id = '7153b5e7-edfb-e742-95ae-c6f5f3fdfa71'
                            credential = [ordered]@{ credential_type = 'UsernamePasswordLoginCredential'; username = 'svc-nsx@vsphere.local'; password = 'S3cret!'; thumbprint = 'AA:BB:CC' }
                        }) }
            }
            if ($Path -like '*page_size*') { return [ordered]@{ result_count = 0; results = @() } }
            return $null
        }
        $ev = New-VsatEvidence -Mode fixture
        $ep = Add-VsatEndpoint -Evidence $ev -Type nsx -Address 'nsx01.example.local'
        Invoke-VsatNsxCollection -Evidence $ev -Endpoint $ep -Session @{ headers = @{} }
        $asset = @($ev.assets | Where-Object type -eq 'nsx-manager')[0]
        $asset.facts.computeManagers.status | Should -Be 'ok'
        $cm = @($asset.facts.computeManagers.value)[0]
        $cm.server | Should -Be 'vc01.example.local'
        $cm.username | Should -Be 'svc-nsx@vsphere.local'
        $cm.origin_id | Should -Be '7153b5e7-edfb-e742-95ae-c6f5f3fdfa71'
        ConvertTo-VsatJson $asset.facts.computeManagers | Should -Not -Match 'password|thumbprint|S3cret|AA:BB'
        @($ev.relationships | Where-Object { $_.type -eq 'manages' -and $_.target -eq 'vcenter:vc01.example.local' }).Count | Should -Be 1
    }
}

Describe 'NSX user name formats' {
    BeforeEach {
        $script:VsatLog.Clear()
        Mock New-VsatRestSession { @{ address = $Address; kind = 'nsx'; headers = @{} } }
        Mock Close-VsatRestSession { }
        $script:cred = { param($u) [pscredential]::new($u, (ConvertTo-SecureString 'S3cret!pw' -AsPlainText -Force)) }
        $script:deny = 'HTTP 403 Forbidden on /api/session/create: x'
    }
    It 'converts NETBIOS\user only on an exact USERDOMAIN match' {
        $r = ConvertTo-VsatNsxUserName -UserName 'CORP\jdoe' -UserDomain 'corp' -UserDnsDomain 'CORP.EXAMPLE.COM'
        $r.name | Should -Be 'jdoe@corp.example.com'
        $r.converted | Should -BeTrue
    }
    It 'does not guess without USERDNSDOMAIN' {
        $r = ConvertTo-VsatNsxUserName -UserName 'CORP\jdoe' -UserDomain 'CORP' -UserDnsDomain ''
        $r.name | Should -Be 'CORP\jdoe'
        $r.converted | Should -BeFalse
    }
    It 'does not convert another NETBIOS domain' {
        $r = ConvertTo-VsatNsxUserName -UserName 'OTHER\jdoe' -UserDomain 'CORP' -UserDnsDomain 'corp.example.com'
        $r.name | Should -Be 'OTHER\jdoe'
        $r.converted | Should -BeFalse
    }
    It 'leaves user@domain and bare names alone' {
        foreach ($n in 'jdoe@corp.example.com', 'audit') {
            $r = ConvertTo-VsatNsxUserName -UserName $n -UserDomain 'CORP' -UserDnsDomain 'corp.example.com'
            $r.name | Should -Be $n
            $r.converted | Should -BeFalse
        }
    }
    It 'logs the conversion without names or the password' {
        # Windows PowerShell 5.1 does not load System.Net.Http until the transport first runs.
        Add-Type -AssemblyName System.Net.Http
        Mock ConvertTo-VsatNsxUserName { @{ name = 'jdoe@corp.example.com'; converted = $true } }
        Mock Invoke-VsatRest {
            $script:sentBody = $Body
            $m = [System.Net.Http.HttpResponseMessage]::new()
            [void]$m.Headers.TryAddWithoutValidation('X-XSRF-TOKEN', 'tok-123456')
            @{ status = 200; headers = $m.Headers; body = '' }
        }
        Connect-VsatNsx -Address 'nsx01.example.local' -Credential (& $script:cred 'CORP\jdoe') | Out-Null
        $script:sentBody | Should -Match 'j_username=jdoe%40corp\.example\.com&'
        @($script:VsatLog | Where-Object { $_.message -match 'converted DOMAIN\\user to user@domain' }).Count | Should -Be 1
        foreach ($e in $script:VsatLog) { $e.message | Should -Not -Match 'jdoe|corp\.example\.com|S3cret!pw' }
    }
    It 'a 403 on session create names the format, without the account name' {
        Mock Invoke-VsatRest { throw $script:deny }
        { Connect-VsatNsx -Address 'nsx01.example.local' -Credential (& $script:cred 'CORP\jdoe') } | Should -Throw 'NSX rejected the login. Check the password and the user name format*user@domain*'
        { Connect-VsatNsx -Address 'nsx01.example.local' -Credential (& $script:cred 'jdoe@corp.example.com') } | Should -Throw 'NSX rejected the login.*'
    }
    It 'a 403 leaves no account name in the log or the endpoint errors' {
        Mock Invoke-VsatRest { throw $script:deny }
        $ev = New-VsatEvidence -Mode live
        $ep = Connect-VsatTarget -Evidence $ev -Target @{ type = 'nsx'; address = 'nsx01.example.local'; credential = (& $script:cred 'ACME\pat.lee') }
        $ep.status | Should -Be 'failed'
        $ep.errors[0] | Should -BeLike 'NSX rejected the login*'
        foreach ($t in @($ep.errors) + @($script:VsatLog | ForEach-Object { $_.message })) { $t | Should -Not -Match 'ACME|pat\.lee|S3cret' }
    }
    It 'makes exactly one login attempt' {
        Mock ConvertTo-VsatNsxUserName { @{ name = 'jdoe@corp.example.com'; converted = $true } }
        Mock Invoke-VsatRest { throw $script:deny }
        { Connect-VsatNsx -Address 'nsx01.example.local' -Credential (& $script:cred 'CORP\jdoe') } | Should -Throw
        Should -Invoke Invoke-VsatRest -Times 1 -Exactly -ParameterFilter { $Path -eq '/api/session/create' }
    }
    It 'other errors pass through unchanged' {
        Mock Invoke-VsatRest { throw 'HTTP 500 Internal Server Error on /api/session/create: y' }
        { Connect-VsatNsx -Address 'nsx01.example.local' -Credential (& $script:cred 'audit') } | Should -Throw 'HTTP 500*'
    }
    It 'the browser endpoint entry keeps the NSX message as its error' {
        $m = "NSX rejected the login. Check the password and the user name format: certificate timeout 401"
        $script:nsxMsg = $m
        Mock Connect-VsatTarget { @{ status = 'failed'; errors = @($script:nsxMsg) } }
        $state = @{ mode = 'live'; endpoints = [System.Collections.ArrayList]::new() }
        Invoke-VsatUiAddEndpoint -State $state -Targets ([ordered]@{}) -Cmd @{ endpointType = 'nsx'; address = 'nsx01.example.local'; credential = (& $script:cred 'audit') }
        $state.endpoints[0].error | Should -Be $m
    }
}

Describe 'NSX without a certificate check' {
    BeforeEach { $script:VsatLog.Clear(); Reset-VsatProblems; $script:VsatPins = @{} }
    AfterEach { $script:VsatPins = @{} }
    It 'refuses skip when the TLS helper is unavailable' {
        Mock Initialize-VsatTls { $false }
        try { New-VsatRestSession -Address 'nsx01.test' -SkipCertificateCheck; $e = $null } catch { $e = $_.Exception.Message }
        $e | Should -Match 'the TLS helper is unavailable'
        Add-VsatProblem -Phase connect -Message $e -Target 'nsx01.test' -TargetType nsx
        (Get-VsatDiagnosis -Problems @($script:VsatProblems) -A @{ NsxServer = @('nsx01.test'); Cli = $true })[0].id | Should -Be 'tls-helper'
    }
    It 'keeps the fingerprint when the login fails' {
        Mock New-VsatRestSession { @{ address = $Address; kind = 'nsx'; headers = @{}; seen = @('ab' * 32) } }
        Mock Close-VsatRestSession { }
        Mock Invoke-VsatRest { throw 'HTTP 403 Forbidden on /api/session/create: x' }
        $rec = @{}
        $c = [pscredential]::new('audit', (ConvertTo-SecureString 'S3cret!pw' -AsPlainText -Force))
        { Connect-VsatNsx -Address 'nsx01.test' -Credential $c -SkipCertificateCheck -CertRecord $rec } | Should -Throw
        $rec.sha256 | Should -Be ('ab' * 32)
        $rec.ContainsKey('check') | Should -BeFalse
        Should -Invoke New-VsatRestSession -Exactly 1 -ParameterFilter { $SkipCertificateCheck }
    }
}
