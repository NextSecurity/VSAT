BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
}

Describe 'Failure detail in the log' {
    BeforeEach { Reset-VsatProblems; $script:VsatLog.Clear() }
    It 'writes a marker and a detail block with the inner exception chain and given facts' {
        $inner = [System.Security.Authentication.AuthenticationException]::new('The remote certificate is invalid according to the validation procedure: RemoteCertificateNameMismatch')
        $ex = [System.Exception]::new('Connection to nsx01.test failed: x', $inner); $ex.Data['vsat.operation'] = 'POST /api/session/create'
        $facts = @{ sha256 = ('ab' * 32); subject = 'CN=other.test'; issuer = 'CN=other.test'; notAfter = '2030-01-01T00:00:00Z'; policyErrors = 'RemoteCertificateNameMismatch'; sansRaw = 'DNS Name=other.test' }
        try { throw $ex } catch { Write-VsatLog -Level error -Source session -Message 'Cannot connect' -ErrorRecord $_ -Target 'nsx01.test' -TargetType nsx -Phase connect -ElapsedMs 17 -Facts $facts }
        $e = $script:VsatLog[-1]
        $e.marker | Should -Be 'VSAT-ERR-0001'
        $e.detail | Should -Match 'inner: System\.Security\.Authentication\.AuthenticationException'
        $e.detail | Should -Match 'operation: POST /api/session/create'
        $e.detail | Should -Match 'sans=DNS:other\.test'
        $e.detail | Should -Match 'target: nsx nsx01\.test'
        $e.detail | Should -Match 'elapsed: 17 ms'
        $e.detail | Should -Match 'errorId: System\.Exception'
        $e.detail | Should -Match 'expired: no'
        $ex.Data['vsat.logged'] | Should -BeTrue
        $p = $script:VsatProblems[0]
        $p.facts.sha256 | Should -Be ('ab' * 32)
        $p.marker | Should -Be 'VSAT-ERR-0001'
        $p.target | Should -Be 'nsx01.test'
        $p.status | Should -Be 'error'
        $p.text | Should -Match 'RemoteCertificateNameMismatch'
    }
    It 'falls back to a plain entry when detail building throws' {
        Mock Get-VsatErrorDetail { throw 'detail broke' }
        { try { throw 'boom' } catch { Write-VsatLog -Level error -Message 'x' -ErrorRecord $_ } } | Should -Not -Throw
        $script:VsatLog[-1].message | Should -Be 'x (detail unavailable: System.Management.Automation.RuntimeException: detail broke)'
        $script:VsatLog[-1].Contains('marker') | Should -BeFalse
        Should -Invoke Get-VsatErrorDetail -Times 1 -Exactly
    }
    It 'adds no problem for a plain error line' {
        Write-VsatLog -Level error -Message 'plain'
        $script:VsatProblems.Count | Should -Be 0
        $script:VsatLog[-1].Contains('detail') | Should -BeFalse
    }
    It 'keeps the problem id passed in and the denied status' {
        try { throw 'HTTP 403 forbidden' } catch { Write-VsatLog -Level warn -Message 'x' -ErrorRecord $_ -ProblemId 'tls-helper' }
        $script:VsatProblems[0].id | Should -Be 'tls-helper'
        $script:VsatProblems[0].status | Should -Be 'denied'
    }
    It 'masks a registered password inside an inner exception message' {
        Register-VsatSecret 'S3cret!pass'
        try { throw [System.Exception]::new('outer', [System.Exception]::new('login with S3cret!pass failed')) } catch { Write-VsatLog -Level error -Message 'x' -ErrorRecord $_ }
        (Format-VsatLogEntry $script:VsatLog[-1]) | Should -Not -Match 'S3cret!pass'
        $script:VsatProblems[0].text | Should -Not -Match 'S3cret!pass'
    }
    It 'masks tokens, cookies and Authorization values in exception text' {
        $msg = 'request failed: Authorization: Basic dXNlcjpwYXNz; Cookie: JSESSIONID=abc123def; x-xsrf-token: tok98765; vmware-api-session-id: 0f1e2d3c; Bearer eyJhbGciOi.x.y'
        try { throw [System.Exception]::new('outer', [System.Exception]::new($msg)) } catch { Write-VsatLog -Level error -Message 'x' -ErrorRecord $_ }
        $t = Format-VsatLogEntry $script:VsatLog[-1]
        $t | Should -Not -Match 'dXNlcjpwYXNz|abc123def|tok98765|0f1e2d3c|eyJhbGciOi'
        $script:VsatProblems[0].text | Should -Not -Match 'dXNlcjpwYXNz|abc123def|tok98765|0f1e2d3c|eyJhbGciOi'
    }
    It 'replaces account names and never writes the invocation line or folder paths' {
        Register-VsatAccountName 'svc-audit@corp.test'
        try { $p = ConvertTo-SecureString 'Typed!Pw1' -AsPlainText -Force; throw 'login svc-audit@corp.test failed' } catch { Write-VsatLog -Level error -Message 'x' -ErrorRecord $_ }
        $t = Format-VsatLogEntry $script:VsatLog[-1]
        $t | Should -Not -Match 'Typed!Pw1|svc-audit@corp\.test'
        $t | Should -Match '<account>'
        $t | Should -Not -Match ([regex]::Escape((Split-Path -Parent $PSCommandPath)))
        $t | Should -Match 'Logging\.Tests\.ps1: line \d+'
    }
    It 'masks DOMAIN\user names, their user part and user folder paths in exception text' {
        Register-VsatAccountName 'CORP\jdoe-adm'
        try { throw 'jdoe-adm@corp.test denied; cannot read C:\Users\jdoe\vsat\scope.json or /home/jdoe/x or /Users/jdoe/y' } catch { Write-VsatLog -Level error -Message "Cannot connect: $($_.Exception.Message)" -ErrorRecord $_ }
        $t = Format-VsatLogEntry $script:VsatLog[-1]
        $t | Should -Not -Match 'jdoe'
        $script:VsatProblems[0].text | Should -Not -Match 'jdoe'
    }
    It 'stops adding detail after 50 blocks' {
        1..51 | ForEach-Object { try { throw "e$_" } catch { Write-VsatLog -Level error -Message "m$_" -ErrorRecord $_ } }
        $script:VsatLog[-1].detail | Should -Match 'detail limit reached'
        $script:VsatLog[-2].detail.Length | Should -BeLessOrEqual 8000
        $script:VsatLog[-1].marker | Should -Be 'VSAT-ERR-0051'
    }
    It 'keeps detail out of evidence and results log copies and the progress feed' {
        try { throw 'boom' } catch { Write-VsatLog -Level error -Message 'x' -ErrorRecord $_ }
        @(@(Get-VsatLogCopy)[-1].Keys | Sort-Object) | Should -Be @('level', 'message', 'source', 't')
        # Callers wrap it in @(): each item must be one entry, not the whole list (evidence.json collection.log).
        $copy = @(Get-VsatLogCopy)
        $copy.Count | Should -Be $script:VsatLog.Count
        $copy[0] -is [System.Collections.IDictionary] | Should -BeTrue
        @($script:VsatProgress.log[-1].Keys) | Should -Not -Contain 'detail'
    }
    It 'renders detail into collection.log text' {
        try { throw 'boom' } catch { Write-VsatLog -Level error -Message 'x' -ErrorRecord $_ }
        Get-VsatLogText | Should -Match '(?m)^\S+ \[error\] vsat: x \[VSAT-ERR-0001\]\r?\n    time: '
    }
    It 'appends the formatted entry to the live log file' {
        $f = Join-Path ([IO.Path]::GetTempPath()) ('vsat-log-' + [guid]::NewGuid().ToString('N') + '.log')
        $script:VsatLogFile = $f
        try { try { throw 'boom' } catch { Write-VsatLog -Level error -Message 'x' -ErrorRecord $_ } }
        finally { $script:VsatLogFile = $null }
        $t = Get-Content -Raw $f; Remove-Item $f
        $t | Should -Match '\[VSAT-ERR-0001\]\r?\n    time: '
    }
}

Describe 'Problems added directly' {
    BeforeEach { Reset-VsatProblems }
    It 'adds a redacted problem with the given fields' {
        Register-VsatAccountName 'opsuser@corp.test'
        Add-VsatProblem -Phase output -Id output-folder -Message 'Access denied for opsuser@corp.test, password=hunter22' -Target 'C:\out'
        $p = $script:VsatProblems[0]
        $p.phase | Should -Be 'output'; $p.id | Should -Be 'output-folder'; $p.target | Should -Be 'C:\out'
        $p.message | Should -Not -Match 'opsuser|hunter22'
    }
}

Describe 'SAN parsing' {
    It 'parses <raw>' -TestCases @(
        @{ raw = 'DNS Name=nsx-mgr01.corp.test, IP Address=10.20.0.15'; text = 'DNS:nsx-mgr01.corp.test, IP:10.20.0.15'; parsed = $true }   # Windows
        @{ raw = 'DNS:nsx-mgr01.corp.test, IP Address:10.20.0.15'; text = 'DNS:nsx-mgr01.corp.test, IP:10.20.0.15'; parsed = $true }       # OpenSSL (Linux, macOS)
        @{ raw = '?? unreadable ??'; text = '?? unreadable ??'; parsed = $false }
    ) { $r = ConvertTo-VsatSanList -Raw $raw; $r.text | Should -Be $text; $r.parsed | Should -Be $parsed }
    It 'lists DNS names' { @((ConvertTo-VsatSanList -Raw 'DNS Name=a.test, DNS Name=b.test, IP Address=10.0.0.1').dns) | Should -Be @('a.test', 'b.test') }
}

Describe 'Environment header' {
    It 'lists allowlisted parameters, supplied credentials by kind, and no user name' {
        $cred = [pscredential]::new('svc-audit@corp.test', (ConvertTo-SecureString 'Pw!12345' -AsPlainText -Force))
        $script:VsatLog.Clear()
        Write-VsatEnvironmentHeader -A @{ Server = @('vc01.test'); Credential = $cred; NsxCredential = $cred; Cli = $true; Port = 0; Profile = 'standard'; KvmUser = 'jdoe' }
        $t = Format-VsatLogEntry $script:VsatLog[-1]
        $t | Should -Match 'parameters: -Server vc01\.test -Profile standard -Cli'
        $t | Should -Match 'credentials supplied: vCenter, NSX'
        $t | Should -Not -Match 'svc-audit|Pw!12345|jdoe'
        $t | Should -Match 'powershell: \S+'
        $t | Should -Match 'launcher: '
        $script:VsatLog[-1].level | Should -Be 'debug'
    }
    It 'masks user folder paths and account names in parameter values' {
        $saved = $script:VsatSafeParams
        $script:VsatSafeParams = @($saved) + 'OutputPath'
        Register-VsatAccountName 'CORP\opsadmin'
        # Whole tokens only: a host name that contains the user part (opsadmin-vc.test) is a target and stays.
        try { $script:VsatLog.Clear(); Write-VsatEnvironmentHeader -A @{ OutputPath = 'C:\Users\jdoe\out'; ScopeFile = '\\fs01\audit\CORP\opsadmin\scope.json'; Server = @('opsadmin-vc.test'); Cli = [switch]$true }; $t = Format-VsatLogEntry $script:VsatLog[-1] }
        finally { $script:VsatSafeParams = $saved }
        $t | Should -Not -Match 'jdoe|CORP\\opsadmin'
        $t | Should -Match '-Server opsadmin-vc\.test'
        $t | Should -Match '-OutputPath C:\\Users\\<user>\\out'
        $t | Should -Match ' -Cli'
    }
    It 'reports proxy variables as present or not, never their value' {
        $env:HTTPS_PROXY = 'http://u:p@proxy.test:8080'
        try { $script:VsatLog.Clear(); Write-VsatEnvironmentHeader -A @{}; $t = Format-VsatLogEntry $script:VsatLog[-1] }
        finally { Remove-Item Env:\HTTPS_PROXY }
        $t | Should -Match 'proxy env vars present: yes'
        $t | Should -Not -Match 'proxy\.test|u:p@'
    }
}
