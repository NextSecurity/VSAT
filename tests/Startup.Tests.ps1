BeforeAll { . (Join-Path $PSScriptRoot 'TestHelpers.ps1') }

Describe 'Startup failures' {
    BeforeEach {
        Reset-VsatProblems; $script:VsatAccountNames.Clear(); $script:VsatLog.Clear()
        $script:Lines = [System.Collections.Generic.List[string]]::new()
        Mock Write-Host { $script:Lines.Add("$Object") }
    }

    It 'bad scope file: fatal line, then the scope-file diagnosis, files written, exit 3' {
        $out = Join-Path $TestDrive 'o1'
        $text = (& $script:Shell -NoProfile -File $script:VsatScript -Demo -Cli -NoBrowser -ScopeFile (Join-Path $TestDrive 'missing.json') -OutputPath $out *>&1) -join "`n"
        $LASTEXITCODE | Should -Be 3
        $text.IndexOf('VSAT fatal error') | Should -BeGreaterOrEqual 0
        $text.IndexOf('VSAT fatal error') | Should -BeLessThan $text.IndexOf('WHAT FAILED AND WHAT TO RUN NEXT')
        ([regex]::Matches($text, 'VSAT fatal error')).Count | Should -Be 1
        $text | Should -Match 'VSAT cannot use the scope file'
        $text | Should -Match 'Test-Path -LiteralPath'
        Join-Path $out 'collection.log' | Should -Exist
        Join-Path $out 'troubleshooting.txt' | Should -Exist
        (Get-Content -Raw (Join-Path $out 'collection.log')) | Should -Match 'VSAT-ERR-0001'
        (Get-Content -Raw (Join-Path $out 'troubleshooting.txt')) | Should -Match 'Details: collection\.log, search for VSAT-ERR-0001'
    }

    It 'falls back to the temp folder when the output folder cannot be created' {
        $f = Join-Path $TestDrive 'afile'; Set-Content $f 'x'
        { Invoke-VsatMain -A @{ Demo = $true; Cli = $true; NoBrowser = $true; OutputPath = (Join-Path $f 'sub') } } | Should -Throw
        $tmp = [IO.Path]::GetTempPath().TrimEnd([IO.Path]::DirectorySeparatorChar)
        try {
            $script:VsatLogFile | Should -Not -BeNullOrEmpty
            $script:VsatLogFile.StartsWith($tmp) | Should -BeTrue
            Join-Path (Split-Path -Parent $script:VsatLogFile) 'troubleshooting.txt' | Should -Exist
            ($script:Lines -join "`n") | Should -Match ([regex]::Escape($tmp))
            ($script:Lines -join "`n") | Should -Match 'VSAT cannot write to the output folder'
            # The saved log holds the error and its detail block, not only the environment header.
            $log = Get-Content -Raw $script:VsatLogFile
            $log | Should -Match '(?m)^\S+ \[error\] .+\[VSAT-ERR-0001\]'
            $log | Should -Match 'phase: output'
        }
        finally { if ($script:VsatLogFile) { Remove-Item -Recurse -Force (Split-Path -Parent $script:VsatLogFile) -ErrorAction SilentlyContinue } }
    }

    It 'v3 argument error gets a diagnosis and a file' {
        $out = Join-Path $TestDrive 'v3'
        Invoke-VsatMain -A @{ Scenario = 'x'; Doctor = $true; OutputPath = $out } | Should -Be 3
        $t = $script:Lines -join "`n"
        $t | Should -Match 'A parameter needs fixing'
        $t | Should -Match 'cannot be combined with -Doctor'
        Join-Path $out 'collection.log' | Should -Exist
        Join-Path $out 'troubleshooting.txt' | Should -Exist
    }

    It 'Doctor fail checks print catalog steps after the table' {
        Mock Get-VsatPowerCliStatus { [ordered]@{ status = 'fail'; detail = 'VMware.VimAutomation.Core not found. Fix: x' } }
        Invoke-VsatMain -A @{ Doctor = $true; OutputPath = (Join-Path $TestDrive 'd/out') } | Should -Be 3
        $t = $script:Lines -join "`n"
        $t.IndexOf('VSAT readiness check') | Should -BeLessThan $t.IndexOf('WHAT FAILED AND WHAT TO RUN NEXT')
        $t | Should -Match 'PowerCLI is missing or too old'
        $t | Should -Match ([regex]::Escape((Get-VsatPowerCliFixCommand)))
    }

    It 'every block has a Details line' {
        $ps = @([ordered]@{ phase = 'arguments'; id = 'arguments'; message = 'x'; text = 'x'; facts = @{} },
            [ordered]@{ phase = 'collector'; id = 'role'; target = 'vc01.test'; targetType = 'vcenter'; status = 'denied'; message = '3 reads were refused'; text = '3 reads were refused'; facts = @{ count = 3; names = @('acceptance') } })
        $t = Format-VsatDiagnosis -Blocks (Get-VsatDiagnosis -Problems $ps -A @{ Cli = $true }) -OutputDir 'X:\out'
        @($t | Where-Object { $_ -match '^\s+Details: collection\.log' }).Count | Should -Be 2
        @($t | Where-Object { $_ -match 'search for "read: Read"' }).Count | Should -Be 1
    }

    It 'writes nothing for -Version, a passing -Doctor, or a successful demo' {
        $v = Join-Path $TestDrive 'ver'
        Invoke-VsatMain -A @{ Version = $true; OutputPath = $v } | Should -Be 0
        $script:VsatLogFile | Should -BeNullOrEmpty
        $v | Should -Not -Exist

        Mock Get-VsatPowerCliStatus { [ordered]@{ status = 'ok'; detail = 'found' } }
        $d = Join-Path $TestDrive 'doc/out'
        Invoke-VsatMain -A @{ Doctor = $true; OutputPath = $d } | Should -Be 0
        $script:VsatLogFile | Should -BeNullOrEmpty
        $d | Should -Not -Exist

        $o = Join-Path $TestDrive 'demo'
        # A rerun into the folder of a failed run: its old troubleshooting.txt goes.
        New-Item -ItemType Directory -Path $o | Out-Null; Set-Content (Join-Path $o 'troubleshooting.txt') 'old'
        @(Invoke-VsatMain -A @{ Demo = $true; Cli = $true; NoBrowser = $true; CollectOnly = $true; OutputPath = $o })[-1] | Should -Be 0
        $script:VsatLogFile | Should -Be (Join-Path $o 'collection.log')
        Join-Path $o 'troubleshooting.txt' | Should -Not -Exist
        ($script:Lines -join "`n") | Should -Not -Match 'WHAT FAILED'
    }

    It 'masks the user folder in the start line' {
        $o = Join-Path $TestDrive 'Users/jdoe/out'
        $null = Invoke-VsatMain -A @{ Demo = $true; Cli = $true; NoBrowser = $true; CollectOnly = $true; OutputPath = $o }
        $log = Get-Content -Raw (Join-Path $o 'collection.log')
        # Windows masks only a drive-root user folder (C:\Users\<name>): there TestDrive sits under the runner's own one.
        $who = if ([IO.Path]::DirectorySeparatorChar -eq '\') { [Environment]::UserName } else { 'jdoe' }
        $log | Should -Match 'starting; output: \S*[\\/]Users[\\/]<user>[\\/]'
        $log | Should -Not -Match ([regex]::Escape($who))
    }

    It 'a bad receipt input (missing file or a .json) shows the package fix, not "does not match" (item 4)' {
        Invoke-VsatMain -A @{ Replay = (Join-Path $TestDrive 'nope.vsat.zip'); Receipt = 'VSAT-AAAA-BBBB-CCCC-DDDD'; Cli = $true; NoBrowser = $true; OutputPath = (Join-Path $TestDrive 'r1') } | Should -Be 3
        $t = $script:Lines -join "`n"
        $t | Should -Match 'VSAT cannot use the package nope\.vsat\.zip'
        $t | Should -Match 'Test-Path -LiteralPath'
        $t | Should -Not -Match 'does not match the receipt'

        $script:Lines.Clear()
        $j = Join-Path $TestDrive 'evidence.json'; Set-Content $j '{}'
        Invoke-VsatMain -A @{ Replay = $j; Receipt = 'VSAT-AAAA-BBBB-CCCC-DDDD'; Cli = $true; NoBrowser = $true; OutputPath = (Join-Path $TestDrive 'r2') } | Should -Be 3
        ($script:Lines -join "`n") | Should -Match 'not evidence\.json'

        $script:Lines.Clear()
        Invoke-VsatMain -A @{ Replay = (Join-Path $TestDrive 'pkg.vsat.zip'); Receipt = 'VSAT-AAAA-BBBB'; Cli = $true; NoBrowser = $true; OutputPath = (Join-Path $TestDrive 'r3') } | Should -Be 3
        ($script:Lines -join "`n") | Should -Match 'read the receipt code again'
        ($script:Lines -join "`n") | Should -Not -Match 'send the package again'
    }

    It 'a signing failure after the package was written gives a diagnosis and the sign-only command' {
        $key = Join-Path $TestDrive 'k'; Set-Content $key 'not a key'
        Mock Get-VsatSshKeyInfo { @{ fingerprint = 'SHA256:x'; type = 'ED25519' } }
        Mock Add-VsatEvidenceSignature { throw 'the signer failed (exit 255): Load key failed' }
        $o = Join-Path $TestDrive 'sig'
        @(Invoke-VsatMain -A @{ Demo = $true; Cli = $true; NoBrowser = $true; SignEvidence = $key; OutputPath = $o })[-1] | Should -Be 3
        $b = @(Get-VsatDiagnosis -Problems @($script:VsatProblems) -A @{ Demo = $true; Cli = $true; SignEvidence = $key })
        $b[0].id | Should -Be 'signing'
        $b[0].steps[-1] | Should -Match '-Replay'
        $b[0].steps[-1] | Should -Match '-SignEvidence'
        $b[0].steps[-1] | Should -Match ([regex]::Escape((Join-Path $o 'assessment.vsat.zip')))
        Join-Path $o 'troubleshooting.txt' | Should -Exist
        ($script:Lines -join "`n") | Should -Match 'VSAT could not sign the evidence package'
    }

    It 'never shows the signing key path in the not-found message or a rerun command' {
        $key = Join-Path $TestDrive 'signer-4417'
        $o = Join-Path $TestDrive 'nokey'
        Invoke-VsatMain -A @{ Demo = $true; Cli = $true; NoBrowser = $true; SignEvidence = $key; OutputPath = $o } | Should -Be 3
        ($script:Lines -join "`n") | Should -Match '-SignEvidence path not found: <path to your signing key>'
        foreach ($f in 'collection.log', 'troubleshooting.txt') { [IO.File]::ReadAllText((Join-Path $o $f)) | Should -Not -Match 'signer-4417' -Because $f }
        ($script:Lines -join "`n") | Should -Not -Match 'signer-4417'
        Get-VsatRerunCommand -A @{ Replay = 'a.vsat.zip'; Cli = $true; SignEvidence = $key } | Should -Not -Match 'signer-4417'
    }

    It 'never shows the signing key path when the key file disappears during the run' {
        $key = Join-Path $TestDrive 'signer-5521'
        $check = { param($call) $out = try { & $call 2>&1 | Out-String } catch { $_.Exception.Message }
            $out | Should -Match 'signing key file was not found: <path to your signing key>'
            $out | Should -Not -Match 'signer-5521' }
        & $check { Get-VsatSshKeyInfo -KeyRef $key }
        # The key was read at startup and is gone when the package is signed.
        Mock Get-VsatSshKeyInfo { @{ fingerprint = 'SHA256:x'; keyType = 'ED25519' } }
        & $check { Add-VsatEvidenceSignature -ZipPath (Join-Path $TestDrive 'a.zip') -KeyRef $key }
    }

    It 'logs a fatal error at the error level' {
        Mock Invoke-VsatMainBody { throw 'boom from the body' }
        { Invoke-VsatMain -A @{ Demo = $true; Cli = $true; NoBrowser = $true; OutputPath = (Join-Path $TestDrive 'fatal') } } | Should -Throw
        @($script:VsatLog | Where-Object { $_.message -match 'boom from the body' })[0].level | Should -Be 'error'
        ($script:Lines -join "`n") | Should -Not -Match '\[vsat\] VSAT stopped'
    }
}

Describe 'Redaction of this machine and accounts' {
    BeforeEach { $script:VsatAccountNames.Clear() }
    It 'masks this machine name as a host token and DOMAIN\ prefixes' {
        $m = [Environment]::MachineName; $saved = $env:USERDOMAIN; $env:USERDOMAIN = 'CORP'
        try { $t = Protect-VsatDetailText "cannot reach \\$m\share as CORP\svc" }
        finally { $env:USERDOMAIN = $saved }
        $t | Should -Not -Match ([regex]::Escape($m))
        $t | Should -Match '<this-machine>'
        $t | Should -Match '<domain>\\svc'
    }
    It 'leaves target host names and asset ids alone, even with a KVM user named root' {
        $saved = $env:USERDOMAIN; $env:USERDOMAIN = 'CORP'
        Register-VsatAccountName 'root'
        try { $t = Protect-VsatDetailText 'nsx01.corp.test failed on ep-1a2b:root for root@kvm01.test' }
        finally { $env:USERDOMAIN = $saved }
        $t | Should -Be 'nsx01.corp.test failed on ep-1a2b:root for <account>@kvm01.test'
    }
    It 'an account named vsat does not hide the script name in stack lines' {
        Register-VsatAccountName 'CORP\vsat'
        Protect-VsatDetailText 'at Foo, vsat.ps1: line 12 for CORP\vsat and vsat' | Should -Be 'at Foo, vsat.ps1: line 12 for <account> and <account>'
    }
    It 'with USERDOMAIN unset, backslashes survive (R11)' {
        $saved = $env:USERDOMAIN; $env:USERDOMAIN = $null
        try { Protect-VsatDetailText 'path X:\data\file and CORP\svc' | Should -Be 'path X:\data\file and CORP\svc' }
        finally { $env:USERDOMAIN = $saved }
    }
    It 'never writes the signing key path or name into the environment header' {
        $script:VsatLog.Clear()
        Write-VsatEnvironmentHeader -A @{ SignEvidence = '/keys/signer-a'; Cli = $true }
        $t = Format-VsatLogEntry $script:VsatLog[-1]
        $t | Should -Not -Match 'signer-a'
        $t | Should -Match '-SignEvidence <key file>'
    }
}

Describe 'Catalog entries added in 3.1 (R5-R8, R16, R18)' {
    It 'maps package, signing, ssh, winrm and disk-full texts to their entries' {
        $cases = @(
            @{ p = @{ phase = 'run'; message = 'Package is not a readable zip file (End of Central Directory record could not be found.)' }; id = 'package' },
            @{ p = @{ phase = 'sign'; id = 'signing'; message = 'ssh-keygen was not found on PATH. Install the OpenSSH client' }; id = 'signing' },
            @{ p = @{ phase = 'collector'; target = 'kvm01.test'; targetType = 'kvm'; message = 'ssh to kvm01.test failed (exit 255): user@kvm01.test: Permission denied (publickey).' }; id = 'ssh' },
            # Recorded from PowerShell 7.5 on macOS (Invoke-Command -ComputerName).
            @{ p = @{ phase = 'collector'; target = 'hv01.test'; targetType = 'hyperv'; message = 'This parameter set requires WSMan, and no supported WSMan client library was found. WSMan is either not installed or unavailable for this system.' }; id = 'winrm' },
            @{ p = @{ phase = 'run'; message = 'There is not enough space on the disk.' }; id = 'output-folder' },
            @{ p = @{ phase = 'run'; message = 'Espace insuffisant sur le disque.'; text = 'Espace insuffisant sur le disque. | IOException | 0x80070070' }; id = 'output-folder' })
        foreach ($c in $cases) { (Get-VsatDiagnosis -Problems @($c.p) -A @{ Cli = $true })[0].id | Should -Be $c.id -Because $c.p.message }
    }
    It 'the ssh and winrm fixes end with the offline collector path' {
        $b = Get-VsatDiagnosis -Problems @(@{ phase = 'collector'; target = 'kvm01.test'; targetType = 'kvm'; message = 'Host key verification failed.' }) -A @{ KvmServer = @('kvm01.test'); KvmUser = 'audit'; Cli = $true }
        $tail = ($b[0].steps | Select-Object -Last 3) -join "`n"
        $tail | Should -Match '-ExportCollector kvm'
        $tail | Should -Match 'sh vsat-kvm-collect\.sh > kvm-kvm01\.test\.txt'
        $b[0].steps[-1] | Should -Match '-KvmEvidence kvm-kvm01\.test\.txt'
        $b[0].steps[-1] | Should -Not -Match '-KvmServer|-KvmUser'
        $h = Get-VsatDiagnosis -Problems @(@{ phase = 'collector'; target = 'hv01.test'; targetType = 'hyperv'; message = 'Connecting to remote server hv01.test failed. WinRM cannot complete the operation.' }) -A @{ HyperVServer = @('hv01.test', 'hv02.test'); Cli = $true }
        $h[0].steps[0] | Should -Match 'Test-WSMan hv01\.test'
        $h[0].steps[-1] | Should -Match '-HyperVServer hv02\.test'
        $h[0].steps[-1] | Should -Match '-HyperVEvidence hyperv-hv01\.test\.json'
    }
    It 'a Doctor-mode rerun keeps -Doctor exactly once (R16)' {
        Get-VsatRerunCommand -A @{ Doctor = $true; Server = @('vc01.test') } | Should -Match '-Doctor'
        $t = (Format-VsatDiagnosis -Blocks (Get-VsatDiagnosis -Problems @(@{ phase = 'doctor'; id = 'language-mode'; message = 'ConstrainedLanguage - application control' }) -A @{ Doctor = $true; Cli = $true })) -join "`n"
        $t | Should -Match 'ConstrainedLanguage'
        ([regex]::Matches($t, '-Doctor\b')).Count | Should -BeGreaterThan 0
        $t | Should -Not -Match '-Doctor -Doctor'
    }
    It 'unknown problems offer the Doctor check first, but not in a replay (R18)' {
        $live = Get-VsatDiagnosis -Problems @(@{ phase = 'run'; message = 'Something odd' }) -A @{ Server = @('vc01.test'); Cli = $true; SignEvidence = 'k' }
        $live[0].id | Should -Be 'unknown'
        ($live[0].steps -join "`n") | Should -Match '-Doctor'
        ($live[0].steps -join "`n") | Should -Not -Match '-SignEvidence'
        $replay = Get-VsatDiagnosis -Problems @(@{ phase = 'run'; message = 'Something odd' }) -A @{ Replay = 'a.zip'; Cli = $true }
        ($replay[0].steps -join "`n") | Should -Not -Match '-Doctor'
    }
    It 'browser steps name the real buttons and the DNS hint fits the mode' {
        $script:VsatUiMode = $true
        try {
            $ep = (Get-VsatDiagnosis -Problems @(@{ phase = 'connect'; target = 'nsx01.test'; targetType = 'nsx'; message = 'No such host is known.' }) -A @{})[0]
            $run = (Get-VsatDiagnosis -Problems @(@{ phase = 'run'; id = 'output-folder'; message = 'x' }) -A @{})[0]
        }
        finally { $script:VsatUiMode = $false }
        ($ep.steps -join "`n") | Should -Match 'sign in again'
        ($ep.steps -join "`n") | Should -Match 'the browser page shows the steps'
        # The output folder is set on the command line, not on the page: stop VSAT and start it again.
        ($run.steps -join "`n") | Should -Match 'Ctrl\+C'
        ($run.steps -join "`n") | Should -Match '-OutputPath'
        ($ep.steps -join "`n") | Should -Not -Match 'Run again'
        $ep.why | Should -MatchExactly '^nsx01\.test does not resolve'
        $role = (Get-VsatDiagnosis -Problems @(@{ phase = 'collector'; target = 'vc01.test'; targetType = 'vcenter'; status = 'denied'; message = 'HTTP 403' }) -A @{ Cli = $true })[0]
        $role.why | Should -MatchExactly '^The account'
    }
    It 'scope file with credentials says what to remove' {
        $b = Get-VsatDiagnosis -Problems @(@{ phase = 'scope'; message = 'Scope files must not contain credentials. Remove password/secret/token fields.' }) -A @{ ScopeFile = 's.json'; Cli = $true }
        $b[0].id | Should -Be 'scope-file'
        $b[0].steps[0] | Should -Match 'remove every password'
    }
}

Describe 'Failed reads that are normal states (item 3)' {
    BeforeEach { Reset-VsatProblems }
    It 'a disconnected host and an orphaned VM add no problem' {
        $ev = New-VsatEvidence -Mode live; $ep = Add-VsatEndpoint -Evidence $ev -Type vcenter -Address 'vc01.test'
        $h = Add-VsatAsset -Evidence $ev -Id 'h1' -Type host -Endpoint $ep.id
        Set-VsatFact -Asset $h -Name 'lockdown' -Status error -Value $null -ErrorMessage 'Host is disconnected in vCenter; configuration not readable'
        $v = Add-VsatAsset -Evidence $ev -Id 'v1' -Type vm -Endpoint $ep.id
        Set-VsatFact -Asset $v -Name 'devices' -Status error -Value $null -ErrorMessage 'VM configuration unavailable (orphaned or inaccessible)'
        Add-VsatReadProblems -Evidence $ev
        @($script:VsatProblems).Count | Should -Be 0
    }
    It 'other failed reads get the reads entry with honest text, not unknown' {
        $ev = New-VsatEvidence -Mode live; $ep = Add-VsatEndpoint -Evidence $ev -Type kvm -Address 'kvm01.test'
        $h = Add-VsatAsset -Evidence $ev -Id 'k1' -Type host -Endpoint $ep.id
        Set-VsatFact -Asset $h -Name 'libvirt' -Status error -Value $null -ErrorMessage 'sh: virsh: not found'
        Add-VsatReadProblems -Evidence $ev
        $b = @(Get-VsatDiagnosis -Problems @($script:VsatProblems) -A @{ KvmServer = @('kvm01.test'); Cli = $true })
        $b[0].id | Should -Be 'reads'
        $b[0].title | Should -Match '1 read failed'
        $b[0].why | Should -Match 'show UNKNOWN'
        $b[0].why | Should -Match 'virsh: not found'
        ($b[0].steps -join "`n") | Should -Not -Match 'does not recognize'
    }
}

Describe 'Ctrl+C (R1)' {
    It 'a stopped pipeline prints no diagnosis and saves nothing' {
        $out = Join-Path $TestDrive 'cc'
        $sig = Join-Path $TestDrive 'started'
        $ps = [powershell]::Create()
        try {
            $code = ". '$($script:VsatScript)' -LibraryMode; `$script:VsatQuiet = `$true; " +
                "function Complete-VsatRun { Add-VsatProblem -Phase run -Message 'x'; Set-Content -LiteralPath '$sig' -Value 1; Start-Sleep -Seconds 120 }; " +
                "Invoke-VsatMain -A @{ Demo = `$true; Cli = `$true; NoBrowser = `$true; OutputPath = '$out' }"
            [void]$ps.AddScript($code)
            $h = $ps.BeginInvoke()
            $sw = [Diagnostics.Stopwatch]::StartNew()
            while (-not (Test-Path -LiteralPath $sig) -and $sw.Elapsed.TotalSeconds -lt 300 -and -not $h.IsCompleted) { Start-Sleep -Milliseconds 200 }
            Test-Path -LiteralPath $sig | Should -BeTrue
            $ps.Stop()
            $ps.InvocationStateInfo.State | Should -Be 'Stopped'
            Join-Path $out 'collection.log' | Should -Exist
            Join-Path $out 'troubleshooting.txt' | Should -Not -Exist
            (@($ps.Streams.Information) -join "`n") | Should -Not -Match 'VSAT fatal error|WHAT FAILED'
        }
        finally { $ps.Dispose() }
    }
}
