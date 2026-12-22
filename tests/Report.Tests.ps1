BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    function Start-TestUi {
        # Drives the real Invoke-VsatUi loop: the mocked server seeds the queue, then the loop runs it.
        param([hashtable]$A, [object[]]$Commands)
        $script:UiCommands = $Commands
        Mock Start-VsatServer { $State.port = 1; foreach ($c in $script:UiCommands) { $State.queue.Enqueue($c) }; $State.queue.Enqueue(@{ type = 'shutdown' }); $script:UiState = $State; @{} }
        Mock Stop-VsatServer { }
        Mock Invoke-VsatDoctor { @() }
        Mock Write-Host { }
        $script:VsatDiagnosisShown = $false
        try { $script:UiExit = Invoke-VsatUi -A $A -OutputDir (Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))) -ProfileName standard }
        finally { $script:VsatUiMode = $false }
        return $script:UiState
    }
    function New-TestEndpointCmd([string]$Address) {
        @{ type = 'add-endpoint'; endpointType = 'nsx'; address = $Address; credential = [pscredential]::new('audit', (ConvertTo-SecureString 'x' -AsPlainText -Force)); thumbprint = $null }
    }
}

Describe 'Diagnosis in the report' {
    BeforeAll { $script:Ev = Get-TestEvidence; $script:R = Get-TestResults -Evidence $script:Ev }
    BeforeEach { Reset-VsatProblems }
    It 'adds troubleshooting only when passed, never to results' {
        $r = $script:R
        (Get-VsatReportData $r).Contains('troubleshooting') | Should -BeFalse
        (Get-VsatReportData $r -Troubleshooting @([ordered]@{ title = 't'; why = 'w'; steps = @('s'); markers = @('VSAT-ERR-0001') })).troubleshooting[0].title | Should -Be 't'
        $r.Contains('troubleshooting') | Should -BeFalse
    }
    It 'keeps the diagnosis out of the redacted report' {
        # A full -Redact demo run takes many minutes, so this checks the two pieces it is made of:
        # the redacted report is built without -Troubleshooting, and a report built that way has none.
        $src = [IO.File]::ReadAllText((Join-Path $script:RepoRoot 'src/80-Results.ps1'))
        $line = @($src -split '\r?\n' | Where-Object { $_ -match 'New-VsatReportHtml -Results \$red\.results' })
        $line.Count | Should -Be 1
        $line[0] | Should -Not -Match 'Troubleshooting'
        New-VsatReportHtml -Results $script:R | Should -Not -Match '"troubleshooting"'
    }
    It 'masks user folders and account names in the report copy (R2)' {
        Mock Write-Host { }
        Register-VsatAccountName 'CORP\jdoe-adm'
        try {
            Add-VsatProblem -Phase connect -Message 'NSX rejected the login for jdoe-adm' -Target 'nsx01.test' -TargetType nsx
            $script:VsatArgs = @{ NsxServer = @('nsx01.test'); ScopeFile = 'C:\Users\jdoe\scope.json'; Cli = $true }
            # The unmasked diagnosis does carry the path, so the assert below tests the masking.
            ((Get-VsatDiagnosis -Problems @($script:VsatProblems) -A $script:VsatArgs).steps -join ' ') | Should -Match 'jdoe'
            $out = Join-Path $TestDrive 'r2'
            [void](Write-VsatOutputs -Evidence $script:Ev -Results $script:R -OutputDir $out)
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            $zip = [IO.Compression.ZipFile]::OpenRead((Join-Path $out 'assessment.vsat.zip'))
            try { $sr = New-Object IO.StreamReader($zip.GetEntry('report.html').Open()); $html = $sr.ReadToEnd(); $sr.Dispose() } finally { $zip.Dispose() }
            $html | Should -Match '"troubleshooting"'
            $html | Should -Not -Match 'jdoe'
        }
        finally { $script:VsatArgs = $null; $script:VsatAccountNames.Clear() }
    }
    It 'never writes the signing key path into the report, the zip or the files beside it' {
        Mock Write-Host { }
        $key = '/opt/vsat-keys/signer-7731'
        try {
            Add-VsatProblem -Phase connect -Message 'NSX rejected the login' -Target 'nsx01.test' -TargetType nsx
            Add-VsatProblem -Phase run -Message 'the signing key could not be read'
            $script:VsatArgs = @{ NsxServer = @('nsx01.test'); SignEvidence = $key; Cli = $true }
            # The console and troubleshooting.txt copy never names the key either.
            ((Get-VsatDiagnosis -Problems @($script:VsatProblems) -A $script:VsatArgs).steps -join ' ') | Should -Not -Match 'signer-7731'
            $out = Join-Path $TestDrive 'key'
            [void](Write-VsatOutputs -Evidence $script:Ev -Results $script:R -OutputDir $out)
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            $zip = [IO.Compression.ZipFile]::OpenRead((Join-Path $out 'assessment.vsat.zip'))
            try {
                foreach ($e in $zip.Entries) { $sr = New-Object IO.StreamReader($e.Open()); $txt = $sr.ReadToEnd(); $sr.Dispose(); $txt | Should -Not -Match 'signer-7731' -Because $e.FullName }
            }
            finally { $zip.Dispose() }
            foreach ($f in Get-ChildItem -LiteralPath $out -File) { [IO.File]::ReadAllText($f.FullName) | Should -Not -Match 'signer-7731' -Because $f.Name }
            $html = [IO.File]::ReadAllText((Join-Path $out 'report.html'))
            $html | Should -Match '"troubleshooting"'
            $html | Should -Match ([regex]::Escape('<path to your signing key>').Replace('<', '(<|\\u003c)').Replace('>', '(>|\\u003e)'))
        }
        finally { $script:VsatArgs = $null }
    }
    It 'keeps each collection.log entry an object in evidence.json and results.json' {
        Write-VsatLog -Message 'one entry at least'
        $out = Join-Path $TestDrive 'logshape'
        [void](Write-VsatOutputs -Evidence $script:Ev -Results $script:R -OutputDir $out)
        foreach ($name in 'evidence.json', 'results.json') {
            $j = [IO.File]::ReadAllText((Join-Path $out $name)) | ConvertFrom-Json
            $first = @($j.collection.log)[0]
            $first -is [array] | Should -BeFalse -Because $name
            [string]$first.level | Should -Not -BeNullOrEmpty -Because $name
        }
    }
    It 'report.js and app.js render the lists with h() only' {
        $rj = [IO.File]::ReadAllText((Join-Path $script:RepoRoot 'assets/report/report.js'))
        $aj = [IO.File]::ReadAllText((Join-Path $script:RepoRoot 'assets/ui/app.js'))
        $rj | Should -Match "h\('h3', null, 'How to fix'\)"
        $aj | Should -Match 'S\.diagnosis'
        ($rj + $aj) | Should -Not -Match 'innerHTML[^;]*(troubleshooting|diagnosis)'
    }
    It 'serves the run diagnosis and no longer tells the user to look at the terminal for a failed run' {
        [IO.File]::ReadAllText((Join-Path $script:RepoRoot 'src/90-Server.ps1')) | Should -Match 'diagnosis = \$State\.diagnosis; outputDir = \$State\.outputDir'
        $aj = [IO.File]::ReadAllText((Join-Path $script:RepoRoot 'assets/ui/app.js'))
        $aj | Should -Not -Match 'See the log in the terminal window'
        $aj | Should -Not -Match 'Check the terminal window for details'
        $aj | Should -Not -Match ([char]0x2014)
    }
}

Describe 'Diagnosis in the browser' {
    BeforeEach { Reset-VsatProblems; $script:VsatUiMode = $false }
    It 'puts the fix steps on a failed endpoint and keeps the raw message' {
        Mock Connect-VsatNsx { throw 'No such host is known.' }
        Mock Get-VsatCertificateInfo { $null }
        $state = @{ mode = 'live'; endpoints = [System.Collections.ArrayList]::new(); failedUnchecked = [ordered]@{} }
        $targets = [ordered]@{}
        Invoke-VsatUiAddEndpoint -State $state -Targets $targets -Cmd (New-TestEndpointCmd 'nsx01.test')
        $entry = $state.endpoints[0]
        $entry.status | Should -Be 'failed'
        $entry.error | Should -Be 'No such host is known.'
        $entry.diagnosis[0].title | Should -Match 'cannot find that name'
        @($entry.diagnosis[0].steps).Count | Should -BeGreaterThan 0
        $entry.diagnosis[0].markers[0] | Should -Match '^VSAT-ERR-\d{4}$'
        # The page reads it with arr(): a single block must still be a JSON array.
        (ConvertTo-Json -InputObject $entry -Depth 8 -Compress) | Should -Match '"diagnosis":\[\{'
        $targets.Count | Should -Be 0
    }
    It 'adds a demo endpoint without contacting it' {
        Mock Connect-VsatTarget { throw 'must not connect' }
        $state = @{ mode = 'demo'; endpoints = [System.Collections.ArrayList]::new() }
        $targets = [ordered]@{}
        Invoke-VsatUiAddEndpoint -State $state -Targets $targets -Cmd (New-TestEndpointCmd 'nsx01.test')
        $state.endpoints[0].authenticated | Should -BeTrue
        $targets.Count | Should -Be 1
    }
    It 'does not repeat a failed endpoint in the diagnosis of a later successful run, and the session end prints nothing again' {
        Mock Connect-VsatNsx { throw 'No such host is known.' }
        Mock Get-VsatCertificateInfo { $null }
        Mock Invoke-VsatLiveCollection { }
        $s = Start-TestUi -A @{ NoBrowser = $true; NsxDeclaredAbsent = $true } -Commands @((New-TestEndpointCmd 'nsx01.test'), @{ type = 'run'; profile = 'standard' })
        @($s.endpoints)[0].diagnosis | Should -Not -BeNullOrEmpty
        $s.phase | Should -Be 'done'
        $s.diagnosis | Should -BeNullOrEmpty
        $script:VsatDiagnosisShown | Should -BeTrue
    }
    It 'shows the fix steps for a failed run and keeps log codes unique across runs' {
        Mock Invoke-VsatLiveCollection { throw 'Collector exploded' }
        $s = Start-TestUi -A @{ NoBrowser = $true } -Commands @(@{ type = 'run'; profile = 'standard' }, @{ type = 'run'; profile = 'standard' })
        $s.phase | Should -Be 'failed'
        $script:UiExit | Should -Be 3
        @($s.diagnosis).Count | Should -Be 1
        $s.diagnosis[0].why | Should -Match 'Collector exploded'
        # Second run: its marker must not reuse the first run's code in the same collection.log.
        $s.diagnosis[0].markers[0] | Should -Be 'VSAT-ERR-0002'
        Should -Invoke Write-Host -ParameterFilter { "$Object" -like '*WHAT FAILED AND WHAT TO RUN NEXT*' }
    }
    It 'a canceled browser run sets no diagnosis' {
        Mock Invoke-VsatLiveCollection { $Evidence.run.status = 'canceled'; Add-VsatProblem -Phase collector -Message 'Collector exploded' -Target 'vc01.test' -TargetType vcenter }
        $s = Start-TestUi -A @{ NoBrowser = $true; NsxDeclaredAbsent = $true } -Commands @(@{ type = 'run'; profile = 'standard' })
        $s.phase | Should -Be 'canceled'
        $s.diagnosis | Should -BeNullOrEmpty
        $script:VsatDiagnosisShown | Should -BeTrue
    }
    It 'logs a server fault as a warning and adds no problem' {
        $s = Start-TestUi -A @{ NoBrowser = $true } -Commands @(@{ type = 'server-error'; error = 'RuntimeException: boom at C:\Users\jdoe\x'; path = '/api/cancel' })
        $script:VsatProblems.Count | Should -Be 0
        $line = @($script:VsatLog | Where-Object { $_.message -like 'Request /api/cancel failed*' })[-1]
        $line.level | Should -Be 'warn'
        $line.message | Should -Not -Match 'jdoe'
        $s.diagnosis | Should -BeNullOrEmpty
    }
    It 'keeps debug lines out of the browser log feed' {
        Initialize-VsatProgress
        Write-VsatLog -Level debug -Source 'read' -Message 'debug-only-line'
        Write-VsatLog -Source 'read' -Message 'info-line'
        @($script:VsatProgress.log | ForEach-Object { $_.message }) | Should -Not -Contain 'debug-only-line'
        @($script:VsatProgress.log | ForEach-Object { $_.message }) | Should -Contain 'info-line'
        @($script:VsatLog | ForEach-Object { $_.message }) | Should -Contain 'debug-only-line'
    }
}

Describe 'Unchecked browser sign-in that fails reaches the run' {
    BeforeEach {
        $script:VsatPins = @{}; $script:VsatSessions = [ordered]@{}; $script:VsatProbedHosts = @{}; $script:VsatSkipCertAll = $false; $script:VsatSkipWarned = $false
        $script:VsatLog.Clear(); Reset-VsatProblems
        Mock Connect-VsatNsx { if ($SkipCertificateCheck) { $CertRecord.sha256 = 'ab' * 32 }; throw 'NSX returned 403 Forbidden.' }
        Mock Resolve-VsatEndpointAddress { }
        $script:Skip = New-TestEndpointCmd 'nsx01.test'; $script:Skip.skipCertificateCheck = $true
        $script:Run = @{ type = 'run'; profile = 'standard' }
    }
    It 'records it as failed with check off in evidence, report and collection.log' {
        $s = Start-TestUi -A @{ NoBrowser = $true; NsxDeclaredAbsent = $true } -Commands @($script:Skip, $script:Skip, $script:Run)
        $eps = @((Get-Content -Raw (Join-Path $s.outputDir 'evidence.json') | ConvertFrom-Json).scope.endpoints)
        $eps.Count | Should -Be 1
        $eps[0].address | Should -Be 'nsx01.test'
        $eps[0].status | Should -Be 'failed'
        $eps[0].certificateCheck | Should -Be 'off'
        $eps[0].certificateSha256 | Should -Be ('ab' * 32)
        @($eps[0].errors)[0] | Should -Match '403'
        $s.reportHtml | Should -Match '"certificateCheck":"off"'
        Get-Content -Raw (Join-Path $s.outputDir 'collection.log') | Should -Match 'Certificate checking is OFF for nsx01\.test'
    }
    It 'forgets it when the endpoint is removed' {
        Mock Invoke-VsatLiveCollection { $script:Seen = @($Evidence.scope.endpoints).Count }
        $state = @{ mode = 'live'; endpoints = [System.Collections.ArrayList]::new(); failedUnchecked = [ordered]@{} }
        Invoke-VsatUiAddEndpoint -State $state -Targets ([ordered]@{}) -Cmd $script:Skip
        $state.failedUnchecked.Count | Should -Be 1
        # The loop assigns the row id, so the remove command reads it when it is dequeued.
        $remove = @{ type = 'remove-endpoint' }
        Mock Invoke-VsatUiAddEndpoint { [void]$State.endpoints.Add(@{ id = 'ep-x'; type = 'nsx'; address = 'nsx01.test' }); $State.failedUnchecked['nsx|nsx01.test'] = @{ type = 'nsx'; address = 'nsx01.test' } }
        $remove.id = 'ep-x'
        $s = Start-TestUi -A @{ NoBrowser = $true; NsxDeclaredAbsent = $true } -Commands @($script:Skip, $remove, $script:Run)
        $s.failedUnchecked.Count | Should -Be 0
        $script:Seen | Should -Be 0
    }
    It 'forgets it after a later successful sign-in, and keeps no target after a later failed one' {
        $state = @{ mode = 'live'; endpoints = [System.Collections.ArrayList]::new(); failedUnchecked = [ordered]@{} }
        $targets = [ordered]@{}
        Invoke-VsatUiAddEndpoint -State $state -Targets $targets -Cmd $script:Skip
        Mock Connect-VsatNsx { @{ address = $Address } }
        Invoke-VsatUiAddEndpoint -State $state -Targets $targets -Cmd $script:Skip
        $state.failedUnchecked.Count | Should -Be 0
        $targets.Count | Should -Be 1
        $script:VsatSessions = [ordered]@{}
        Mock Connect-VsatNsx { throw 'NSX returned 403 Forbidden.' }
        Invoke-VsatUiAddEndpoint -State $state -Targets $targets -Cmd $script:Skip
        $targets.Count | Should -Be 0
        $state.failedUnchecked.Count | Should -Be 1
    }
}

Describe 'Certificate check in the report' {
    BeforeAll {
        # A small live evidence, not the demo lab: redacting the full lab takes minutes.
        $script:CEv = New-VsatEvidence -Mode live
        $script:CSha = 'ab' * 32
        $ep = Add-VsatEndpoint -Evidence $script:CEv -Type vcenter -Address 'vc01.corp.test'
        $ep.status = 'failed'; $ep.certificateCheck = 'off'; $ep.certificateSha256 = $script:CSha
        $script:CR = Get-TestResults -Evidence $script:CEv
    }
    It 'report data carries the certificate fields' {
        $e = @((Get-VsatReportData $script:CR).scope.endpoints | Where-Object { $_.address -eq 'vc01.corp.test' })[0]
        $e.certificateCheck | Should -Be 'off'
        $e.certificateSha256 | Should -Be $script:CSha
    }
    It 'report.html embeds the OFF state in its data' {
        New-VsatReportHtml -Results $script:CR | Should -Match '"certificateCheck":"off"'
    }
    It 'redacted copy keeps no host name and no fingerprint' {
        $red = Get-VsatRedactedCopy -Evidence $script:CEv -Results $script:CR
        $d = Get-VsatReportData $red.results
        $json = ConvertTo-VsatJson $d -Compress
        $json | Should -Not -Match 'vc01\.corp\.test'
        $json | Should -Not -Match $script:CSha
        (ConvertTo-VsatJson $red.evidence -Compress) | Should -Not -Match $script:CSha
        @($d.scope.endpoints | Where-Object { $_.certificateCheck -eq 'off' }).Count | Should -Be 1
        $d.redacted | Should -Not -BeNullOrEmpty
    }
}
