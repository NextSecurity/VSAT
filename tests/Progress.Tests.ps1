BeforeAll { . (Join-Path $PSScriptRoot 'TestHelpers.ps1') }

Describe 'Console mode' {
    It 'is plain when redirected' { Get-VsatConsoleMode -Redirected $true -HostName ConsoleHost -Vt $true -NoColor '' -Term xterm -Quiet $false | Should -Be 'plain' }
    It 'is plain with NO_COLOR' { Get-VsatConsoleMode -Redirected $false -HostName ConsoleHost -Vt $true -NoColor '1' -Term xterm -Quiet $false | Should -Be 'plain' }
    It 'is plain with TERM=dumb' { Get-VsatConsoleMode -Redirected $false -HostName ConsoleHost -Vt $true -NoColor '' -Term dumb -Quiet $false | Should -Be 'plain' }
    It 'is plain without VT' { Get-VsatConsoleMode -Redirected $false -HostName ConsoleHost -Vt $false -NoColor '' -Term xterm -Quiet $false | Should -Be 'plain' }
    It 'is plain in a host other than the console' { Get-VsatConsoleMode -Redirected $false -HostName 'Visual Studio Code Host' -Vt $true -NoColor '' -Term xterm -Quiet $false | Should -Be 'plain' }
    It 'is off when quiet' { Get-VsatConsoleMode -Redirected $false -HostName ConsoleHost -Vt $true -NoColor '' -Term xterm -Quiet $true | Should -Be 'off' }
    It 'is live on a VT console' { Get-VsatConsoleMode -Redirected $false -HostName ConsoleHost -Vt $true -NoColor '' -Term xterm -Quiet $false | Should -Be 'live' }
}

Describe 'ETA and durations' {
    It 'Get-VsatEta returns null without an item total' {
        Get-VsatEta -Elapsed ([TimeSpan]::FromSeconds(10)) -Item 3 -Items 0 | Should -BeNullOrEmpty
        Get-VsatEta -Elapsed ([TimeSpan]::FromSeconds(10)) -Item 0 -Items 10 | Should -BeNullOrEmpty
        Get-VsatEta -Elapsed ([TimeSpan]::FromMilliseconds(500)) -Item 5 -Items 10 | Should -BeNullOrEmpty
    }
    It 'Get-VsatEta extrapolates from items done' {
        Get-VsatEta -Elapsed ([TimeSpan]'00:00:10') -Item 5 -Items 20 | Should -Be ([TimeSpan]'00:00:30')
    }
    It 'Format-VsatDuration formats <Ms> ms as <Text>' -ForEach @(
        @{ Ms = 850; Text = '850ms' }, @{ Ms = 4200; Text = '4.2s' }, @{ Ms = 65000; Text = '1m 05s' }, @{ Ms = 3720000; Text = '1h 02m' }
    ) { Format-VsatDuration -Span ([TimeSpan]::FromMilliseconds($Ms)) | Should -BeExactly $Text }
}

Describe 'Step model' {
    BeforeEach { Initialize-VsatProgress }
    It 'progress line strips control bytes from messages' {
        Update-VsatProgress -Message ('evil' + [char]27 + '[31mx')
        $script:VsatProgress.current.label | Should -Not -Match ([char]27)
        $script:VsatProgress.current.label | Should -Be 'evil?[31mx'
    }
    It 'Format-VsatProgressLine fits the width' {
        $line = Format-VsatProgressLine -Step @{ label = ('a' * 200); item = 3; items = 10 } -Done 2 -Total 14 -Elapsed ([TimeSpan]::FromSeconds(5)) -Width 80
        $line.Length | Should -BeLessOrEqual 79
    }
    It 'Format-VsatProgressLine shows no ETA without items' {
        $line = Format-VsatProgressLine -Step @{ label = 'Evaluating rules'; item = 0; items = 0 } -Done 0 -Total 0 -Elapsed ([TimeSpan]::FromSeconds(30)) -Width 200
        $line | Should -Not -Match 'ETA'
        $line | Should -Not -Match 'step'
    }
    It 'Format-VsatProgressLine shows bar, items, ETA and step counter' {
        $line = Format-VsatProgressLine -Step @{ label = 'Collecting vsphere.vms (ep-vc01)'; item = 14; items = 22 } -Done 7 -Total 14 -Elapsed ([TimeSpan]::FromSeconds(7)) -Width 200 -Ascii
        $line | Should -Match '\[#+-+\]  14/22  0:07 elapsed  ETA 0:04   step 7/14$'
    }
    It 'Format-VsatProgressLine keeps ETA and step counter at 80 columns' {
        $line = Format-VsatProgressLine -Step @{ label = 'Collecting vsphere.hosts (ep-vc01)'; item = 14; items = 22 } -Done 7 -Total 14 -Elapsed ([TimeSpan]::FromSeconds(7)) -Width 80
        $line.Length | Should -BeLessOrEqual 79
        $line | Should -Match 'ETA 0:04   step 7/14$'
        $long = Format-VsatProgressLine -Step @{ label = ('a' * 200); item = 14; items = 22 } -Done 7 -Total 14 -Elapsed ([TimeSpan]::FromSeconds(7)) -Width 80
        $long | Should -Match 'step 7/14$'
    }
    It 'a new message closes the previous step' {
        Update-VsatProgress -Message 'one'
        Update-VsatProgress -Message 'two'
        $script:VsatProgress.steps.Count | Should -Be 1
        $script:VsatProgress.steps[0].label | Should -Be 'one'
        $script:VsatProgress.steps[0].status | Should -Be 'ok'
        $script:VsatProgress.steps[0].ms | Should -BeGreaterOrEqual 0
        $script:VsatProgress.current.label | Should -Be 'two'
    }
    It 'the same message does not open a new step' {
        Update-VsatProgress -Message 'one'
        Update-VsatProgress -Phase collecting -Message 'one' -Item 2 -Items 5
        $script:VsatProgress.steps.Count | Should -Be 0
        $script:VsatProgress.current.item | Should -Be 2
        $script:VsatProgress.current.items | Should -Be 5
    }
    It 'Complete-VsatStep records status and count' {
        Update-VsatProgress -Message 'nsx.gfw'
        Complete-VsatStep -Status denied -Count 3
        $script:VsatProgress.steps[-1].status | Should -Be 'denied'
        $script:VsatProgress.steps[-1].count | Should -Be 3
        $script:VsatProgress.current | Should -BeNullOrEmpty
        { Complete-VsatStep -Status ok } | Should -Not -Throw
        $script:VsatProgress.steps.Count | Should -Be 1
    }
    It 'Clear-VsatRunTiming drops time spent before the run' {
        Update-VsatProgress -Message 'prompt'
        Complete-VsatStep
        Start-Sleep -Milliseconds 300
        Clear-VsatRunTiming
        $script:VsatProgress.steps.Count | Should -Be 0
        $script:VsatProgress.runWatch.ElapsedMilliseconds | Should -BeLessThan 300
    }
    It 'Invoke-VsatCollector closes its step' {
        $ev = Get-TestEvidence
        Invoke-VsatCollector -Evidence $ev -Name 'vsphere.hosts' -Endpoint 'ep-vc01' -Script { 3 }
        $script:VsatProgress.steps[-1].status | Should -Be 'ok'
        $script:VsatProgress.steps[-1].count | Should -Be 3
        $script:VsatProgress.current | Should -BeNullOrEmpty
        $script:VsatProgress.cancel = $true
        try { Invoke-VsatCollector -Evidence $ev -Name 'vsphere.vms' -Endpoint 'ep-vc01' -Script { 1 } }
        finally { $script:VsatProgress.cancel = $false }
        $script:VsatProgress.steps[-1].status | Should -Be 'skipped'
    }
    It 'UI server keys are unchanged' {
        foreach ($k in 'phase', 'message', 'step', 'totalSteps', 'counts', 'log', 'cancel') { $script:VsatProgress.ContainsKey($k) | Should -BeTrue }
    }
}

Describe 'Renderer' {
    BeforeEach { Initialize-VsatProgress; $script:OldQuiet = $script:VsatQuiet; $script:VsatQuiet = $false }
    AfterEach { Stop-VsatProgressRenderer; $script:VsatQuiet = $script:OldQuiet }
    It 'queued log lines are drained before the next frame' {
        Mock Get-VsatConsoleMode { 'live' }
        Mock Write-Host { }
        Start-VsatProgressRenderer | Should -Be 'live'
        $script:VsatProgress.renderer | Should -Not -BeNullOrEmpty
        Write-VsatLog -Message 'x'
        Should -Invoke Write-Host -Exactly -Times 0 -ParameterFilter { "$Object" -like '*x*' }
        Stop-VsatProgressRenderer
        $script:VsatProgress.queue.Count | Should -Be 0
        $script:VsatProgress.renderer | Should -BeNullOrEmpty
        $script:VsatProgress.mode | Should -Be 'off'
        { Stop-VsatProgressRenderer } | Should -Not -Throw
    }
    It 'plain mode prints one line per finished step' {
        Mock Get-VsatConsoleMode { 'plain' }
        Start-VsatProgressRenderer | Should -Be 'plain'
        $out = & {
            Update-VsatProgress -Message 'Collecting vsphere.vms (ep-vc01)'
            Complete-VsatStep -Status ok -Count 22
            Update-VsatProgress -Message 'Collecting nsx.gfw (ep-nsx01)'
            Complete-VsatStep -Status denied
        } 6>&1 | ForEach-Object { "$_" }
        $out.Count | Should -Be 2
        $out[0] | Should -Match '^\s+ok\s+vsphere\.vms \(ep-vc01\)\s+22 objects\s+\S+$'
        $out[1] | Should -Match '^\s+DENIED\s+nsx\.gfw \(ep-nsx01\)\s+\S+$'
        ($out -join '') | Should -Not -Match "[\x1b\r]"
    }
    It 'Write-VsatTimingTable prints Total last' {
        Update-VsatProgress -Message 'Connecting to vc01.example.local'
        Update-VsatProgress -Message 'Collecting vsphere.hosts (ep-vc01)'
        Complete-VsatStep -Count 5
        $lines = @(Write-VsatTimingTable 6>&1 | ForEach-Object { "$_" } | Where-Object { $_.Trim() })
        $lines[0] | Should -Match 'Step timings'
        $lines[2] | Should -Match '5 objects'
        $lines[-1] | Should -Match '^\s+Total\s+\S+$'
    }
    It 'Write-VsatTimingTable prints nothing when quiet' {
        Update-VsatProgress -Message 'a'; Complete-VsatStep
        $script:VsatQuiet = $true
        @(Write-VsatTimingTable 6>&1).Count | Should -Be 0
    }
}

Describe 'CLI integration' {
    BeforeAll {
        # Task 4 replaces this with the shell under test (Windows PowerShell 5.1 job).
        if (-not $script:Shell) { $script:Shell = 'pwsh' }
        $script:Base = Join-Path ([IO.Path]::GetTempPath()) ('vsat-prog-' + [guid]::NewGuid())
        $d = Join-Path $script:Base 'demo'
        $script:DemoOut = & $script:Shell -NoProfile -File $script:VsatScript -Demo -Cli -NoBrowser -OutputPath $d 6>&1 2>&1 | Out-String
        $script:DemoLines = @($script:DemoOut -split "`r?`n" | Where-Object { $_.Trim() })
    }
    AfterAll { Remove-Item -LiteralPath $script:Base -Recurse -Force -ErrorAction SilentlyContinue }
    BeforeEach { Initialize-VsatProgress; $script:OldQuiet = $script:VsatQuiet }
    AfterEach { Stop-VsatProgressRenderer; $script:VsatQuiet = $script:OldQuiet }

    It 'Progress output is plain when redirected' {
        $script:DemoOut | Should -Not -Match ([char]27)
        $script:DemoOut | Should -Not -Match "`r(?!`n)"
    }
    It 'prints step timings before the receipt' {
        $t = [array]::FindIndex([string[]]$script:DemoLines, [Predicate[string]] { param($l) $l -match '^\s*Step timings$' })
        $r = [array]::FindIndex([string[]]$script:DemoLines, [Predicate[string]] { param($l) $l -match 'Receipt: ' })
        $t | Should -BeGreaterOrEqual 0
        $t | Should -BeLessThan $r
        $script:DemoLines[-1] | Should -Match 'Receipt: '
        $script:DemoLines[$r - 1] | Should -Match '^\s+Total\s+\S+$'
    }
    It 'demo shows the loaded-evidence step' {
        $script:DemoOut | Should -Match 'Loaded synthetic lab evidence \(no collection\)'
        $script:DemoOut | Should -Match '(?m)^\s+ok\s+Evaluating rules\s+\S+$'
    }
    It 'renderer stops when collection throws' {
        $script:VsatQuiet = $false
        $pp = $ProgressPreference
        $out = Join-Path $script:Base 'abort'
        $cred = [pscredential]::new('u', (ConvertTo-SecureString 'x' -AsPlainText -Force))
        Mock Get-VsatConsoleMode { 'live' }
        Mock Invoke-VsatLiveCollection { throw 'boom' }
        $text = Invoke-VsatMain -A @{ Cli = $true; Server = @('vc01.test'); Credential = $cred; NsxDeclaredAbsent = $true; OutputPath = $out } 6>&1 | Out-String
        Should -Invoke Get-VsatConsoleMode -Times 1
        $script:VsatProgress.renderer | Should -BeNullOrEmpty
        $ProgressPreference | Should -Be $pp
        $text | Should -Match 'Collection aborted: boom'
    }
    It 'renderer stops on a fatal error' {
        $script:VsatQuiet = $false
        $out = Join-Path $script:Base 'fatal'
        Mock Get-VsatConsoleMode { 'live' }
        Mock Complete-VsatRun { throw 'fatal' }
        { Invoke-VsatMain -A @{ Demo = $true; Cli = $true; OutputPath = $out } 6>$null } | Should -Throw '*fatal*'
        Should -Invoke Get-VsatConsoleMode -Times 1
        $script:VsatProgress.renderer | Should -BeNullOrEmpty
    }
    It 'collect-only times the package writing as its own step' {
        $ev = Get-TestEvidence
        Update-VsatProgress -Message 'Collecting vsphere.vms (ep-vc01)'
        [void](Write-VsatCollectOnly -Evidence $ev -OutputDir (Join-Path $script:Base 'co'))
        $script:VsatProgress.steps[-1].label | Should -Be 'Collecting vsphere.vms (ep-vc01)'
        $script:VsatProgress.current.label | Should -Be 'Writing evidence package'
    }
    It 'a failed connect is recorded as failed' {
        Mock Connect-VsatVSphere { throw 'No such host is known' }
        $cred = [pscredential]::new('u', (ConvertTo-SecureString 'x' -AsPlainText -Force))
        $ev = New-VsatEvidence -Mode live -Scope $null
        [void](Connect-VsatTarget -Evidence $ev -Target @{ type = 'vcenter'; address = 'nohost.test'; credential = $cred })
        $script:VsatProgress.steps[-1].label | Should -Be 'Connecting to nohost.test'
        $script:VsatProgress.steps[-1].status | Should -Be 'failed'
    }
    It 'a failed connect still counts its collector steps' {
        Mock Connect-VsatVSphere { throw 'No such host is known' }
        $cred = [pscredential]::new('u', (ConvertTo-SecureString 'x' -AsPlainText -Force))
        $ev = New-VsatEvidence -Mode live -Scope $null
        Invoke-VsatLiveCollection -Evidence $ev -Targets @(@{ type = 'vcenter'; address = 'nohost.test'; credential = $cred })
        $script:VsatProgress.step | Should -Be 7
        $script:VsatProgress.totalSteps | Should -Be 7
    }
    It 'step counter never exceeds total with Hyper-V import' {
        $out = Join-Path $script:Base 'hyperv'
        $fx = Join-Path $script:RepoRoot 'tests/fixtures/hyperv-collector.json'
        [void](Invoke-VsatMain -A @{ Cli = $true; HyperVEvidence = @($fx); NsxDeclaredAbsent = $true; OutputPath = $out } 6>$null)
        $script:VsatProgress.step | Should -BeGreaterThan 0
        $script:VsatProgress.step | Should -BeLessOrEqual $script:VsatProgress.totalSteps
    }
    It 'counts rules as items while evaluating' {
        Initialize-VsatProgress
        $ev = Get-TestEvidence
        [void](Invoke-VsatRules -Evidence $ev -ProfileName standard)
        $script:VsatProgress.current.label | Should -BeNullOrEmpty -Because 'Invoke-VsatRules opens no step itself'
        $script:VsatProgress.items | Should -Be @((Get-VsatRulePack).rules).Count
        $script:VsatProgress.item | Should -Be $script:VsatProgress.items
    }
}
