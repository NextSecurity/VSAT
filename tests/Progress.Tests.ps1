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
    }
    It 'Get-VsatEta waits for 3 items or 1 s before guessing' {
        Get-VsatEta -Elapsed ([TimeSpan]::FromMilliseconds(500)) -Item 2 -Items 10 | Should -BeNullOrEmpty
        Get-VsatEta -Elapsed ([TimeSpan]::FromMilliseconds(600)) -Item 3 -Items 10 | Should -Be ([TimeSpan]::FromMilliseconds(1400))
        Get-VsatEta -Elapsed ([TimeSpan]::FromSeconds(2)) -Item 1 -Items 10 | Should -Be ([TimeSpan]::FromSeconds(18))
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
        # Item 15 is in progress, so 14 items took the 7 s since the first count.
        $line = Format-VsatProgressLine -Step @{ label = 'Collecting vsphere.vms (ep-vc01)'; item = 15; items = 22 } -Done 7 -Total 14 -Elapsed ([TimeSpan]::FromSeconds(9)) -ItemElapsed ([TimeSpan]::FromSeconds(7)) -Width 200 -Ascii
        $line | Should -Match '^ . vsphere\.vms \(ep-vc01\)  \[#+-+\]  15/22  0:09  ETA 0:04  step 7/14$'
    }
    It 'Format-VsatProgressLine says elapsed when there is no ETA yet' {
        $line = Format-VsatProgressLine -Step @{ label = 'Collecting vsphere.vms (ep-vc01)'; item = 2; items = 22 } -Done 7 -Total 14 -Elapsed ([TimeSpan]::FromSeconds(3)) -ItemElapsed ([TimeSpan]::FromMilliseconds(200)) -Width 200 -Ascii
        $line | Should -Match '  2/22  0:03 elapsed  step 7/14$'
    }
    It 'Format-VsatProgressLine keeps the bar at <Width> columns: <Label>' -ForEach @(
        foreach ($w in 80, 100) { foreach ($l in 'Collecting vsphere.hosts (ep-vc01)', 'Collecting vsphere.vms (ep-vc01)', 'Collecting nsx.groups (ep-nsx01)', 'Evaluating rules') { @{ Width = $w; Label = $l } } }
    ) {
        $line = Format-VsatProgressLine -Step @{ label = $Label; item = 120; items = 201 } -Done 14 -Total 14 -Elapsed ([TimeSpan]'00:10:05') -ItemElapsed ([TimeSpan]'00:10:00') -Width $Width -Ascii
        $line.Length | Should -BeLessOrEqual ($Width - 1)
        $line | Should -Match '\[[#-]+\]  120/201  10:05  ETA \d+:\d\d  step 14/14$'
    }
    It 'Format-VsatProgressLine drops the bar, then the label, never the counts' {
        $long = Format-VsatProgressLine -Step @{ label = ('a' * 200); item = 14; items = 22 } -Done 7 -Total 14 -Elapsed ([TimeSpan]::FromSeconds(7)) -ItemElapsed ([TimeSpan]::FromSeconds(7)) -Width 80 -Ascii
        $long.Length | Should -BeLessOrEqual 79
        $long | Should -Not -Match '\['
        $long | Should -Match '  14/22  0:07  ETA 0:04  step 7/14$'
    }
    It 'the ETA clock starts when the first item is done, not at the step start' {
        Update-VsatProgress -Message 'Collecting vsphere.hosts (ep-vc01)'
        Start-Sleep -Milliseconds 300
        Update-VsatProgress -Item 1 -Items 10
        $script:VsatProgress.current.itemWatch | Should -BeNullOrEmpty -Because 'item 1 carries warm-up time'
        Update-VsatProgress -Item 2 -Items 10
        $w = $script:VsatProgress.current.itemWatch
        $w.ElapsedMilliseconds | Should -BeLessThan 300
        $script:VsatProgress.current.itemBase | Should -Be 1
        Update-VsatProgress -Item 3 -Items 10
        $script:VsatProgress.current.itemWatch | Should -Be $w
    }
    It 'Format-VsatProgressLine counts items from the ETA clock start' {
        # Clock started at item 2 (1 done); item 5 in progress, so 3 items took 3 s; 6 remain.
        $line = Format-VsatProgressLine -Step @{ label = 'h'; item = 5; items = 10; itemBase = 1 } -Done 1 -Total 2 -Elapsed ([TimeSpan]::FromSeconds(8)) -ItemElapsed ([TimeSpan]::FromSeconds(3)) -Width 200 -Ascii
        $line | Should -Match '  5/10  0:08  ETA 0:06  step 1/2$'
    }
    It 'Format-VsatLabel truncates long labels with ...' {
        Format-VsatLabel -Label 'short' -Width 10 | Should -BeExactly 'short'
        Format-VsatLabel -Label ('a' * 12) -Width 10 | Should -BeExactly 'aaaaaaa...'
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
    It 'log and step lines print from the main thread while live' {
        # Write-Host on the main thread is what *> and Start-Transcript capture.
        Mock Get-VsatConsoleMode { 'live' }
        Mock Write-Host { }
        Start-VsatProgressRenderer | Should -Be 'live'
        $script:VsatProgress.renderer | Should -Not -BeNullOrEmpty
        Write-VsatLog -Message 'x'
        Should -Invoke Write-Host -Exactly -Times 1 -ParameterFilter { "$Object" -eq '[vsat] x' }
        Update-VsatProgress -Message 'Collecting vsphere.vms (ep-vc01)'
        Complete-VsatStep -Count 2
        Should -Invoke Write-Host -Exactly -Times 1 -ParameterFilter { "$Object" -match 'vsphere\.vms \(ep-vc01\)\s+2 objects' }
        $script:VsatProgress.gate.CurrentCount | Should -Be 1
        Stop-VsatProgressRenderer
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
    It 'step lines keep their columns for labels over 40 characters' {
        Mock Get-VsatConsoleMode { 'plain' }
        Start-VsatProgressRenderer | Should -Be 'plain'
        $out = @(& {
            Update-VsatProgress -Message 'Loaded synthetic lab evidence (no collection)'; Complete-VsatStep -Count 5
            Update-VsatProgress -Message 'Evaluating rules'; Complete-VsatStep -Count 5
            Update-VsatProgress -Message ('x' * 80); Complete-VsatStep -Count 5
        } 6>&1 | ForEach-Object { "$_" })
        $cols = @($out | ForEach-Object { $_.IndexOf('5 objects') })
        $cols | Select-Object -Unique | Should -HaveCount 1
        $out[2] | Should -Match 'x\.\.\. '
        $out | ForEach-Object { $_.Length | Should -BeLessOrEqual 79 }
    }
    It 'Write-VsatTimingTable sizes the label column to the longest label' {
        Update-VsatProgress -Message 'Loaded synthetic lab evidence (no collection)'; Complete-VsatStep -Count 5
        Update-VsatProgress -Message 'Evaluating rules'; Complete-VsatStep -Count 5
        $lines = @(Write-VsatTimingTable 6>&1 | ForEach-Object { "$_" } | Where-Object { $_ -match 'objects' })
        @($lines | ForEach-Object { $_.IndexOf('5 objects') } | Select-Object -Unique) | Should -HaveCount 1
        $lines[0] | Should -Match '^   Loaded synthetic lab evidence \(no collection\) +5 objects'
    }
    It 'Import-VsatPowerCli silences module-load warnings and restores the preference' {
        $before = $global:WarningPreference
        Mock Get-Command { $null } -ParameterFilter { $Name -eq 'Connect-VIServer' }
        Mock Import-Module { $global:SeenPref = $global:WarningPreference }
        Import-VsatPowerCli | Should -BeTrue
        $global:SeenPref | Should -Be 'SilentlyContinue'
        $global:WarningPreference | Should -Be $before
        Mock Import-Module { throw 'not installed' }
        Mock Write-VsatLog { }
        Import-VsatPowerCli | Should -BeFalse
        $global:WarningPreference | Should -Be $before
    }
    It 'collector warnings go to the log, not the console' {
        $ev = Get-TestEvidence
        $script:VsatQuiet = $true
        $w = @(Invoke-VsatCollector -Evidence $ev -Name 'vsphere.hosts' -Endpoint 'ep-vc01' -Script { Write-Warning 'slow host'; 3 } 3>&1)
        $w | Should -HaveCount 0
        $script:VsatProgress.steps[-1].count | Should -Be 3
        $script:VsatLog[-1].message | Should -Be 'slow host'
        $script:VsatLog[-1].level | Should -Be 'warn'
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
    It 'step counter counts analysis and writing and ends at its total (collect-only: <co>)' -TestCases @(@{ co = $false; total = 7 }, @{ co = $true; total = 2 }) {
        $out = Join-Path $script:Base "hyperv-$co"
        $fx = Join-Path $script:RepoRoot 'tests/fixtures/hyperv-collector.json'
        [void](Invoke-VsatMain -A @{ Cli = $true; HyperVEvidence = @($fx); NsxDeclaredAbsent = $true; CollectOnly = $co; OutputPath = $out } 6>$null)
        # 1 Hyper-V import, then 6 analysis and writing steps (1 package write with -CollectOnly).
        $script:VsatProgress.totalSteps | Should -Be $total
        $script:VsatProgress.step | Should -Be $total
    }
    It 'a baseline adds its comparison step to the total' {
        Get-VsatPostStepCount | Should -Be 6
        Get-VsatPostStepCount -Baseline | Should -Be 7
        Get-VsatPostStepCount -CollectOnly -Baseline | Should -Be 1
        Initialize-VsatProgress
        [void](Invoke-VsatAnalysisPipeline -Evidence (Get-TestEvidence) -BaselineEvidence (Get-TestEvidence))
        $script:VsatProgress.step | Should -Be ((Get-VsatPostStepCount -Baseline) - 1) -Because 'Complete-VsatRun adds the writing step'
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
