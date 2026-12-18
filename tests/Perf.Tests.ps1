BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Gen = Join-Path $script:RepoRoot 'build/New-SyntheticEstate.ps1'
}

Describe 'Synthetic estate generator (Task 18)' {
    It 'is deterministic and gives exactly the requested asset and twin edge counts' {
        $a = & $script:Gen -Assets 600 -Edges 3000
        $b = & $script:Gen -Assets 600 -Edges 3000
        (ConvertTo-VsatJson $a) | Should -BeExactly (ConvertTo-VsatJson $b)
        $a.assets.Count | Should -Be 600
        $t = New-VsatTwin -Evidence $a
        $t.totals.nodes | Should -Be 600
        $t.totals.edges | Should -Be 3000
        @($t.gaps).Count | Should -Be 0
        @($t.redundancyGroups).Count | Should -BeGreaterThan 0
        (& $script:Gen -Seed 1 -Assets 600 -Edges 3000 | ForEach-Object { ConvertTo-VsatJson $_ }) | Should -Not -BeExactly (ConvertTo-VsatJson $a)
    }
}

# The R81 benchmark: 10 000 assets, 100 000 twin edges, target 60 s and 2 GB. Opt-in with
# VSAT_PERF=1 (the workflow_dispatch 'perf' CI job sets it); local numbers on a loaded machine are
# not valid. Targets are recorded in perf.json, never asserted: a miss is disclosed, not hidden.
Describe 'Benchmark: 10 000 assets, 100 000 twin edges (R81)' -Tag 'Perf' -Skip:(-not $env:VSAT_PERF) {
    It 'measures the twin, one scenario and the blast radius, then the full analysis, and writes perf.json' {
        $proc = { $p = [Diagnostics.Process]::GetCurrentProcess(); $p.Refresh(); $p }
        # PeakWorkingSet64 is 0 where the OS does not report it (macOS); the working set sampled after
        # each step is the floor then, and peakSource says which one was used.
        $mem = @{ sampled = 0L; reported = 0L }
        $sec = [ordered]@{}
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $step = {
            param([string]$Name)
            $sec[$Name] = [math]::Round($sw.Elapsed.TotalSeconds, 2)
            $p = & $proc; $mem.sampled = [math]::Max($mem.sampled, $p.WorkingSet64); $mem.reported = $p.PeakWorkingSet64
            $sw.Restart()
        }
        $peak = { [math]::Max($mem.sampled, $mem.reported) }
        $wsStart = (& $proc).WorkingSet64

        $ev = & $script:Gen
        & $step 'generate'
        $wsGenerated = (& $proc).WorkingSet64

        # The pipeline's own preparation (Invoke-VsatAnalysisPipeline), then the measured steps.
        $script:VsatAssetIndex = @{}; foreach ($a in $ev.assets) { $script:VsatAssetIndex[$a.id] = $a }
        [void](Update-VsatNsxDiscovery -Evidence $ev)
        Invoke-VsatCorrelation -Evidence $ev
        $ev.nsx.correlated = $true
        Set-VsatScopeAnnotations -Evidence $ev
        $ctx = New-VsatRuleContext -Evidence $ev -ProfileName 'standard'
        & $step 'prepare'
        $graph = New-VsatSecurityGraph -Context $ctx -Findings @()
        & $step 'graph'
        $blast = Get-VsatBlastRadius -Graph $graph -Context $ctx
        & $step 'blastRadius'
        $twin = New-VsatTwin -Evidence $ev
        & $step 'twin'
        # One host, one CRAC (cools ten hosts and their guests) and one imported deny rule: the
        # dependency fixed point and the control-loss loop both run.
        $scenario = [ordered]@{ id = 'bench'; title = 'One host, one CRAC and one firewall rule'; assumptions = @(); remove = @(
                [ordered]@{ nodeId = 'ep-vc01:host-000' }, [ordered]@{ nodeId = 'import:fac-a:crac-00' }, [ordered]@{ control = 'import:fac-a:rule-01' }) }
        $sc = Invoke-VsatScenario -Twin $twin -Blast $blast -Scenario $scenario -Evidence $ev
        & $step 'scenario'
        $peakStages = & $peak
        # Rule evaluation alone (the pipeline's first and, at this size, largest step), then released.
        $findingCount = @((Invoke-VsatRules -Evidence $ev -ProfileName 'standard').findings).Count
        & $step 'rules'
        [GC]::Collect()

        # The whole analysis as a run does it: rules, graph, blast radius, twin, scenario, ATT&CK coverage.
        $script:VsatScenarioRun = @{ evidence = $ev; file = [ordered]@{ format = 'vsat-scenario/1'; sha256 = 'synthetic'; scenarios = @($scenario) } }
        try { $results = Invoke-VsatAnalysisPipeline -Evidence $ev } finally { $script:VsatScenarioRun = $null }
        & $step 'analysisPipeline'
        $peakAll = & $peak
        # The plan overlay (Task 11) on its own, with the pipeline's inputs; it is bounded by planBudgetMs.
        $plan = New-VsatPlan -Results $results -Evidence $ev -Twin $twin -Context $ctx
        & $step 'plan'

        $memory = if ($PSVersionTable.PSEdition -eq 'Core') { [GC]::GetGCMemoryInfo().TotalAvailableMemoryBytes } else { [long](Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory }
        $planSum = [math]::Round($sec.twin + $sec.scenario + $sec.blastRadius, 2)
        $runSc = @($results.analysis.scenarios.scenarios)[0]
        $perf = [ordered]@{
            format = 'vsat-perf/1'
            runner = [ordered]@{ os = [Environment]::OSVersion.VersionString; psEdition = $PSVersionTable.PSEdition; psVersion = $PSVersionTable.PSVersion.ToString(); cpuCount = [Environment]::ProcessorCount; memoryBytes = $memory }
            estate = [ordered]@{ seed = 20261217; assets = $ev.assets.Count; relationships = $ev.relationships.Count; twinNodes = $twin.totals.nodes; twinEdges = $twin.totals.edges; graphNodes = $graph.nodes.Count; graphEdges = $graph.edges.Count; crowns = @($graph.crowns).Count; findings = $findingCount }
            seconds = $sec
            planSumSeconds = $planSum
            workingSetBytes = [ordered]@{ start = $wsStart; afterGenerate = $wsGenerated; peakAfterStages = $peakStages; peakAfterPipeline = $peakAll; peakSource = $(if ($mem.reported) { 'PeakWorkingSet64' } else { 'sampled after each step (the OS reports no peak)' }) }
            blastRadius = [ordered]@{ truncated = [bool]$blast.bounds.truncated; elapsedMs = $blast.bounds.elapsedMs; entries = @($blast.entries).Count; paths = @($blast.paths).Count; pathsFound = $blast.bounds.pathsFound; boundsNotes = @($blast.notes | Where-Object { $_ -match 'bounds hit' }) }
            scenario = [ordered]@{ truncated = [bool]$sc.truncated; affected = @($sc.affected).Count; modeled = @($sc.modeled) }
            plan = [ordered]@{ items = @($plan.items).Count; notes = @($plan.notes); pipelineItems = @($results.analysis.plan.items).Count }
            pipelineScenario = [ordered]@{ truncated = [bool]$runSc.truncated; modeled = @($runSc.modeled) }
            pipelineBlastTruncated = [bool]$results.analysis.blastRadius.bounds.truncated
            targets = [ordered]@{
                seconds = 60; bytes = 2GB
                planStepsWithinSeconds = ($planSum -le 60); pipelineWithinSeconds = ($sec.analysisPipeline -le 60)
                peakWithinBytes = ($peakAll -le 2GB)
                note = 'planStepsWithinSeconds = New-VsatTwin + one Invoke-VsatScenario + Get-VsatBlastRadius (plan Task 18); pipelineWithinSeconds = the whole Invoke-VsatAnalysisPipeline. Peak working set is the whole test process, Pester included. A step that stopped on its time budget reports truncated.'
            }
        }
        $out = if ($env:VSAT_PERF_OUT) { $env:VSAT_PERF_OUT } else { Join-Path $TestDrive 'perf.json' }
        [IO.File]::WriteAllText($out, (ConvertTo-VsatJson $perf))
        Write-Host (ConvertTo-VsatJson $perf)

        # The steps did real work at the requested size (a budget stop is recorded above, not hidden).
        $twin.totals.nodes | Should -BeGreaterOrEqual 10000
        $twin.totals.edges | Should -BeGreaterOrEqual 100000
        @($graph.crowns).Count | Should -BeGreaterThan 0
        @($blast.paths).Count | Should -BeGreaterThan 0
        @($sc.affected).Count | Should -BeGreaterThan 0
        (@($sc.modeled) -join ' | ') | Should -Match 'entry point\(s\) once import:fac-a:rule-01 is removed|time budget'
        @($results.findings).Count | Should -BeGreaterThan 0
    }
}
