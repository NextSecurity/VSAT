BeforeAll { . (Join-Path $PSScriptRoot 'TestHelpers.ps1') }
Describe 'Failed reads' {
    BeforeEach { Reset-VsatProblems; $script:VsatLog.Clear(); $script:VsatAccountNames.Clear() }
    It 'logs one line with the fact, asset, operation and status' {
        $ev = New-VsatEvidence -Mode live
        $ep = Add-VsatEndpoint -Evidence $ev -Type nsx -Address 'nsx01.test'
        $a = Add-VsatAsset -Evidence $ev -Id 'nsx01.test:mgr' -Type nsx-manager -Endpoint $ep.id
        $ex = [System.Exception]::new('HTTP 403 Forbidden'); $ex.Data['vsat.operation'] = 'GET /policy/api/v1/infra/settings/firewall/security/intrusion-services/cluster-configs'
        try { throw $ex } catch { Set-VsatFact -Asset $a -Name 'idps' -Status denied -Value $null -ErrorMessage $_.Exception.Message -ErrorRecord $_ }
        $script:VsatLog[-1].message | Should -Match '^Read idps on nsx01\.test:mgr denied: GET /policy/api/v1/infra/settings/firewall/security/intrusion-services/cluster-configs: HTTP 403 Forbidden$'
        $script:VsatLog[-1].level | Should -Be 'debug'
        $script:VsatProblems.Count | Should -Be 0
    }
    It 'names the cmdlet when the error has no REST operation' {
        $ev = New-VsatEvidence -Mode live; $ep = Add-VsatEndpoint -Evidence $ev -Type vcenter -Address 'vc01.test'
        $a = Add-VsatAsset -Evidence $ev -Id 'h1' -Type esxi -Endpoint $ep.id
        try { Get-Item -LiteralPath (Join-Path $TestDrive 'no-such-file') -ErrorAction Stop } catch { Set-VsatFact -Asset $a -Name 'acceptance' -Status error -Value $null -ErrorMessage $_.Exception.Message -ErrorRecord $_ }
        $script:VsatLog[-1].message | Should -Match '^Read acceptance on h1 error: Get-Item: '
    }
    It 'never logs unsupported reads' {
        $ev = New-VsatEvidence -Mode live; $ep = Add-VsatEndpoint -Evidence $ev -Type nsx -Address 'n'; $a = Add-VsatAsset -Evidence $ev -Id 'a' -Type x -Endpoint $ep.id
        Set-VsatFact -Asset $a -Name 'f' -Status unsupported -Value $null -ErrorMessage 'HTTP 404'
        $script:VsatLog.Count | Should -Be 0
    }
    It 'stops listing after 200 lines and says so once' {
        $ev = New-VsatEvidence -Mode live; $ep = Add-VsatEndpoint -Evidence $ev -Type vcenter -Address 'vc01.test'
        1..500 | ForEach-Object { $a = Add-VsatAsset -Evidence $ev -Id "h$_" -Type esxi -Endpoint $ep.id; Set-VsatFact -Asset $a -Name 'acceptance' -Status denied -Value $null -ErrorMessage 'NoPermission' }
        @($script:VsatLog | Where-Object { $_.message -like 'Read *' }).Count | Should -Be 200
        @($script:VsatLog | Where-Object { $_.message -like '*further failed reads are counted, not listed*' }).Count | Should -Be 1
        Add-VsatReadProblems -Evidence $ev
        $script:VsatProblems.Count | Should -Be 1
        $script:VsatProblems[0].facts.count | Should -Be 500
    }
    It 'adds one role problem per endpoint with the count and fact names' {
        $ev = New-VsatEvidence -Mode live; $ep = Add-VsatEndpoint -Evidence $ev -Type vcenter -Address 'vc01.test'
        1..12 | ForEach-Object { $a = Add-VsatAsset -Evidence $ev -Id "h$_" -Type esxi -Endpoint $ep.id; Set-VsatFact -Asset $a -Name 'acceptance' -Status denied -Value $null -ErrorMessage 'NoPermission' }
        Add-VsatReadProblems -Evidence $ev
        $script:VsatProblems.Count | Should -Be 1
        $p = $script:VsatProblems[0]; $p.id | Should -Be 'role'; $p.target | Should -Be 'vc01.test'; $p.facts.count | Should -Be 12
        $t = (Format-VsatDiagnosis -Blocks (Get-VsatDiagnosis -Problems @($p) -A @{ Server = @('vc01.test'); Cli = $true })) -join "`n"
        $t | Should -MatchExactly ' 1\. vCenter vc01\.test: 12 reads were refused'
        $t | Should -Match 'acceptance'
        $t | Should -Match 'docs/privileges\.md'
        $t | Should -Match 'UNKNOWN'
        # R3: the first step is the lookup, never "grant Read-only" (that role may already be in place)
        ($t -split "`n" | Where-Object { $_ -match '^\s+1\. ' } | Select-Object -Skip 1 -First 1) | Should -Match 'privileges\.md'
        $t | Should -Match '-Server vc01\.test -Cli'
    }
    It 'keeps the connect-time role wording for a problem with other facts' {
        $p = [ordered]@{ phase = 'connect'; target = 'vc01.test'; targetType = 'vcenter'; message = 'NoPermission'; text = 'NoPermission'; facts = @{ sha256 = 'ab' } }
        $b = @(Get-VsatDiagnosis -Problems @($p) -A @{ Server = @('vc01.test'); Cli = $true })[0]
        $b.title | Should -Match 'missing read rights'
    }
    It 'says "1 read was refused" for a single read' {
        $ev = New-VsatEvidence -Mode live; $ep = Add-VsatEndpoint -Evidence $ev -Type nsx -Address 'nsx01.test'
        $a = Add-VsatAsset -Evidence $ev -Id 'm' -Type nsx-manager -Endpoint $ep.id; Set-VsatFact -Asset $a -Name 'idps' -Status denied -Value $null -ErrorMessage 'HTTP 403'
        Add-VsatReadProblems -Evidence $ev
        ((Format-VsatDiagnosis -Blocks (Get-VsatDiagnosis -Problems @($script:VsatProblems) -A @{ Cli = $true })) -join "`n") | Should -Match '1 read was refused'
    }
    It 'adds one problem for failed reads that matches the catalog by the first error' {
        $ev = New-VsatEvidence -Mode live; $ep = Add-VsatEndpoint -Evidence $ev -Type nsx -Address 'nsx01.test'
        $a = Add-VsatAsset -Evidence $ev -Id 'm' -Type nsx-manager -Endpoint $ep.id
        Set-VsatFact -Asset $a -Name 'idps' -Status error -Value $null -ErrorMessage 'The operation has timed out.'
        Set-VsatFact -Asset $a -Name 'natRules' -Status error -Value $null -ErrorMessage 'The operation has timed out.'
        Add-VsatReadProblems -Evidence $ev
        $script:VsatProblems.Count | Should -Be 1
        $script:VsatProblems[0].message | Should -Be '2 reads failed. The first error: The operation has timed out.'
        (Get-VsatDiagnosis -Problems @($script:VsatProblems) -A @{ Cli = $true })[0].id | Should -Be 'timeout'
    }
    It 'keeps the account name out of the read line' {
        Register-VsatAccountName 'CORP\jdoe-adm'
        $ev = New-VsatEvidence -Mode live; $ep = Add-VsatEndpoint -Evidence $ev -Type vcenter -Address 'vc01.test'
        $a = Add-VsatAsset -Evidence $ev -Id 'h1' -Type esxi -Endpoint $ep.id
        Set-VsatFact -Asset $a -Name 'acceptance' -Status denied -Value $null -ErrorMessage 'Permission to perform this operation was denied for CORP\jdoe-adm. NoPermission'
        $script:VsatLog[-1].message | Should -Not -Match 'jdoe'
    }
    It 'tells a replay user to ask the customer instead of granting the role' {
        $ev = New-VsatEvidence -Mode replay; $ep = Add-VsatEndpoint -Evidence $ev -Type nsx -Address 'nsx01.test'
        $a = Add-VsatAsset -Evidence $ev -Id 'm' -Type nsx-manager -Endpoint $ep.id; Set-VsatFact -Asset $a -Name 'idps' -Status denied -Value $null -ErrorMessage 'HTTP 403'
        Add-VsatReadProblems -Evidence $ev
        $t = (Format-VsatDiagnosis -Blocks (Get-VsatDiagnosis -Problems @($script:VsatProblems) -A @{ Replay = 'a.vsat.zip' })) -join "`n"
        $t | Should -Match 'Ask the customer'
        $t | Should -Not -Match '-Replay'
    }
    It 'counts reads in evidence read back from JSON (replay)' {
        $ev = New-VsatEvidence -Mode live; $ep = Add-VsatEndpoint -Evidence $ev -Type nsx -Address 'nsx01.test'
        $a = Add-VsatAsset -Evidence $ev -Id 'm' -Type nsx-manager -Endpoint $ep.id
        Set-VsatFact -Asset $a -Name 'idps' -Status denied -Value $null -ErrorMessage 'HTTP 403'
        Set-VsatFact -Asset $a -Name 'natRules' -Status denied -Value $null -ErrorMessage 'HTTP 403'
        Reset-VsatProblems
        $back = ConvertFrom-Json (ConvertTo-VsatJson $ev)
        Add-VsatReadProblems -Evidence $back
        $script:VsatProblems.Count | Should -Be 1
        $script:VsatProblems[0].message | Should -Be '2 reads were refused'
    }
    It 'adds nothing for the demo lab, through the whole pipeline' {
        $ev = Get-VsatDemoEvidence
        [void](Get-TestResults $ev)
        Add-VsatReadProblems -Evidence $ev
        $script:VsatProblems.Count | Should -Be 0
    }
    It 'keeps target host names out of the redacted package log' {
        # Same steps as Write-VsatOutputs -Redact (log copy, then Get-VsatRedactedCopy), on a small lab so it stays fast.
        $ev = New-VsatEvidence -Mode live; $ep = Add-VsatEndpoint -Evidence $ev -Type vcenter -Address 'vc01.corp.test'
        $h = Add-VsatAsset -Evidence $ev -Id "$($ep.id):host-1" -Name 'esx01.corp.test' -Type host -Endpoint $ep.id
        Set-VsatFact -Asset $h -Name 'acceptance' -Status denied -Value $null -ErrorMessage 'NoPermission on vc01.corp.test for esx01.corp.test'
        Add-VsatReadProblems -Evidence $ev
        $ev.collection.log = @(Get-VsatLogCopy)
        (($ev.collection.log | ForEach-Object { $_.message }) -join "`n") | Should -Match 'vc01\.corp\.test'
        $red = Get-VsatRedactedCopy -Evidence $ev -Results ([ordered]@{})
        $log = @($red.evidence.collection.log)
        @($log | Where-Object { $_.message -like 'Read *' }).Count | Should -Be 1
        $after = ($log | ForEach-Object { $_.message }) -join "`n"
        $after | Should -Not -Match 'vc01\.corp\.test'
        $after | Should -Not -Match 'esx01\.corp\.test'
    }
}

Describe 'Evaluator errors' {
    BeforeEach { Reset-VsatProblems; $script:VsatLog.Clear() }
    It 'logs an evaluator error once per rule with a detail block, and prints one block for many rules' {
        # src/60-RuleEngine.ps1 throws "Evaluator ... not found" for a script check with no evaluator.
        # Pester cannot Mock a command that does not exist, so no Mock here (R13).
        $ev = New-VsatEvidence -Mode live; $ep = Add-VsatEndpoint -Evidence $ev -Type nsx -Address 'nsx01.test'
        $a1 = Add-VsatAsset -Evidence $ev -Id 'a1' -Type x -Endpoint $ep.id; $a2 = Add-VsatAsset -Evidence $ev -Id 'a2' -Type x -Endpoint $ep.id
        $rule = { param($id) [ordered]@{ id = $id; title = $id; severity = 'low'; domain = 'nsx'; check = [ordered]@{ type = 'script'; name = 'VsatNoSuchEvaluator' } } }
        $ctx = @{ profile = 'standard' }
        $f = @(Invoke-VsatRuleOnAsset -Rule (& $rule 'T-1') -Asset $a1 -Context $ctx)
        [void](Invoke-VsatRuleOnAsset -Rule (& $rule 'T-1') -Asset $a2 -Context $ctx)
        [void](Invoke-VsatRuleOnAsset -Rule (& $rule 'T-2') -Asset $a1 -Context $ctx)
        $f[0].result | Should -Be 'ERROR'
        @($script:VsatLog | Where-Object { $_.marker }).Count | Should -Be 2          # one per rule
        @($script:VsatLog | Where-Object { $_.detail }).Count | Should -Be 2
        $b = @(Get-VsatDiagnosis -Problems @($script:VsatProblems) -A @{ Cli = $true })
        $b.Count | Should -Be 1                                                        # one 'evaluator' block
        $b[0].id | Should -Be 'evaluator'
        $b[0].markers.Count | Should -Be 2
        ($b[0].steps -join "`n") | Should -Match '-Replay'
    }
}
