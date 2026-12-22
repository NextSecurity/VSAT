BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Ast = [System.Management.Automation.Language.Parser]::ParseFile($script:VsatScript, [ref]$null, [ref]$null)
}

Describe 'Default audit makes only approved session/read operations' {
    It 'uses only allowlisted VMware PowerCLI cmdlets' {
        $allowed = @('Get-View', 'Get-VIPermission', 'Get-VIRole', 'Get-VIEvent', 'Get-EsxCli', 'Get-VMHost', 'Get-Cluster', 'Get-VsanClusterConfiguration', 'Connect-VIServer', 'Disconnect-VIServer', 'Get-PowerCLIConfiguration', 'Set-PowerCLIConfiguration', 'Get-AdvancedSetting')
        $vmwareVerbs = '^(Set|New|Remove|Start|Stop|Restart|Move|Update|Invoke|Add|Install|Mount|Dismount|Enable|Disable|Suspend|Resume|Export|Import|Copy)-(VM|VMHost|Cluster|Datastore|VirtualSwitch|VirtualPortGroup|VDSwitch|VDPortgroup|Snapshot|AdvancedSetting|VIPermission|VIRole|Esx|HardDisk|NetworkAdapter|Folder|Datacenter|Template|Vsan|Tag|ResourcePool|Nsx|Cis)'
        $cmds = $script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ }
        $mutating = @($cmds | Where-Object { $_ -match $vmwareVerbs -and $allowed -notcontains $_ })
        $mutating | Should -BeNullOrEmpty
        @($cmds | Where-Object { $_ -in @('Invoke-VMScript', 'Set-VMHostAdvancedConfiguration', 'Set-AdvancedSetting') }) | Should -BeNullOrEmpty
    }
    It 'never changes PowerCLI configuration outside the current session scope' {
        $calls = $script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Set-PowerCLIConfiguration' }, $true)
        @($calls).Count | Should -BeGreaterThan 0
        foreach ($c in $calls) { $c.Extent.Text | Should -Match '-Scope Session' }
    }
    It 'invokes no mutating vSphere API methods' {
        $members = $script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true) | ForEach-Object { $_.Member.Extent.Text }
        $deny = '^(Reconfig|Update|Set|Remove|Destroy|Create|Move|Rename|Register|Unregister|Power|Reset|Shutdown|Reboot|Enter|Exit|Apply|Revert|Relocate|Clone|Mark|Upgrade|Install|Uninstall|Refresh|Rescan|Change|Add|Delete)[A-Z]'
        $allowedNames = @('Add', 'AddRange', 'AddAccessRule', 'AppendChar', 'Append', 'AppendLine', 'SetAccessRuleProtection', 'SetVariable', 'AddScript', 'Remove', 'RemoveAt', 'SetEnvironmentVariable', 'CreateHandler', 'AddDays', 'CreateEntry', 'CreateRunspace', 'AddHours', 'AddMinutes')
        $hits = @($members | Where-Object { $_ -cmatch $deny -and $allowedNames -notcontains $_ } | Select-Object -Unique)
        $hits | Should -BeNullOrEmpty
    }
    It 'reads change history only through Get-VIEvent, bounded by -Start and -MaxSamples (2.4)' {
        $vi = @($script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -match '-VIEvent$|-VIEventCollector|EventHistoryCollector' }, $true))
        $vi.Count | Should -BeGreaterThan 0
        foreach ($c in $vi) { $c.GetCommandName() | Should -Be 'Get-VIEvent'; $c.Extent.Text | Should -Match '-Start'; $c.Extent.Text | Should -Match '-MaxSamples' }
        # No event collector objects are created or rewound (CreateCollectorForEvents, RewindCollector, ...).
        $members = $script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true) | ForEach-Object { $_.Member.Extent.Text }
        @($members | Where-Object { $_ -match 'Collector|PostEvent|LogUserEvent' }) | Should -BeNullOrEmpty
    }
    It 'allowlists only read-only esxcli namespaces' {
        foreach ($ns in $script:VsatEsxcliAllowed) { $ns | Should -Match '\.(get|list)$' }
        { Invoke-VsatEsxcli -EsxCli ([pscustomobject]@{}) -Namespace 'system.maintenanceMode.set' } | Should -Throw '*read-only guard*'
    }
}

Describe 'REST read-only guard' {
    It 'allows GET' { { Assert-VsatRestAllowed -Method GET -Path '/policy/api/v1/infra/segments?cursor=abc' } | Should -Not -Throw }
    It 'allows only the session allowlist for non-GET' {
        { Assert-VsatRestAllowed -Method POST -Path '/api/session/create' } | Should -Not -Throw
        { Assert-VsatRestAllowed -Method DELETE -Path '/api/session' } | Should -Not -Throw
    }
    It 'rejects <Method> <Path>' -ForEach @(
        @{ Method = 'POST'; Path = '/policy/api/v1/infra/domains/default/security-policies/x' }
        @{ Method = 'PATCH'; Path = '/policy/api/v1/infra/segments/web' }
        @{ Method = 'PUT'; Path = '/api/v1/node/aaa/auth-policy' }
        @{ Method = 'DELETE'; Path = '/policy/api/v1/infra/tier-1s/t1' }
        @{ Method = 'POST'; Path = '/api/v1/traceflows' }
        @{ Method = 'GET'; Path = '/api/../etc/passwd' }
        @{ Method = 'GET'; Path = 'https://evil.example/api' }
        @{ Method = 'GET'; Path = '//evil.example/api' }
    ) { { Assert-VsatRestAllowed -Method $Method -Path $Path } | Should -Throw '*read-only guard*' }
    It 'does not follow redirects and does not use a proxy' {
        if (Initialize-VsatTls) {
            $h = $script:VsatTlsType::CreateHandler($null, $false, $null)
            $h.AllowAutoRedirect | Should -BeFalse
            $h.UseProxy | Should -BeFalse
            $h.ServerCertificateCustomValidationCallback | Should -BeNullOrEmpty   # OS trust store validation
        }
    }
    It 'a skip handler has a callback and leaves ServicePointManager alone' {
        if (Initialize-VsatTls) {
            $h = $script:VsatTlsType::CreateHandler($null, $true, [string[]]::new(1))
            $h.ServerCertificateCustomValidationCallback | Should -Not -BeNullOrEmpty
            [Net.ServicePointManager]::ServerCertificateValidationCallback | Should -BeNullOrEmpty
        }
    }
    It 'requires a well-formed SHA-256 pin' {
        { Register-VsatPins @('nsx01.example.local=abc') } | Should -Throw
        { Register-VsatPins @(('nsx01.example.local=' + ('ab' * 32))) } | Should -Not -Throw
    }
    It 'accepts several pins as one comma-joined string (pwsh -File via VSAT.cmd) and stays strict' {
        # Loads Register-VsatPins from src/ so the test does not depend on a rebuilt vsat.ps1.
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:RepoRoot 'src/30-Transport.ps1'), [ref]$null, [ref]$null)
        . ([scriptblock]::Create($ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Register-VsatPins' }, $true).Extent.Text))
        $script:VsatPins = @{}
        Register-VsatPins @("vc01.example.local=$('ab' * 32), NSX01.example.local=$('cd' * 32)")
        $script:VsatPins['vc01.example.local'] | Should -Be ('ab' * 32)
        $script:VsatPins['nsx01.example.local'] | Should -Be ('cd' * 32)
        { Register-VsatPins @("vc01.example.local=$('ab' * 32),nsx01.example.local=abc") } | Should -Throw '*Invalid -TrustedThumbprint*'
    }
}

Describe 'Change-history reads stay read-only (2.4)' {
    It 'Hyper-V collector reads event logs only with Get-WinEvent (no clearing, no limits changed)' {
        $s = $script:VsatHyperVCollector
        $s | Should -Match 'Get-WinEvent'
        $s | Should -Not -Match '(?i)Clear-EventLog|Remove-EventLog|Limit-EventLog|Write-EventLog|New-EventLog|wevtutil|Set-WinEvent'
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($s, [ref]$null, [ref]$null)
        $cmds = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ } | Select-Object -Unique)
        @($cmds | Where-Object { $_ -like '*WinEvent*' -or $_ -like '*EventLog*' }) | Should -Be @('Get-WinEvent')
    }
    It 'KVM collector only stats files, reads package logs and runs last (no writes)' {
        $code = ($script:VsatKvmCollector -split "`n" | Where-Object { $_ -notmatch '^\s*#' }) -join "`n"
        $code | Should -Match "stat -c '%Y %n'"
        $code | Should -Match 'last -F -w'
        $code | Should -Not -Match '(^|[^2&])>\s*[/\w]'
        $code | Should -Not -Match '\b(touch|truncate|logrotate|lastb -|utmpdump -r|journalctl --(vacuum|rotate))\b'
        # Package logs are read with head/awk/tail only.
        @($code -split "`n" | Where-Object { $_ -match 'dnf\.rpm\.log|apt/history\.log' }) | ForEach-Object { $_ | Should -Not -Match '\b(sed -i|rm|mv|cp|tee)\b' }
    }
    It 'NSX change entries need no new API call (GET-only allowlist unchanged; audit-log POST refused)' {
        { Assert-VsatRestAllowed -Method POST -Path '/api/v1/administration/audit-logs' } | Should -Throw '*read-only guard*'
    }
}

Describe 'Platform collector scripts use only allowlisted read commands' {
    It 'the Hyper-V collector calls only allowlisted read cmdlets' {
        $allowed = @('Get-CimInstance', 'Get-Cluster', 'Get-ClusterNode', 'Get-Command', 'Get-HotFix', 'Get-ItemProperty', 'Get-LocalGroupMember', 'Get-NetFirewallProfile', 'Get-Service',
            'Get-SmbServerConfiguration', 'Get-SmbShare', 'Get-SmbShareAccess', 'Get-Tpm', 'Get-VM', 'Get-VMAssignableDevice', 'Get-VMComPort', 'Get-VMDvdDrive', 'Get-VMFirmware',
            'Get-VMGpuPartitionAdapter', 'Get-VMHardDiskDrive', 'Get-VMHost', 'Get-VMHostAssignableDevice', 'Get-VMHostPartitionableGpu', 'Get-VMIntegrationService', 'Get-VMNetworkAdapter',
            'Get-VMNetworkAdapterVlan', 'Get-VMPartitionableGpu', 'Get-VMReplicationServer', 'Get-VMSecurity', 'Get-VMSnapshot', 'Get-VMSwitch', 'Get-VMSwitchExtension',
            'Confirm-SecureBootUEFI', 'ConvertTo-Json', 'ForEach-Object', 'Where-Object', 'Sort-Object', 'F',
            'Get-WinEvent', 'W')   # W wraps Get-WinEvent for the 2.4 change history
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($script:VsatHyperVCollector, [ref]$null, [ref]$null)
        $cmds = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Select-Object -Unique)
        @($cmds | Where-Object { $null -eq $_ }) | Should -BeNullOrEmpty -Because 'every command is named literally (no dynamic invocation)'
        @($cmds | Where-Object { $_ -notin $allowed }) | Should -BeNullOrEmpty
    }
    It 'the KVM collector runs only allowlisted read commands, virsh only through the read-only alias' {
        $allowed = @('awk', 'basename', 'cat', 'command', 'date', 'dpkg-query', 'echo', 'getenforce', 'getent', 'grep', 'head', 'hostname', 'id', 'last', 'ls', 'lspci', 'mokutil', 'netstat', 'nvidia-smi', 'od', 'printf', 'readlink', 'rpm', 'sec', 'sed', 'ss', 'stat', 'systemctl', 'tail', 'uname')
        $keywords = @('if', 'then', 'else', 'fi', 'for', 'in', 'do', 'done', 'export')
        $code = @($script:VsatKvmCollector -split "`n" | Where-Object { $_ -notmatch '^\s*#' }) -join "`n"
        $code = [regex]::Replace($code, "'[^']*'", "''")   # quoted arguments are data, not commands
        $words = foreach ($seg in [regex]::Split($code, '\n|;|\|\||&&|\||\$\(|\(|\)|\bthen\b|\bdo\b|\belse\b')) {
            $t = ($seg.Trim() -replace '^!\s*', '')
            if ($t) { ($t -split '\s+')[0] }
        }
        $named = @($words | Where-Object { $_ -match '^[a-z][a-z0-9_-]*$' -and $_ -notin $keywords } | Select-Object -Unique)
        @($named | Where-Object { $_ -notin $allowed }) | Should -BeNullOrEmpty
        @($words | Where-Object { $_ -like 'virsh*' }) | Should -BeNullOrEmpty -Because 'virsh runs only as $V (virsh --readonly)'
        $code | Should -Match 'V="virsh --readonly -c qemu:///system"'
        foreach ($m in [regex]::Matches($code, '\bsystemctl\s+\S+')) { $m.Value | Should -Be 'systemctl is-active' }
    }
}
