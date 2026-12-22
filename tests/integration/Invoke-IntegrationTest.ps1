<#
.SYNOPSIS
    Live-protocol integration test: VSAT against govmomi vcsim (vSphere API simulator) and a
    mock NSX Manager, over TLS with per-endpoint certificate pinning.
.DESCRIPTION
    Requires: vcsim binary, python3, openssl, and PowerCLI (VMware.VimAutomation.Core) either
    installed or in -ModulesPath. Verifies real PowerCLI/REST code paths that fixture tests
    cannot: property paths, pagination, session handling, redirect refusal, error
    classification, read-only behavior and secret hygiene. A simulator is not a real lab;
    passing this test does not establish product support for any vSphere/NSX version.

    -LabOnly starts the same simulated vCenter and mock NSX Manager, prints a ready-to-run
    VSAT command, runs no assertions and keeps both running until Enter. -LabClusters,
    -LabHosts (per cluster) and -LabVms (per resource pool) size the vcsim inventory, so
    the real collectors have enough objects for progress and ETA to show. Simulated data only.
.EXAMPLE
    ./tests/integration/Invoke-IntegrationTest.ps1 -VcsimPath ./vcsim -ModulesPath ./pcli -LabOnly -LabClusters 2 -LabHosts 6 -LabVms 10
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$VcsimPath,
    [string]$ModulesPath,
    # vSphere API version the simulator reports (vcsim -api-version), e.g. 8.0.3.0 or 9.0.0.0.
    [string]$ApiVersion,
    [switch]$KeepWorkDir,
    [switch]$LabOnly,
    [ValidateRange(1, 64)][int]$LabClusters = 2,
    [ValidateRange(1, 64)][int]$LabHosts = 2,
    [ValidateRange(1, 500)][int]$LabVms = 2,
    [string]$WorkDir = (Join-Path ([IO.Path]::GetTempPath()) ('vsat-it-' + [guid]::NewGuid().ToString('N')))
)
$ErrorActionPreference = 'Stop'
# The test asserts the default size (5 hosts), so sizing applies to the lab only.
if (-not $LabOnly -and @($PSBoundParameters.Keys) -match '^Lab') { throw '-LabClusters, -LabHosts and -LabVms need -LabOnly.' }
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
$failures = [System.Collections.Generic.List[string]]::new()
function Assert-It([bool]$Condition, [string]$Message) { if ($Condition) { Write-Host "  PASS $Message" -ForegroundColor Green } else { Write-Host "  FAIL $Message" -ForegroundColor Red; $failures.Add($Message) } }

$vc = $null; $mock = $null
try {
    Copy-Item (Join-Path $PSScriptRoot 'nsx_mock.py') $WorkDir
    & openssl req -x509 -newkey rsa:2048 -nodes -keyout (Join-Path $WorkDir 'key.pem') -out (Join-Path $WorkDir 'cert.pem') -days 2 -subj '/CN=127.0.0.1' -addext 'subjectAltName=IP:127.0.0.1' 2>$null
    $vcArgs = @('-l', '127.0.0.1:18989', '-dc', '1', '-cluster', $LabClusters, '-host', $LabHosts, '-vm', $LabVms, '-standalone-host', '1', '-pod', '0', '-ds', '2', '-pg', '2')
    if ($ApiVersion) { $vcArgs += @('-api-version', $ApiVersion) }
    $vc = Start-Process -FilePath $VcsimPath -ArgumentList $vcArgs -PassThru -RedirectStandardOutput (Join-Path $WorkDir 'vcsim.log') -RedirectStandardError (Join-Path $WorkDir 'vcsim.err')
    $mock = Start-Process -FilePath python3 -ArgumentList 'nsx_mock.py', '18443' -WorkingDirectory $WorkDir -PassThru -RedirectStandardOutput (Join-Path $WorkDir 'mock.out') -RedirectStandardError (Join-Path $WorkDir 'mock.err')
    # A larger -LabOnly inventory takes vcsim longer to build than a fixed sleep allows.
    foreach ($port in 18989, 18443) {
        for ($i = 0; $i -lt 120; $i++) {
            $tcp = [Net.Sockets.TcpClient]::new()
            try { $tcp.Connect('127.0.0.1', $port); break } catch { Start-Sleep -Milliseconds 500 } finally { $tcp.Dispose() }
        }
    }

    $app = Join-Path $WorkDir 'app'
    New-Item -ItemType Directory -Force $app | Out-Null
    Copy-Item (Join-Path $root 'vsat.ps1') $app
    if ($ModulesPath) { Copy-Item -Recurse $ModulesPath (Join-Path $app 'modules') }

    . (Join-Path $root 'vsat.ps1') -LibraryMode
    $fpVc = (Get-VsatCertificateInfo -HostName '127.0.0.1:18989').sha256
    $fpNsx = (Get-VsatCertificateInfo -HostName '127.0.0.1:18443').sha256
    $out = Join-Path $WorkDir 'out'
    $script = @"
$(if ($LabOnly) { "Write-Host 'Simulated lab (govmomi vcsim + mock NSX Manager). No real infrastructure.' -ForegroundColor Yellow" })
`$c = New-Object System.Management.Automation.PSCredential('user', (ConvertTo-SecureString 'pass' -AsPlainText -Force))
`$n = New-Object System.Management.Automation.PSCredential('auditor', (ConvertTo-SecureString 'S3cret!pw' -AsPlainText -Force))
& '$app/vsat.ps1' -Cli -Server 127.0.0.1:18989 -NsxServer 127.0.0.1:18443 -Credential `$c -NsxCredential `$n -TrustedThumbprint '127.0.0.1:18989=$fpVc','127.0.0.1:18443=$fpNsx' $(if (-not $LabOnly) { '-Redact' }) -OutputPath '$out'
exit `$LASTEXITCODE
"@
    Set-Content -Path (Join-Path $WorkDir 'run.ps1') -Value $script
    if ($LabOnly) {
        Write-Host "Simulated lab (govmomi vcsim + mock NSX Manager). No real infrastructure." -ForegroundColor Yellow
        Write-Host "vcsim: $LabClusters cluster(s) x $LabHosts host(s), $LabVms VM(s) per resource pool, plus 1 standalone host"
        Write-Host "Pins: 127.0.0.1:18989=$fpVc"
        Write-Host "      127.0.0.1:18443=$fpNsx"
        Write-Host "Run VSAT against the lab from another terminal (output goes to $out):"
        Write-Host "  pwsh -NoProfile -File '$(Join-Path $WorkDir 'run.ps1')'"
        Read-Host 'Press Enter to stop the lab' | Out-Null
        Write-Host "Lab stopped. Work dir kept: $WorkDir"
        return
    }
    & pwsh -NoProfile -File (Join-Path $WorkDir 'run.ps1') *> (Join-Path $WorkDir 'vsat.out')
    $exit = $LASTEXITCODE
    Write-Host "VSAT exit code: $exit"
    $r = Get-Content -Raw (Join-Path $out 'results.json') | ConvertFrom-Json
    $ev = Get-Content -Raw (Join-Path $out 'evidence.json') | ConvertFrom-Json

    Assert-It ($exit -eq 2) 'exit code 2 (incomplete: simulator lacks esxcli/NSX scope)'
    Assert-It (@($ev.scope.endpoints | Where-Object { $_.status -in @('collected', 'partial') }).Count -eq 2) 'both endpoints collected'
    foreach ($c in 'vsphere.vcenter', 'vsphere.inventory', 'vsphere.hosts', 'vsphere.vds', 'vsphere.datastores', 'vsphere.vms', 'nsx.manager', 'nsx.networking', 'nsx.groups', 'nsx.dfw', 'nsx.inventory') {
        $rec = @($ev.collection.collectors | Where-Object { $_.name -eq $c })[0]
        Assert-It ($rec -and $rec.status -eq 'ok') "collector $c ok ($($rec.status) $($rec.error))"
    }
    Assert-It (@($ev.assets | Where-Object { $_.type -eq 'host' }).Count -eq 5) 'five simulated hosts inventoried'
    $vcRoot = @($ev.assets | Where-Object { $_.type -eq 'vcenter' })[0]
    Assert-It ($null -ne $vcRoot -and $vcRoot.props.apiType -eq 'VirtualCenter') 'target recognized as vCenter (ApiType VirtualCenter)'
    if ($ApiVersion) {
        $vcEp = @($ev.scope.endpoints | Where-Object { $_.address -eq '127.0.0.1:18989' })[0]
        Assert-It ($vcEp.apiVersion -eq $ApiVersion) "vCenter reports API version $ApiVersion ($($vcEp.apiVersion))"
    }
    $hostsWithFacts = @($ev.assets | Where-Object { $_.type -eq 'host' -and $_.facts.services.status -eq 'ok' -and $_.facts.firewall.status -eq 'ok' -and $_.facts.advanced.status -eq 'ok' })
    Assert-It ($hostsWithFacts.Count -eq 5) 'every vCenter-managed host has services/firewall/advanced facts with status ok'
    Assert-It (@($ev.assets | Where-Object { $_.type -eq 'vm' }).Count -ge 6) 'simulated VMs inventoried'
    Assert-It (@($ev.assets | Where-Object { $_.type -eq 'nsx-group' }).Count -eq 3) 'paginated NSX groups (3 over 2 pages)'
    $f = { param($id, $name) @($r.findings | Where-Object { $_.ruleId -eq $id -and (-not $name -or $_.assetName -eq $name) })[0] }
    Assert-It ((& $f 'NSX-DFW-ANYANY' 'any-any').result -eq 'FAIL') 'any-any allow rule detected'
    Assert-It ((& $f 'NSX-DFW-EMPTY-GROUP' 'to-empty').result -eq 'FAIL') 'rule referencing empty realized group detected'
    Assert-It ((& $f 'NSX-DFW-DEFAULT').result -eq 'PASS') 'default DROP rule recognized'
    Assert-It ((& $f 'NSX-NAT-BYPASS').result -eq 'FAIL') 'NAT firewall bypass detected'
    Assert-It ((& $f 'NSX-IDS').result -eq 'UNKNOWN') '403 classified as UNKNOWN (not PASS)'
    $mgr = @($ev.assets | Where-Object { $_.type -eq 'nsx-manager' })[0]
    Assert-It ($mgr.facts.ntp.status -eq 'error' -and $mgr.facts.ntp.error -match 'redirect') 'credential-bearing redirect refused'
    Assert-It ($mgr.facts.federation.status -eq 'unsupported') '404 classified as unsupported'
    Assert-It (($r.coverage.domains | Where-Object { $_.id -eq 'nsx' }).state -eq 'PARTIAL') 'out-of-scope compute manager => NSX PARTIAL'
    $log = Get-Content -Raw (Join-Path $WorkDir 'requests.log')
    Assert-It ($log -notmatch 'MUTATION') 'no mutating API calls reached NSX'
    Assert-It ($log -match 'POST /api/session/destroy') 'NSX session logged out'
    $leak = @(Get-ChildItem -Recurse -File $out | Where-Object { $_.Extension -ne '.zip' -and (Get-Content -Raw $_.FullName) -match [regex]::Escape('S3cret!pw') })
    Assert-It ($leak.Count -eq 0) 'NSX password absent from every output'
    Assert-It (-not ((Get-Content -Raw (Join-Path $WorkDir 'vsat.out')) -match [regex]::Escape('S3cret!pw'))) 'NSX password absent from console output'
    Assert-It ((Get-Content -Raw (Join-Path $out 'report.html')) -notmatch '<script>alert\(1\)</script>') 'hostile NSX segment name not rendered as markup'
    Assert-It (@($ev.scope.endpoints | Where-Object { $_.certificateCheck -eq 'pinned' }).Count -eq 2) 'pinned run records certificateCheck pinned for both endpoints'

    # Same lab without pins: -SkipCertificateCheck, then neither pins nor the switch.
    $runAgain = {
        param([string]$Name, [string]$Extra)
        $o = Join-Path $WorkDir $Name
        Set-Content -Path (Join-Path $WorkDir "$Name.ps1") -Value @"
`$c = New-Object System.Management.Automation.PSCredential('user', (ConvertTo-SecureString 'pass' -AsPlainText -Force))
`$n = New-Object System.Management.Automation.PSCredential('auditor', (ConvertTo-SecureString 'S3cret!pw' -AsPlainText -Force))
& '$app/vsat.ps1' -Cli -Server 127.0.0.1:18989 -NsxServer 127.0.0.1:18443 -Credential `$c -NsxCredential `$n $Extra -OutputPath '$o'
exit `$LASTEXITCODE
"@
        & pwsh -NoProfile -File (Join-Path $WorkDir "$Name.ps1") *> (Join-Path $WorkDir "$Name.out")
        return @{ exit = $LASTEXITCODE; dir = $o; console = (Get-Content -Raw (Join-Path $WorkDir "$Name.out")) }
    }
    $sk = & $runAgain 'skip' '-SkipCertificateCheck'
    Write-Host "VSAT exit code (skip run): $($sk.exit)"
    $skEv = Get-Content -Raw (Join-Path $sk.dir 'evidence.json') | ConvertFrom-Json
    $skVc = @($skEv.scope.endpoints | Where-Object { $_.address -eq '127.0.0.1:18989' })[0]
    $skNsx = @($skEv.scope.endpoints | Where-Object { $_.address -eq '127.0.0.1:18443' })[0]
    Assert-It ($sk.exit -eq $exit) "skip run exit code matches the pinned run ($($sk.exit))"
    Assert-It ($skVc.certificateCheck -eq 'off' -and $skNsx.certificateCheck -eq 'off') 'skip run records certificateCheck off for both endpoints'
    Assert-It ($skVc.certificateSha256 -eq $fpVc) 'skip run records the vCenter fingerprint'
    Assert-It ($skNsx.certificateSha256 -eq $fpNsx) 'skip run records the NSX fingerprint'
    $skLog = Get-Content -Raw (Join-Path $sk.dir 'collection.log')
    Assert-It ($skLog -match 'Certificate checking is OFF for 127\.0\.0\.1:18989' -and $skLog -match 'Certificate checking is OFF for 127\.0\.0\.1:18443') 'collection.log has a tls warn line for each endpoint'
    Assert-It ([regex]::Matches($sk.console, 'OFF for vCenter, ESXi and NSX in this run').Count -eq 1) 'the run-wide red warning prints once'
    Assert-It ((Get-Content -Raw (Join-Path $sk.dir 'report.html')) -match '"certificateCheck":"off"') 'report.html data carries certificateCheck off'
    Assert-It (-not ($sk.console -match [regex]::Escape('S3cret!pw'))) 'NSX password absent from the skip run console'

    $no = & $runAgain 'nocheck' ''
    $noEv = Get-Content -Raw (Join-Path $no.dir 'evidence.json') | ConvertFrom-Json
    Assert-It (@($noEv.scope.endpoints | Where-Object { $_.status -eq 'failed' -and $_.certificateCheck -eq 'trust-store' }).Count -eq 2) 'no pin, no switch: both endpoints fail with certificateCheck trust-store'
    $ts = @((Get-Content -Raw (Join-Path $no.dir 'troubleshooting.txt')) -split '\r?\n')
    $pinAt = [array]::FindIndex([string[]]$ts, [Predicate[string]] { param($l) $l -match 'vsat\S* .*-TrustedThumbprint' })
    $skipLines = @($ts | Where-Object { $_ -match 'vsat\S* .*-SkipCertificateCheck' })
    Assert-It ($skipLines.Count -eq 1 -and $pinAt -ge 0 -and [array]::IndexOf($ts, $skipLines[0]) -gt $pinAt) 'troubleshooting.txt: one -SkipCertificateCheck command, after the -TrustedThumbprint command'
}
finally {
    foreach ($p in @($vc, $mock)) { if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }
}
if ($failures.Count) { Write-Host "$($failures.Count) integration assertion(s) failed. Work dir: $WorkDir" -ForegroundColor Red; exit 1 }
Write-Host 'Integration test passed.' -ForegroundColor Green
if (-not $KeepWorkDir) { Remove-Item -Recurse -Force $WorkDir -ErrorAction SilentlyContinue }
exit 0
