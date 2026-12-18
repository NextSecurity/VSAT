<#
.SYNOPSIS
    Seeded synthetic estate for the v3 benchmark (tests/Perf.Tests.ps1). Three sites, each a
    collected vSphere estate (vCenter with permissions, clusters, hosts, VMs) plus imported
    facility, identity, backup and firewall records. Returns the evidence object.
.DESCRIPTION
    -Assets is the exact evidence asset count and -Edges the exact twin edge count (New-VsatTwin):
    every relationship end is an asset, so the twin adds no unknown nodes. The same seed and sizes
    give the same evidence on Windows PowerShell 5.1 and PowerShell 7 (System.Random, not
    Get-Random). Only example names. Call it with '&', never dot-source it: it loads
    src/20-Model.ps1, whose registries must not replace a loaded vsat.ps1's.
#>
[CmdletBinding()]
param([int]$Seed = 20261217, [int]$Assets = 10000, [int]$Edges = 100000)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src/10-Util.ps1')
. (Join-Path $root 'src/20-Model.ps1')
$script:VsatVersion = (Get-Content -Raw (Join-Path $root 'build/version.json') | ConvertFrom-Json).version

$rng = [System.Random]::new($Seed)
$utc = '2026-12-17T00:00:00Z'
$scope = [ordered]@{
    zones = @(
        [ordered]@{ name = 'Web'; match = 'name:web-*' }, [ordered]@{ name = 'App'; match = 'name:app-*' }
        [ordered]@{ name = 'Data'; match = 'name:db-*' }, [ordered]@{ name = 'Management'; match = 'name:mgmt-*' }
    )
    criticalAssets = @([ordered]@{ match = 'name:db-*'; criticality = 'high' })
}
$ev = New-VsatEvidence -Mode fixture -Scope $scope
$ev.run.id = '00000000-0000-4000-8000-00000000be17'
$ev.run.startedUtc = $utc; $ev.run.endedUtc = $utc; $ev.run.status = 'complete'

# The Add-VsatAsset / Add-VsatRelationship shapes, built inline: parameter binding per call is the
# slow part at 100 000 relationships.
function New-SynAsset([string]$Id, [string]$Type, [string]$Name, [string]$Endpoint, $Props, $Facts, $Prov, $Site) {
    $a = [ordered]@{
        id = $Id; type = $Type; name = $Name; endpoint = $Endpoint; version = ''; build = ''; site = $Site; zone = $null; tags = @()
        criticality = $null; criticalitySource = $null; observedUtc = $utc
        props = $(if ($Props) { $Props } else { [ordered]@{} }); facts = $(if ($Facts) { $Facts } else { [ordered]@{} })
    }
    if ($Prov) { $a.provenance = $Prov }
    $ev.assets.Add($a)
    return $a
}
function New-SynImport([string]$Ns, [string]$Kind, $Record, [string]$Site) {
    $prov = [ordered]@{ sourceId = $Ns; recordId = $Record.id; collectedUtc = $utc; validUntil = $null; confidence = 'imported'; owner = 'facilities'; approvedBy = 'change-board' }
    $null = New-SynAsset "import:${Ns}:$($Record.id)" $Kind $(if ($Record.name) { $Record.name } else { $Record.id }) "import:$Ns" $null ([ordered]@{ import = [ordered]@{ status = 'ok'; value = $Record } }) $prov $Site
    return "import:${Ns}:$($Record.id)"
}
function Add-SynRel([string]$Source, [string]$Target, [string]$Type, [string]$Ns) {
    if ($Ns) {
        $rec = [ordered]@{ id = "$Type-$($ev.relationships.Count)"; from = $Source; to = $Target; type = $Type }
        $props = [ordered]@{ sourceId = $Ns; recordId = $rec.id; collectedUtc = $utc; validUntil = $null; confidence = 'imported'; owner = 'facilities'; approvedBy = 'change-board'; record = $rec }
        $ev.relationships.Add([ordered]@{ source = $Source; target = $Target; type = $Type; provenance = "import:$Ns"; confidence = 'observed'; props = $props })
    }
    else { $ev.relationships.Add([ordered]@{ source = $Source; target = $Target; type = $Type; provenance = 'vsat'; confidence = 'observed'; props = [ordered]@{} }) }
}
function New-SynGuid { $b = [byte[]]::new(16); $rng.NextBytes($b); return ([guid]::new($b)).ToString() }
function Get-SynPick([int]$Count, [int]$Max) {
    # $Count distinct indexes in [0, $Max), in pick order.
    $seen = @{}; $out = [System.Collections.Generic.List[int]]::new()
    while ($out.Count -lt $Count) { $i = $rng.Next($Max); if (-not $seen.ContainsKey($i)) { $seen[$i] = $true; $out.Add($i) } }
    return $out.ToArray()
}

$sites = @('a', 'b', 'c')
$vmTiers = @('web', 'app', 'db', 'mgmt')
for ($si = 0; $si -lt 3; $si++) {
    $s = $sites[$si]
    $last = $si -eq 2
    $siteAssets = if ($last) { $Assets - 2 * [math]::Floor($Assets / 3) } else { [math]::Floor($Assets / 3) }
    $siteEdges = if ($last) { $Edges - 2 * [math]::Floor($Edges / 3) } else { [math]::Floor($Edges / 3) }
    # Per-site sizes scale with the asset count (60 hosts per site at 10 000 assets); VMs take the rest.
    $nHost = [math]::Max(2, [int][math]::Floor($siteAssets * 0.018))
    $nPdu = [math]::Max(2, [int][math]::Floor($nHost / 2)); $nCrac = [math]::Max(1, [int][math]::Floor($nHost / 10))
    $nSvc = 2 * $nHost; $nVault = [math]::Max(1, [int][math]::Floor($nHost / 10)); $nGrp = [math]::Max(2, [int][math]::Floor($nHost / 3))
    $nGroup = [int][math]::Floor($nPdu / 2)
    $rules = @(
        @('deny', 'Web', 'Management', 'any'), @('allow', 'App', 'Data', '5432'), @('deny', 'Web', 'Data', 'any'), @('allow', 'Management', 'any', 'any')
        @('allow', 'Web', 'App', '443'), @('deny', 'any', 'Management', 'any'), @('allow', 'Data', 'Data', 'any'), @('deny', 'any', 'any', 'any')
    )
    $fixed = 1 + 2 + $nHost * 2 + $nPdu + $nCrac + $nSvc + $nVault + $nGrp + $rules.Count + $vmTiers.Count + 1 + $nGroup
    $nVm = $siteAssets - $fixed
    if ($nVm -lt 2 * $nHost) { throw "-Assets $Assets is too small for three sites (need at least $(3 * ($fixed + 2 * $nHost)))" }
    $E = 'ep-vc{0:d2}' -f ($si + 1)
    $ns = "fac-$s"
    $ep = [ordered]@{ id = $E; type = 'vcenter'; address = "vc-$s.example.local"; status = 'collected'; product = 'VMware vCenter Server'; version = '8.0.3'; build = '24322831'; instanceUuid = (New-SynGuid); apiVersion = '8.0.3.0'; errors = [System.Collections.Generic.List[string]]::new() }
    $ev.scope.endpoints.Add($ep)
    $ev.collection.collectors.Add([ordered]@{ name = 'vsphere-inventory'; endpoint = $E; status = 'ok'; startedUtc = $utc; endedUtc = $utc; objectCount = $nVm + $nHost + 3; error = $null; affects = @() })
    $ev.collection.collectors.Add([ordered]@{ name = "import:$ns"; endpoint = "import:$ns"; status = 'ok'; startedUtc = $utc; endedUtc = $utc; objectCount = $fixed - 3 - $nHost; error = $null; affects = @() })

    # Collected: vCenter (with permissions), two clusters, hosts, VMs.
    $perms = [System.Collections.Generic.List[object]]::new()
    $perms.Add([ordered]@{ principal = 'EXAMPLE\vi-admins'; role = 'Admin'; entity = 'Datacenters'; entityId = 'Folder-group-d1'; propagate = $true; isGroup = $true })
    for ($p = 1; $p -le 12; $p++) { $perms.Add([ordered]@{ principal = ('EXAMPLE\ops-{0}-{1:d2}' -f $s, $p); role = 'Admin'; entity = "cl-$s-$($p % 2)"; entityId = "ClusterComputeResource-domain-c$($p % 2)"; propagate = $true; isGroup = $false }) }
    $vc = New-SynAsset "${E}:root" 'vcenter' "vc-$s.example.local" $E ([ordered]@{ product = 'VMware vCenter Server'; instanceUuid = $ep.instanceUuid; rootFolder = 'group-d1' }) ([ordered]@{ permissions = [ordered]@{ status = 'ok'; value = $perms.ToArray() } }) $null $s
    for ($c = 0; $c -lt 2; $c++) { $null = New-SynAsset "${E}:domain-c$c" 'cluster' "cl-$s-$c" $E $null $null $null $s; Add-SynRel $vc.id "${E}:domain-c$c" 'contains' $null }
    $hosts = [string[]]@(for ($h = 0; $h -lt $nHost; $h++) {
            $id = '{0}:host-{1:d3}' -f $E, $h
            $null = New-SynAsset $id 'host' ('mgmt-esx-{0}-{1:d3}' -f $s, $h) $E ([ordered]@{ uuid = (New-SynGuid) }) $null $null $s
            Add-SynRel "${E}:domain-c$($h % 2)" $id 'contains' $null
            $id
        })
    $vms = [string[]]@(for ($v = 0; $v -lt $nVm; $v++) {
            $id = '{0}:vm-{1:d5}' -f $E, $v
            $null = New-SynAsset $id 'vm' ('{0}-{1}-{2:d5}' -f $vmTiers[$v % 4], $s, $v) $E ([ordered]@{ instanceUuid = (New-SynGuid); powerState = 'poweredOn' }) $null $null $s
            Add-SynRel $id $hosts[$rng.Next($nHost)] 'runs-on' $null
            $id
        })

    # Imported facility, identity, backup and firewall records.
    $null = New-SynImport $ns 'site' ([ordered]@{ id = "site-$s"; name = "Site $($s.ToUpperInvariant())" }) $s
    foreach ($z in 'Web', 'App', 'Data', 'Management') { $null = New-SynImport $ns 'zone' ([ordered]@{ id = "zone-$($z.ToLowerInvariant())"; name = $z }) $s }
    $pdus = [string[]]@(for ($i = 0; $i -lt $nPdu; $i++) { New-SynImport $ns 'pdu' ([ordered]@{ id = ('pdu-{0:d2}' -f $i); site = $s }) $s })
    $cracs = [string[]]@(for ($i = 0; $i -lt $nCrac; $i++) { New-SynImport $ns 'hvac' ([ordered]@{ id = ('crac-{0:d2}' -f $i); site = $s }) $s })
    $vaults = [string[]]@(for ($i = 0; $i -lt $nVault; $i++) { New-SynImport $ns 'backup-vault' ([ordered]@{ id = ('vault-{0:d2}' -f $i); zone = 'Data'; site = $s }) $s })
    $grps = [string[]]@(for ($i = 0; $i -lt $nGrp; $i++) { New-SynImport $ns 'identity-group' ([ordered]@{ id = ('grp-{0:d2}' -f $i); site = $s }) $s })
    for ($i = 0; $i -lt $nGroup; $i++) { $null = New-SynImport $ns 'redundancy-group' ([ordered]@{ id = ('pdu-pair-{0:d2}' -f $i); mode = 'any'; members = @($pdus[2 * $i], $pdus[2 * $i + 1]) }) $s }
    for ($i = 0; $i -lt $rules.Count; $i++) { $r = $rules[$i]; $null = New-SynImport $ns 'firewall-rule' ([ordered]@{ id = ('rule-{0:d2}' -f ($i + 1)); action = $r[0]; from = $r[1]; to = $r[2]; port = $r[3] }) $s }
    $crit = @('critical', 'high', 'medium', 'low')
    $svcs = [string[]]@(for ($i = 0; $i -lt $nSvc; $i++) { New-SynImport $ns 'service' ([ordered]@{ id = ('svc-{0:d3}' -f $i); criticality = $crit[$i % 4]; rto = $(if ($i % 3) { '4h' }); rpo = $(if ($i % 3) { '1h' }) }) $s })
    $bmcs = [string[]]@(for ($h = 0; $h -lt $nHost; $h++) { New-SynImport $ns 'bmc' ([ordered]@{ id = ('bmc-{0:d3}' -f $h); zone = 'Management'; serial = ('SN-{0}-{1:d5}' -f $s.ToUpperInvariant(), $h) }) $s })

    # Imported edges. Hosts on even indexes sit on a declared PDU pair, odd ones on an undeclared pair.
    $n = 0
    for ($h = 0; $h -lt $nHost; $h++) {
        Add-SynRel $bmcs[$h] $hosts[$h] 'manages' $ns
        Add-SynRel $pdus[$h % $nPdu] $hosts[$h] 'feeds-power' $ns
        Add-SynRel $pdus[($h + 1) % $nPdu] $hosts[$h] 'feeds-power' $ns
        Add-SynRel $cracs[$h % $nCrac] $hosts[$h] 'cools' $ns
        $n += 4
    }
    foreach ($svc in $svcs) { foreach ($i in (Get-SynPick ([math]::Min(10, $nVm)) $nVm)) { Add-SynRel $svc $vms[$i] 'depends' $ns; $n++ } }
    for ($v = 0; $v -lt $nVm; $v++) { Add-SynRel $vms[$v] $vaults[$v % $nVault] 'backed-up-by' $ns; $n++ }
    $targets = [string[]]@($vms + $hosts)
    foreach ($g in $grps) { foreach ($i in (Get-SynPick ([math]::Min(100, $targets.Count)) $targets.Count)) { Add-SynRel $g $targets[$i] 'authorized-for' $ns; $n++ } }
    # Twin edges so far: runs-on (one per VM) plus the imported ones. Observed flows fill the rest.
    $flows = $siteEdges - $nVm - $n
    if ($flows -lt 0) { throw "-Edges $Edges is too small for -Assets $Assets (site $s needs $($nVm + $n) before flows)" }
    $pairs = @{}
    while ($pairs.Count -lt $flows) {
        $a = $rng.Next($nVm); $b = $rng.Next($nVm)
        if ($a -eq $b -or $pairs.ContainsKey("$a>$b")) { continue }
        $pairs["$a>$b"] = $true
        Add-SynRel $vms[$a] $vms[$b] 'observed-flow' $ns
    }
}
return $ev
