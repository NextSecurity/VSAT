<#
.SYNOPSIS
    Maintainer-side: generates data/attack/attack-catalog.json from MITRE's official releases.
.DESCRIPTION
    VSAT never trusts ATT&CK or ATLAS IDs from memory. This script reads the pinned MITRE ATT&CK
    Enterprise and ICS STIX 2.1 bundles and the pinned MITRE ATLAS data release, verifies all three
    files against the SHA-256 pins below, and writes a catalog of IDs, names, links and relationships
    (no descriptions): tactics, techniques and sub-techniques, mitigations, detection strategies,
    analytics, data components, ICS assets, groups, software and campaigns. tests/Attack.Tests.ps1
    fails the build if any rule, edge mapping or layer references an ID that is missing, revoked or
    deprecated here.

    The input files are downloaded once by the maintainer. They are never downloaded at runtime and
    are not committed (only the generated catalog is):
        curl -LO https://github.com/mitre-attack/attack-stix-data/releases/download/v20.1/enterprise-attack.json
        curl -LO https://github.com/mitre-attack/attack-stix-data/releases/download/v20.1/ics-attack.json
        curl -LO https://github.com/mitre-atlas/atlas-data/releases/download/v2026.09/ATLAS-2026.09.yaml

    To move to a newer release: download it, update the pins here AND the "attack" block of
    build/runtime.lock.json, re-run this script, re-check every mapping the tests flag, and record
    the reason in CHANGELOG.md.
.EXAMPLE
    pwsh -NoProfile -File build/Import-AttackCatalog.ps1 -EnterpriseStix ./enterprise-attack.json -IcsStix ./ics-attack.json -AtlasYaml ./ATLAS-2026.09.yaml
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$EnterpriseStix,
    [Parameter(Mandatory)][string]$IcsStix,
    [Parameter(Mandatory)][string]$AtlasYaml,
    [string]$Out
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $Out) { $Out = Join-Path $root 'data/attack/attack-catalog.json' }

# Pinned sources. Keep in sync with build/runtime.lock.json ("attack"); the tests compare them.
$pins = [ordered]@{
    enterprise = [ordered]@{
        version = '20.1'
        url     = 'https://github.com/mitre-attack/attack-stix-data/releases/download/v20.1/enterprise-attack.json'
        sha256  = '539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5'
    }
    ics        = [ordered]@{
        version = '20.1'
        url     = 'https://github.com/mitre-attack/attack-stix-data/releases/download/v20.1/ics-attack.json'
        sha256  = '3f6448369f9135ade84ff6437479441530d0b262f910dca991879a7146b524ff'
    }
    atlas      = [ordered]@{
        version = '2026.09'
        url     = 'https://github.com/mitre-atlas/atlas-data/releases/download/v2026.09/ATLAS-2026.09.yaml'
        sha256  = '935efa93e28294432d3e2f537eb94991ef8d1f8c58341cd360ea3321ddb66688'
    }
}
$inputs = @{ enterprise = $EnterpriseStix; ics = $IcsStix; atlas = $AtlasYaml }

function Get-Sorted($keys) { $a = [string[]]@($keys | Where-Object { $_ } | Select-Object -Unique); [Array]::Sort($a, [StringComparer]::Ordinal); return , $a }
function Get-FileSha256([string]$Path) { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
foreach ($k in $pins.Keys) {
    $h = Get-FileSha256 $inputs[$k]
    if ($h -ne $pins[$k].sha256) { throw "$k input $($inputs[$k]) has SHA-256 $h, expected the pinned $($pins[$k].sha256). Update the pins deliberately (see .DESCRIPTION)." }
}
$lock = Get-Content -Raw -LiteralPath (Join-Path $root 'build/runtime.lock.json') | ConvertFrom-Json
foreach ($k in $pins.Keys) {
    $l = $lock.attack.$k
    if (-not $l -or $l.version -ne $pins[$k].version -or $l.url -ne $pins[$k].url -or $l.sha256 -ne $pins[$k].sha256) { throw "build/runtime.lock.json attack.$k does not match the pins in this script." }
}

# ---------------------------------------------------------------- ATT&CK Enterprise + ICS (STIX 2.1)
# Domain comes from the bundle the object sits in and x_mitre_domains, never from source_name (ICS
# objects also use source_name 'mitre-attack'). Groups, software, campaigns and data components that
# appear in both bundles share one STIX ID and one ATT&CK ID; they are merged into one entry.
$domainOf = [ordered]@{ enterprise = 'enterprise-attack'; ics = 'ics-attack' }
$killChain = @{ 'enterprise-attack' = 'mitre-attack'; 'ics-attack' = 'mitre-ics-attack' }
function Get-AttackId($o) {
    foreach ($r in @($o.external_references)) { if ($r -and $r.source_name -eq 'mitre-attack' -and $r.external_id) { return [string]$r.external_id } }
    return $null
}
function Get-AttackUrl($o) {
    foreach ($r in @($o.external_references)) { if ($r -and $r.source_name -eq 'mitre-attack' -and $r.external_id) { return [string]$r.url } }
    return $null
}
$active = { param($o) -not [bool]$o.revoked -and -not [bool]$o.x_mitre_deprecated }
$addTo = { param($map, [string]$key, [string]$value) if (-not $map.ContainsKey($key)) { $map[$key] = [System.Collections.Generic.HashSet[string]]::new() }; [void]$map[$key].Add($value) }

$byStix = @{}          # stix id -> object (shared objects are identical in both bundles)
$inDomains = @{}       # stix id -> set of loaded domains whose bundle holds the object
$relationships = @{}   # relationship stix id -> relationship
$domains = [ordered]@{}
foreach ($k in $domainOf.Keys) {
    $d = $domainOf[$k]
    $bundle = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $inputs[$k])) | ConvertFrom-Json -AsHashtable
    $collection = @($bundle.objects | Where-Object { $_.type -eq 'x-mitre-collection' })[0]
    if (-not $collection -or [string]$collection.x_mitre_version -ne $pins[$k].version) { throw "$k STIX bundle collection version '$($collection.x_mitre_version)' is not the pinned $($pins[$k].version)." }
    foreach ($o in $bundle.objects) {
        if (-not $o.id) { continue }
        if ($o.type -eq 'relationship') { $relationships[$o.id] = $o; continue }
        if (-not $byStix.ContainsKey($o.id)) { $byStix[$o.id] = $o }
        & $addTo $inDomains $o.id $d
    }
    # Tactics in matrix order (the order the ATT&CK matrix shows them).
    $matrix = @($bundle.objects | Where-Object { $_.type -eq 'x-mitre-matrix' -and (& $active $_) })
    if ($matrix.Count -ne 1) { throw "$k bundle has $($matrix.Count) active matrices, expected 1." }
    $tactics = foreach ($ref in @($matrix[0].tactic_refs)) {
        $t = $bundle.objects | Where-Object { $_.id -eq $ref } | Select-Object -First 1
        if (-not $t) { throw "$k matrix names tactic $ref, which is not in the bundle." }
        [ordered]@{ id = Get-AttackId $t; shortname = [string]$t.x_mitre_shortname; name = [string]$t.name }
    }
    $patterns = @($bundle.objects | Where-Object { $_.type -eq 'attack-pattern' -and (Get-AttackId $_) })
    $domains[$d] = [ordered]@{
        version              = $pins[$k].version
        activeTechniques     = @($patterns | Where-Object { & $active $_ }).Count
        historicalTechniques = @($patterns | Where-Object { -not (& $active $_) }).Count
        tactics              = @($tactics)
    }
}
function Get-LoadedDomains([string]$StixId) { return , (Get-Sorted @($inDomains[$StixId])) }

$revokedBy = @{}; $mitLinks = @{}; $parents = @{}; $targets = @{}; $detects = @{}; $uses = @{}
foreach ($r in $relationships.Values) {
    if (-not (& $active $r)) { continue }
    $s = $byStix[$r.source_ref]; $t = $byStix[$r.target_ref]
    if (-not $s -or -not $t) { continue }
    $sid = Get-AttackId $s; $tid = Get-AttackId $t
    if (-not $sid -or -not $tid) { continue }
    switch ($r.relationship_type) {
        'revoked-by' { $revokedBy[$r.source_ref] = $tid }
        'subtechnique-of' { $parents[$r.source_ref] = $tid }
        'mitigates' { if ($s.type -eq 'course-of-action' -and (& $active $s) -and (& $active $t)) { & $addTo $mitLinks $sid $tid } }
        'targets' { if ($t.type -eq 'x-mitre-asset' -and (& $active $t)) { & $addTo $targets $r.source_ref $tid } }
        'detects' { if ($s.type -eq 'x-mitre-detection-strategy' -and $t.type -eq 'attack-pattern' -and (& $active $t)) { & $addTo $detects $sid $tid } }
        'uses' { if ($t.type -eq 'attack-pattern' -and (& $active $s) -and (& $active $t)) { & $addTo $uses $sid $tid } }
    }
}

$techniques = @{}; $mitigations = @{}; $strategies = @{}; $analytics = @{}; $components = @{}; $assets = @{}
$groups = @{}; $software = @{}; $campaigns = @{}
$keyOf = { param([string]$d, [string]$id) "$d/$id@$($domains[$d].version)" }
foreach ($o in $byStix.Values) {
    $id = Get-AttackId $o
    if (-not $id) { continue }   # 12 deprecated ICS attack-patterns carry no ATT&CK ID; they cannot be keyed
    $loaded = Get-LoadedDomains $o.id
    switch ($o.type) {
        'attack-pattern' {
            $own = @($o.x_mitre_domains | Where-Object { $_ -in $loaded })
            if ($own.Count -ne 1) { throw "Technique $id has domains '$($o.x_mitre_domains -join ',')'; expected exactly one loaded ATT&CK domain." }
            $d = $own[0]
            $entry = [ordered]@{
                name       = [string]$o.name
                domain     = $d
                key        = & $keyOf $d $id
                stixId     = [string]$o.id
                url        = Get-AttackUrl $o
                tactics    = Get-Sorted @($o.kill_chain_phases | Where-Object { $_ -and $_.kill_chain_name -eq $killChain[$d] } | ForEach-Object { [string]$_.phase_name })
                platforms  = Get-Sorted @($o.x_mitre_platforms)
                parent     = $(if ($parents.ContainsKey($o.id)) { $parents[$o.id] } else { $null })
                revoked    = [bool]$o.revoked
                deprecated = [bool]$o.x_mitre_deprecated
            }
            if ($entry.revoked -and $revokedBy.ContainsKey($o.id)) { $entry.revokedBy = $revokedBy[$o.id] }
            $entry.assets = Get-Sorted @($targets[$o.id])
            if ($techniques.ContainsKey($id)) {
                # Two STIX objects with one ID: keep the active one; two active ones is a data error.
                $prevActive = -not $techniques[$id].revoked -and -not $techniques[$id].deprecated
                if ($prevActive -and (& $active $o)) { throw "Two active STIX objects share ATT&CK id $id" }
                if ($prevActive) { continue }
            }
            $techniques[$id] = $entry
        }
        'course-of-action' {
            if ($id -notmatch '^M\d{4}$') { continue }   # legacy pre-2018 mitigations reuse technique IDs (T1078 etc.); all deprecated
            $ds = Get-Sorted @($o.x_mitre_domains | Where-Object { $_ -in $loaded })
            if (-not $ds.Length) { throw "Mitigation $id names no loaded ATT&CK domain." }
            $entry = [ordered]@{
                name       = [string]$o.name
                domain     = $ds[0]
                domains    = $ds
                key        = & $keyOf $ds[0] $id
                stixId     = [string]$o.id
                revoked    = [bool]$o.revoked
                deprecated = [bool]$o.x_mitre_deprecated
                techniques = Get-Sorted @($mitLinks[$id])
            }
            if ($mitigations.ContainsKey($id)) {
                $prevActive = -not $mitigations[$id].revoked -and -not $mitigations[$id].deprecated
                if ($prevActive -and (& $active $o)) { throw "Two active STIX objects share ATT&CK id $id" }
                if ($prevActive) { continue }
            }
            $mitigations[$id] = $entry
        }
        'x-mitre-detection-strategy' {
            if (-not (& $active $o)) { continue }
            $an = foreach ($ref in @($o.x_mitre_analytic_refs)) { $a = $byStix[$ref]; if ($a -and (& $active $a)) { Get-AttackId $a } }
            $strategies[$id] = [ordered]@{ name = [string]$o.name; domains = $loaded; techniques = Get-Sorted @($detects[$id]); analytics = Get-Sorted @($an) }
        }
        'x-mitre-analytic' {
            if (-not (& $active $o)) { continue }
            $dc = foreach ($ls in @($o.x_mitre_log_source_references)) { if ($ls -and $ls.x_mitre_data_component_ref) { $c = $byStix[$ls.x_mitre_data_component_ref]; if ($c) { Get-AttackId $c } } }
            $analytics[$id] = [ordered]@{ platforms = Get-Sorted @($o.x_mitre_platforms); dataComponents = Get-Sorted @($dc) }
        }
        'x-mitre-data-component' {
            if ([bool]$o.revoked) { continue }
            # Deprecated components stay, flagged: they are historical only and never a telemetry requirement.
            $components[$id] = [ordered]@{ name = [string]$o.name; domains = $loaded; deprecated = [bool]$o.x_mitre_deprecated }
        }
        'x-mitre-asset' { if (& $active $o) { $assets[$id] = [ordered]@{ name = [string]$o.name } } }
        { $_ -in 'intrusion-set', 'malware', 'tool', 'campaign' } {
            if (-not (& $active $o)) { continue }
            $map = switch ($o.type) { 'intrusion-set' { $groups } 'campaign' { $campaigns } default { $software } }
            $map[$id] = [ordered]@{ name = [string]$o.name; domains = $loaded; techniques = Get-Sorted @($uses[$id]) }
        }
    }
}
# Only analytics that an active detection strategy names.
$named = [System.Collections.Generic.HashSet[string]]::new()
foreach ($s in $strategies.Values) { foreach ($a in $s.analytics) { [void]$named.Add($a) } }
foreach ($a in @($analytics.Keys)) { if (-not $named.Contains($a)) { $analytics.Remove($a) } }
foreach ($d in $domains.Keys) {
    $n = @($techniques.Values | Where-Object { $_.domain -eq $d -and -not $_.revoked -and -not $_.deprecated }).Count
    if ($n -ne $domains[$d].activeTechniques) { throw "$d catalog holds $n active techniques, upstream has $($domains[$d].activeTechniques)." }
}

# ---------------------------------------------------------------- ATLAS (YAML subset reader)
# ATLAS is not an ATT&CK domain: its techniques sit in the same ID map (domain 'atlas') so rules can
# cite AML IDs, but its version lives in the top-level "atlas" block, never under "domains".
# ATLAS.yaml keys techniques and mitigations by id under two top-level maps:
#   techniques:\n  AML.T0000:\n    name: ...\n    id: AML.T0000
# Only the 2-space entry keys and their 4-space `name:`/`id:` scalars are read.
function ConvertFrom-YamlScalar([string]$v) {
    $v = $v.Trim()
    if ($v.Length -ge 2 -and $v[0] -eq "'" -and $v[-1] -eq "'") { return $v.Substring(1, $v.Length - 2).Replace("''", "'") }
    if ($v.Length -ge 2 -and $v[0] -eq '"' -and $v[-1] -eq '"') { return [string](ConvertFrom-Json -InputObject $v) }   # YAML double-quoted ~ JSON string
    return $v
}
$lines = [IO.File]::ReadAllLines((Resolve-Path -LiteralPath $AtlasYaml))
$atlasVersion = $null
$section = $null; $cur = $null; $curName = $null; $curId = $null
$atlasTech = @{}; $atlasMit = @{}
$flush = {
    if ($cur) {
        if (-not $curName) { throw "ATLAS entry $cur has no single-line name" }
        if ($curId -and $curId -ne $cur) { throw "ATLAS entry key $cur does not match its id $curId" }
        $target = if ($section -eq 'techniques') { $atlasTech } else { $atlasMit }
        $target[$cur] = $curName
    }
}
for ($i = 0; $i -lt $lines.Length; $i++) {
    $ln = $lines[$i]
    if ($ln -match '^(\S[^:]*):') {
        & $flush; $cur = $null; $curName = $null; $curId = $null
        $section = if ($Matches[1] -in @('techniques', 'mitigations')) { $Matches[1] } else { $null }
        continue
    }
    if (-not $atlasVersion -and $ln -match "^  version: '?([0-9.]+)'?\s*$") { $atlasVersion = $Matches[1] }
    if (-not $section) { continue }
    if ($ln -match '^  (AML\.[A-Z]+\d{4}(?:\.\d{3})?):\s*$') { & $flush; $cur = $Matches[1]; $curName = $null; $curId = $null; continue }
    if ($cur -and $ln -match '^    name:\s(.+)$') {
        if ($i + 1 -lt $lines.Length -and $lines[$i + 1] -match '^      \S') { throw "ATLAS entry $cur has a multi-line name; convert ATLAS.yaml to JSON instead (see the plan)." }
        $curName = ConvertFrom-YamlScalar $Matches[1]; continue
    }
    if ($cur -and $ln -match '^    id:\s(.+)$') { $curId = ConvertFrom-YamlScalar $Matches[1] }
}
& $flush
if ($atlasVersion -ne $pins.atlas.version) { throw "ATLAS collection version '$atlasVersion' is not the pinned $($pins.atlas.version)." }
if ($atlasTech.Count -lt 50) { throw "ATLAS reader found only $($atlasTech.Count) techniques; the file layout may have changed." }
foreach ($id in $atlasTech.Keys) {
    if ($techniques.ContainsKey($id)) { throw "ATLAS id $id collides with an ATT&CK id" }
    $techniques[$id] = [ordered]@{ name = $atlasTech[$id]; domain = 'atlas'; key = "atlas/$id@$atlasVersion"; tactics = @(); revoked = $false; deprecated = $false }
}
foreach ($id in $atlasMit.Keys) { $mitigations[$id] = [ordered]@{ name = $atlasMit[$id]; domain = 'atlas'; revoked = $false; deprecated = $false; techniques = @() } }

# ---------------------------------------------------------------- deterministic output
# One entry per line, keys sorted ordinally, LF line endings: small diffs on catalog updates.
function ConvertTo-J($v) { return (ConvertTo-Json -InputObject $v -Compress -Depth 6) }
$sb = [System.Text.StringBuilder]::new()
[void]$sb.Append("{`n")
[void]$sb.Append('  "notes": ' + (ConvertTo-J 'Generated by build/Import-AttackCatalog.ps1 from the pinned MITRE ATT&CK Enterprise and ICS STIX bundles and the MITRE ATLAS data release. IDs, names, links, platforms, flags and relationships only, no descriptions. Do not edit by hand. ATT&CK and ATLAS are trademarks of The MITRE Corporation; ATT&CK Enterprise and ICS data and ATLAS data (c) The MITRE Corporation, used under the ATT&CK Terms of Use.') + ",`n")
[void]$sb.Append('  "source": ' + (ConvertTo-J $pins) + ",`n")
[void]$sb.Append('  "domains": ' + (ConvertTo-J $domains) + ",`n")
[void]$sb.Append('  "atlas": ' + (ConvertTo-J ([ordered]@{ version = $atlasVersion; techniques = $atlasTech.Count })) + ",`n")
$parts = [ordered]@{ techniques = $techniques; mitigations = $mitigations; detectionStrategies = $strategies; analytics = $analytics; dataComponents = $components; assets = $assets; groups = $groups; software = $software; campaigns = $campaigns }
$last = @($parts.Keys)[-1]
foreach ($name in $parts.Keys) {
    $map = $parts[$name]
    [void]$sb.Append("  `"$name`": {`n")
    $ks = Get-Sorted $map.Keys
    for ($i = 0; $i -lt $ks.Length; $i++) {
        [void]$sb.Append('    ' + (ConvertTo-J $ks[$i]) + ': ' + (ConvertTo-J $map[$ks[$i]]) + $(if ($i -lt $ks.Length - 1) { ',' } else { '' }) + "`n")
    }
    [void]$sb.Append('  }' + $(if ($name -eq $last) { '' } else { ',' }) + "`n")
}
[void]$sb.Append("}`n")
$dir = Split-Path -Parent $Out
if (-not (Test-Path -LiteralPath $dir)) { [void](New-Item -ItemType Directory -Path $dir -Force) }
[IO.File]::WriteAllText($Out, $sb.ToString(), [Text.UTF8Encoding]::new($false))
Write-Host ("Wrote {0}: Enterprise {1} active / {2} historical, ICS {3} active / {4} historical, ATLAS {5}; {6} mitigations, {7} detection strategies, {8} analytics, {9} data components, {10} assets, {11} groups, {12} software, {13} campaigns" -f $Out,
    $domains['enterprise-attack'].activeTechniques, $domains['enterprise-attack'].historicalTechniques, $domains['ics-attack'].activeTechniques, $domains['ics-attack'].historicalTechniques,
    $atlasTech.Count, $mitigations.Count, $strategies.Count, $analytics.Count, $components.Count, $assets.Count, $groups.Count, $software.Count, $campaigns.Count)
