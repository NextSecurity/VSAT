#region Evidence manifest (v3)
# evidence-manifest.json (data/import-schemas/evidence-manifest-1.json): the canonical, versioned
# record of one evidence package. Written once, before the zip, inside the zip and beside it, and
# never rewritten. manifest.json is rewritten after the zip for the receipt, so it cannot be the
# signed object; signing (Task 13) covers this file's sha256 instead.

$script:VsatEvidenceManifestFormat = 'vsat-evidence-manifest/1'
# The package Read-VsatPackage read last and the evidence object it returned, so the provenance
# analyzer labels only results computed from that same object (never a later demo or live run).
$script:VsatPackageProvenance = $null

function Get-VsatNormalizedFactsDigest {
    # Canonical hash of what the rules read: assets (id, type, facts) sorted by id, and relationships
    # sorted by their own canonical JSON (they carry no id). Ordinal sorts, same on 5.1 and 7.
    param([Parameter(Mandatory)]$Evidence)
    # "<id> NUL <json>" sorts by id first (ids hold no NUL); PowerShell binds [Array]::Sort(keys, items)
    # to an overload that leaves the items unsorted, so the key rides inside the string. IndexOf takes
    # the char: the string overload is culture-sensitive on .NET 5+ and ignores NUL.
    $nul = [string][char]0
    $assets = [string[]]@($Evidence.assets | Where-Object { $_ } | ForEach-Object { [string]$_.id + $nul + (ConvertTo-VsatCanonicalJson ([ordered]@{ id = $_.id; type = $_.type; facts = $_.facts })) })
    [Array]::Sort($assets, [StringComparer]::Ordinal)
    $rels = [string[]]@($Evidence.relationships | Where-Object { $_ } | ForEach-Object { ConvertTo-VsatCanonicalJson $_ })
    [Array]::Sort($rels, [StringComparer]::Ordinal)
    $a = @($assets | ForEach-Object { $_.Substring($_.IndexOf([char]0) + 1) }) -join ','
    return (Get-VsatSha256 -Text ('{"assets":[' + $a + '],"relationships":[' + ($rels -join ',') + ']}'))
}

function New-VsatEvidenceManifest {
    # -Names: the package entries already written to -OutputDir (manifest.json included; this file
    # cannot list itself). -Parent: lineage of a redacted package, never a reverse mapping.
    param([Parameter(Mandatory)][string]$OutputDir, [Parameter(Mandatory)][string[]]$Names, [Parameter(Mandatory)]$Results, [Parameter(Mandatory)]$Evidence, $Parent)
    $roles = @{ 'evidence.json' = 'raw-evidence'; 'results.json' = 'results'; 'manifest.json' = 'package-manifest'; 'report.html' = 'report'; 'collection.log' = 'log' }
    $ruleNames = [string[]]@(Get-VsatEmbeddedNames 'rules/')
    [Array]::Sort($ruleNames, [StringComparer]::Ordinal)
    $m = [ordered]@{
        format = $script:VsatEvidenceManifestFormat
        tool = [ordered]@{ name = 'VSAT'; version = $script:VsatVersion; buildCommit = $script:VsatBuildCommit }
        runId = [string]$Results.run.id
        createdUtc = (Get-VsatUtcNow)
        classification = 'sensitive infrastructure map'
        accessRestriction = $(if ($Parent) { 'redacted copy; review before sharing' } else { 'owner-only; share the redacted package' })
        digests = [ordered]@{
            rawEvidence = (Get-VsatSha256 -Path (Join-Path $OutputDir 'evidence.json'))
            normalizedFacts = (Get-VsatNormalizedFactsDigest -Evidence $Evidence)
            results = (Get-VsatSha256 -Path (Join-Path $OutputDir 'results.json'))
            catalog = (Get-VsatSha256 -Text (Get-VsatEmbeddedText 'data/attack/attack-catalog.json'))
            rules = (Get-VsatCanonicalHash @($ruleNames | ForEach-Object { [ordered]@{ name = $_; sha256 = (Get-VsatSha256 -Text (Get-VsatEmbeddedText $_)) } }))
        }
        files = @(foreach ($n in $Names) {
                $p = Join-Path $OutputDir $n
                [ordered]@{ name = $n; sha256 = (Get-VsatSha256 -Path $p); bytes = (Get-Item -LiteralPath $p).Length; role = $(if ($roles.ContainsKey($n)) { $roles[$n] } else { 'output' }) }
            })
        collectionFailures = @(foreach ($c in @($Evidence.collection.collectors)) {
                if ($c -and [string]$c.status -ne 'ok') { [ordered]@{ collector = [string]$c.name; endpoint = [string]$c.endpoint; status = [string]$c.status; error = $c.error } }
            })
        signoffs = @(Get-VsatProp $Evidence.scope 'signoffs' @())
    }
    if ($Parent) { $m.parent = $Parent }
    return $m
}

function Write-VsatEvidenceManifest {
    # Canonical JSON, written once. Returns the file's sha256 (the parent digest of a redacted copy).
    param([Parameter(Mandatory)][string]$OutputDir, [Parameter(Mandatory)][string[]]$Names, [Parameter(Mandatory)]$Results, [Parameter(Mandatory)]$Evidence, $Parent)
    $path = Join-Path $OutputDir 'evidence-manifest.json'
    Write-VsatFile -Path $path -Content (ConvertTo-VsatCanonicalJson (New-VsatEvidenceManifest -OutputDir $OutputDir -Names $Names -Results $Results -Evidence $Evidence -Parent $Parent))
    return (Get-VsatSha256 -Path $path)
}

# results.provenance on a replay: legacy-unsigned (no evidence manifest), manifest-unsigned
# (evidence manifest, no signature checked); Task 13 sets signed. Fresh runs carry none.
$script:VsatAnalyzers.Add(@{
        name = 'provenance'; order = 0
        run = {
            param($Evidence, $Results)
            $p = $script:VsatPackageProvenance
            if ($p -and [object]::ReferenceEquals($p.evidence, $Evidence)) { $Results.provenance = $p.provenance }
        }
    })

#endregion Evidence manifest (v3)
