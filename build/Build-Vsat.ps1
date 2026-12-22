<#
.SYNOPSIS
    Generates the single-file vsat.ps1 from src/, rules/, data/ and assets/.
.DESCRIPTION
    Deterministic: files are processed in ordinal order, line endings are normalized to
    LF, embedded resources are base64-encoded UTF-8, and no timestamps are written. The
    same sources always produce a byte-identical vsat.ps1 (verified in CI with -Check).
.PARAMETER Check
    Fail if the committed vsat.ps1 differs from a fresh build.
#>
[CmdletBinding()]
param(
    [string]$OutFile,
    [switch]$Check
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $OutFile) { $OutFile = Join-Path $root 'vsat.ps1' }
$version = (Get-Content -Raw -LiteralPath (Join-Path $root 'build/version.json') | ConvertFrom-Json).version

function Get-Normalized([string]$Path) {
    $t = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
    if ($t.Length -gt 0 -and $t[0] -eq [char]0xFEFF) { $t = $t.Substring(1) }
    return $t.Replace("`r`n", "`n")
}

$srcFiles = Get-ChildItem -LiteralPath (Join-Path $root 'src') -Filter '*.ps1' | Sort-Object { $_.Name } -Culture ([Globalization.CultureInfo]::InvariantCulture)
$resources = New-Object System.Collections.Generic.List[object]
# data/attack holds the generated ATT&CK/ATLAS catalog (build/Import-AttackCatalog.ps1) and the edge mappings;
# data/frameworks holds the compliance catalogs and crosswalk (build/New-CrosswalkSeed.ps1).
# data/import-schemas holds the v3 data contracts (import, scenario, plan, evidence manifest).
foreach ($dir in @('rules', 'data', 'data/attack', 'data/frameworks', 'data/import-schemas')) {
    Get-ChildItem -LiteralPath (Join-Path $root $dir) -Filter '*.json' | Sort-Object Name | ForEach-Object { $resources.Add(@{ name = "$dir/$($_.Name)"; path = $_.FullName }) }
}
# The report and the UI each get ONE inline script and ONE stylesheet (hash-based CSP, file://).
# The shared Blast radius files are concatenated in front of each host file, in this order. The
# Node parity tests import assets/report/blast-core.js directly, so both sides run the same code.
$blastJs = @('assets/report/blast-core.js', 'assets/report/blast-view.js')
$blastCss = @('assets/report/blast.css')
# v3 report views: one .js and one .css per view, after report.js/report.css, sorted by name.
# report.js defines window.VsatViews; each view file calls VsatViews.register(...).
$views = { param($Ext) @(Get-ChildItem -LiteralPath (Join-Path $root 'assets/report/views') -Filter "*$Ext" | Where-Object { $_.Extension -eq $Ext } | Sort-Object { $_.Name } -Culture ([Globalization.CultureInfo]::InvariantCulture) | ForEach-Object { "assets/report/views/$($_.Name)" }) }
$composed = [ordered]@{
    'assets/report/report.js' = @($blastJs + 'assets/report/report.js' + @(& $views '.js'))
    'assets/report/report.css' = @(@('assets/report/report.css') + $blastCss + @(& $views '.css'))
    'assets/ui/app.js' = @($blastJs + 'assets/ui/app.js')
    'assets/ui/app.css' = @(@('assets/ui/app.css') + $blastCss)
}
foreach ($f in @('assets/report/report.html', 'assets/report/report.css', 'assets/report/report.js', 'assets/ui/app.html', 'assets/ui/app.css', 'assets/ui/app.js')) {
    if ($composed.Contains($f)) { $resources.Add(@{ name = $f; path = (Join-Path $root $f); parts = @($composed[$f] | ForEach-Object { Join-Path $root $_ }) }) }
    else { $resources.Add(@{ name = $f; path = (Join-Path $root $f) }) }
}
# Embedded so -Doctor can print the exact pinned Install-Module command without a network call.
$resources.Add(@{ name = 'runtime.lock.json'; path = (Join-Path $root 'build/runtime.lock.json') })
$resources.Add(@{ name = 'fixtures/demo-evidence.json'; path = (Join-Path $root 'tests/fixtures/demo-evidence.json') })
foreach ($r in $resources) { foreach ($p in @($(if ($r.parts) { $r.parts } else { $r.path }))) { if (-not (Test-Path -LiteralPath $p)) { throw "Missing build input: $p" } } }

# JSON resources are validated at build time so a malformed rule pack never ships.
foreach ($r in $resources) { if ($r.name -like '*.json') { [void](Get-Normalized $r.path | ConvertFrom-Json) } }

$sb = New-Object System.Text.StringBuilder
# PSScriptInfo for the PowerShell Gallery (Publish-Script/Publish-PSResource). GUID is a fixed
# constant reserved for this script; never regenerate it. Deterministic: only $version varies.
$psScriptInfoGuid = '228b4d14-2c3e-4ace-b07f-9151849e54c6'
$psScriptInfo = @"
<#PSScriptInfo

.VERSION $version

.GUID $psScriptInfoGuid

.AUTHOR Efi Jeremiah

.COMPANYNAME NextSecurity

.TAGS VMware vSphere NSX HyperV KVM security audit

.LICENSEURI https://github.com/NextSecurity/VSAT/blob/master/LICENSE

.PROJECTURI https://github.com/NextSecurity/VSAT

#>

"@
[void]$sb.Append($psScriptInfo.Replace("`r`n", "`n")).Append("`n")
$header = Get-Normalized $srcFiles[0].FullName
[void]$sb.Append($header.TrimEnd("`n")).Append("`n`n")
$sourceHashInput = New-Object System.Text.StringBuilder
[void]$sourceHashInput.Append($version).Append($header)
[void]$sb.Append("# ---------------------------------------------------------------------------`n")
[void]$sb.Append("# GENERATED FILE - do not edit. Source: https://github.com/NextSecurity/VSAT (src/)`n")
[void]$sb.Append("# Build: pwsh ./build/Build-Vsat.ps1`n")
[void]$sb.Append("# ---------------------------------------------------------------------------`n`n")
[void]$sb.Append("`$script:VsatVersion = '$version'`n")
[void]$sb.Append("`$script:VsatBuildCommit = '__SOURCE_HASH__'`n`n")
foreach ($f in $srcFiles | Select-Object -Skip 1) {
    $t = Get-Normalized $f.FullName
    [void]$sourceHashInput.Append($f.Name).Append($t)
    [void]$sb.Append("# ---- src/$($f.Name) ----`n").Append($t.TrimEnd("`n")).Append("`n`n")
}
# Resources are embedded as plain text in single-quoted here-strings, so a reviewer can read every
# rule, data file and report asset in vsat.ps1 itself. Nothing is encoded, and nothing is executed.
[void]$sb.Append("#region Embedded resources (plain text; data only, never executed)`n")
[void]$sb.Append("`$script:VsatEmbedded = [ordered]@{`n")
foreach ($r in $resources) {
    $t = if ($r.parts) { (@($r.parts | ForEach-Object { (Get-Normalized $_).TrimEnd("`n") + "`n" }) -join '') } else { Get-Normalized $r.path }
    [void]$sourceHashInput.Append($r.name).Append($t)
    if ($t -match "(?m)^'@") { throw "Resource $($r.name) has a line starting with '@, which would end its here-string early." }
    [void]$sb.Append("    '$($r.name)' = @'`n").Append($t.TrimEnd("`n")).Append("`n'@`n")
}
[void]$sb.Append("}`n")
[void]$sb.Append(@'
function Get-VsatEmbeddedNames {
    param([string]$Prefix = '')
    return @($script:VsatEmbedded.Keys | Where-Object { $_.StartsWith($Prefix) })
}
function Get-VsatEmbeddedText {
    param([Parameter(Mandatory)][string]$Name)
    if (-not $script:VsatEmbedded.Contains($Name)) { throw "Embedded resource '$Name' not found" }
    return [string]$script:VsatEmbedded[$Name]
}
#endregion Embedded resources

if (-not $LibraryMode) {
    $vsatArgs = @{
        Server = $Server; NsxServer = $NsxServer; Credential = $Credential; NsxCredential = $NsxCredential
        NsxDeclaredAbsent = [bool]$NsxDeclaredAbsent; ScopeFile = $ScopeFile; Profile = $AuditProfile; OutputPath = $OutputPath
        Cli = [bool]$Cli; Doctor = [bool]$Doctor; Replay = $Replay; Baseline = $Baseline; Redact = [bool]$Redact
        TrustedThumbprint = $TrustedThumbprint; Port = $Port; NoBrowser = [bool]$NoBrowser; Demo = [bool]$Demo; Version = [bool]$Version
    }
    foreach ($vsatOpt in 'HyperVServer', 'HyperVCredential', 'HyperVEvidence', 'ExportCollector', 'KvmServer', 'KvmUser', 'KvmEvidence', 'EngagementStart', 'CollectOnly', 'Receipt', 'AuditPack', 'Guided', 'ImportEvidence', 'Scenario', 'Plan', 'VerifyEvidence', 'SignEvidence', 'TrustedSigners', 'SkipCertificateCheck') {
        $vsatVar = Get-Variable -Name $vsatOpt -Scope Script -ErrorAction SilentlyContinue
        if ($vsatVar) { $vsatArgs[$vsatOpt] = $vsatVar.Value }
    }
    try { $vsatExit = Invoke-VsatMain -A $vsatArgs }
    catch {
        # Invoke-VsatMain already printed the line and the diagnosis, unless it failed before that.
        if (-not $_.Exception.Data['vsat.reported']) { Write-Host ("VSAT fatal error: {0}" -f (Protect-VsatText $_.Exception.Message)) -ForegroundColor Red }
        $vsatExit = 3
    }
    exit $vsatExit
}
'@)
$sha = [System.Security.Cryptography.SHA256]::Create()
$srcHash = (($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($sourceHashInput.ToString())) | ForEach-Object { $_.ToString('x2') }) -join '').Substring(0, 16)
# Normalize everything (including this script's own here-strings, which are CRLF on Windows checkouts).
$out = $sb.ToString().Replace("`r`n", "`n").Replace('__SOURCE_HASH__', "src-$srcHash")
$enc = New-Object System.Text.UTF8Encoding($true)   # BOM: Windows PowerShell reads non-ASCII correctly
if ($Check) {
    $existing = if (Test-Path -LiteralPath $OutFile) { [System.IO.File]::ReadAllText($OutFile) } else { '' }
    if ($existing.Replace("`r`n", "`n") -ne $out) { Write-Error "vsat.ps1 is out of date. Run: pwsh ./build/Build-Vsat.ps1"; exit 1 }
    Write-Host "vsat.ps1 is up to date ($version, src-$srcHash)"
    exit 0
}
[System.IO.File]::WriteAllText($OutFile, $out, $enc)
$tokens = $null; $errs = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($OutFile, [ref]$tokens, [ref]$errs)
if ($errs.Count) { $errs | ForEach-Object { Write-Error ("{0}:{1} {2}" -f $_.Extent.StartLineNumber, $_.Extent.StartColumnNumber, $_.Message) }; exit 1 }
Write-Host ("Built {0} ({1} bytes, version {2}, src-{3})" -f $OutFile, (Get-Item $OutFile).Length, $version, $srcHash)
