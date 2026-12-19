# Wraps the built vsat.ps1, unchanged, in a module named VSAT for the PowerShell Gallery.
# The Gallery rejects vsat.ps1 as a script package (too large); module files have no such limit.
# Writes <OutDir>/VSAT/{vsat.ps1, VSAT.psm1, VSAT.psd1} and outputs that folder. Runs on 5.1 and 7.
param(
    [Parameter(Mandatory)][string]$OutDir,
    [string]$VsatPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'vsat.ps1')
)
$ErrorActionPreference = 'Stop'

# The module version is the one Build-Vsat wrote into the script's PSScriptInfo header.
$match = [regex]::Match([IO.File]::ReadAllText((Resolve-Path -LiteralPath $VsatPath).ProviderPath), '(?m)^\.VERSION (\S+)')
if (-not $match.Success) { throw "No PSScriptInfo .VERSION line in $VsatPath" }

$mod = Join-Path $OutDir 'VSAT'
if (Test-Path -LiteralPath $mod) { Remove-Item -LiteralPath $mod -Recurse -Force }
New-Item -ItemType Directory -Path $mod | Out-Null
Copy-Item -LiteralPath $VsatPath -Destination (Join-Path $mod 'vsat.ps1')

# The alias points at the script itself, so parameters and tab completion are the script's own.
Set-Content -LiteralPath (Join-Path $mod 'VSAT.psm1') -Encoding ascii -Value @'
Set-Alias -Name vsat -Value (Join-Path $PSScriptRoot 'vsat.ps1')
Export-ModuleMember -Alias vsat
'@

New-ModuleManifest -Path (Join-Path $mod 'VSAT.psd1') -RootModule 'VSAT.psm1' -ModuleVersion $match.Groups[1].Value `
    -Guid '228b4d14-2c3e-4ace-b07f-9151849e54c6' -Author 'Efi Jeremiah' -CompanyName 'NextSecurity' `
    -Description 'Read-only security audit for VMware vSphere, NSX, Hyper-V and KVM. Run: vsat -Demo' `
    -PowerShellVersion '5.1' -CompatiblePSEditions Desktop, Core `
    -FunctionsToExport @() -CmdletsToExport @() -VariablesToExport @() -AliasesToExport 'vsat' `
    -Tags VMware, vSphere, NSX, HyperV, KVM, security, audit, PSEdition_Desktop, PSEdition_Core, Windows, Linux, MacOS `
    -LicenseUri 'https://github.com/NextSecurity/VSAT/blob/master/LICENSE' -ProjectUri 'https://github.com/NextSecurity/VSAT'

$mod
