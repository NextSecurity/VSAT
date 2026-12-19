BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Root = $script:RepoRoot
    $script:Ver = (Get-Content -Raw -LiteralPath (Join-Path $script:Root 'build/version.json') | ConvertFrom-Json).version
    $script:Mod = & (Join-Path $script:Root 'build/New-GalleryModule.ps1') -OutDir (Join-Path $TestDrive 'gallery')
    $script:OldModulePath = $env:PSModulePath
}

AfterAll { $env:PSModulePath = $script:OldModulePath }

Describe 'PowerShell Gallery module' {
    It 'wraps vsat.ps1 byte for byte' {
        (Get-ChildItem -LiteralPath $script:Mod -File).Name | Sort-Object | Should -Be @('vsat.ps1', 'VSAT.psd1', 'VSAT.psm1')
        (Get-FileHash (Join-Path $script:Mod 'vsat.ps1')).Hash | Should -Be (Get-FileHash $script:VsatScript).Hash
    }
    It 'has a manifest for the Gallery' {
        $m = Test-ModuleManifest (Join-Path $script:Mod 'VSAT.psd1')
        $m.Version.ToString() | Should -Be $script:Ver
        $m.Guid | Should -Be '228b4d14-2c3e-4ace-b07f-9151849e54c6'
        @($m.ExportedAliases.Keys) | Should -Be @('vsat')
        @($m.ExportedFunctions.Keys).Count | Should -Be 0
        $m.PowerShellVersion.ToString() | Should -Be '5.1'
    }
    It 'runs vsat from the module and keeps the exit code' {
        # Autoload through the alias, as users get it: no Import-Module.
        $env:PSModulePath = (Split-Path -Parent $script:Mod) + [IO.Path]::PathSeparator + $script:OldModulePath
        $out = & $script:Shell -NoProfile -Command 'vsat -Version'
        ($out | Out-String) | Should -Match "(?m)^VSAT $([regex]::Escape($script:Ver)) "
        $missing = Join-Path $TestDrive 'missing.zip'
        $outDir = Join-Path $TestDrive 'out'
        & $script:Shell -NoProfile -Command "vsat -Replay '$missing' -Cli -NoBrowser -OutputPath '$outDir'; exit `$LASTEXITCODE" *> $null
        # 3, not 1: pwsh -Command returns 1 for any failure, so 1 would not prove the code got through.
        $LASTEXITCODE | Should -Be 3
        @(Get-ChildItem -LiteralPath $script:Mod -Force).Count | Should -Be 3
    }
    It 'release workflow publishes the module, not the bare script' {
        $y = Get-Content -Raw (Join-Path $script:Root '.github/workflows/release.yml')
        $y | Should -Match 'New-GalleryModule\.ps1 -VsatPath \./release/vsat\.ps1'
        $y | Should -Not -Match 'Publish-PSResource -Path \./release/vsat\.ps1'
    }
}
