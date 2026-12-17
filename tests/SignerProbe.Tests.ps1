BeforeAll {
    # Stage 0 probe for evidence signing (plan Task 0, C12, C20): does this runner's ssh-keygen
    # support every -Y sub-command the signer and verifier use, called the way VSAT will call it
    # (Process class, hand-quoted Arguments string, message bytes on StandardInput.BaseStream)?
    # Windows PowerShell 5.1 has no ProcessStartInfo.ArgumentList and drops empty native arguments,
    # so nothing here goes through the PowerShell native-command call operator.
    function ConvertTo-ProbeArgument([string]$Value) {
        if ($Value -and $Value -notmatch '[\s"]') { return $Value }
        # CommandLineToArgvW rules: double the backslashes in front of a quote or the closing quote.
        $s = [regex]::Replace($Value, '(\\*)"', '$1$1\"')
        $s = [regex]::Replace($s, '(\\+)$', '$1$1')
        return '"' + $s + '"'
    }
    function Invoke-ProbeKeygen([string[]]$Arguments, [byte[]]$InputBytes) {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $script:Keygen
        $psi.Arguments = (@($Arguments | ForEach-Object { ConvertTo-ProbeArgument $_ })) -join ' '
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardInput = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $p = [System.Diagnostics.Process]::Start($psi)
        try {
            $out = $p.StandardOutput.ReadToEndAsync()
            $err = $p.StandardError.ReadToEndAsync()
            if ($InputBytes) { $p.StandardInput.BaseStream.Write($InputBytes, 0, $InputBytes.Length) }
            $p.StandardInput.Close()
            if (-not $p.WaitForExit(60000)) { $p.Kill(); throw 'ssh-keygen timed out' }
            $p.WaitForExit()
            return @{ exit = $p.ExitCode; stdout = $out.Result; stderr = $err.Result }
        } finally { $p.Dispose() }
    }
    function New-ProbeKey([string]$Type, [string]$Name) {
        $path = Join-Path $script:Dir $Name
        $a = @('-q', '-t', $Type, '-N', '', '-C', 'vsat-probe', '-f', $path)
        if ($Type -eq 'ecdsa') { $a += @('-b', '256') }
        $r = Invoke-ProbeKeygen $a
        if ($r.exit -ne 0) { throw "ssh-keygen -t $Type failed ($($r.exit)): $($r.stderr)" }
        return $path
    }
    function New-ProbeSignature([string]$Key, [byte[]]$Message) {
        $r = Invoke-ProbeKeygen @('-Y', 'sign', '-f', $Key, '-n', 'vsat-evidence') $Message
        $sig = Join-Path $script:Dir ([IO.Path]::GetFileName($Key) + '.sig')
        [IO.File]::WriteAllText($sig, $r.stdout)
        return @{ result = $r; path = $sig }
    }
    function Write-ProbeSigners([string]$Key, [string]$Options) {
        $pub = ([IO.File]::ReadAllText("$Key.pub")).Trim() -split ' '
        $line = 'probe@vsat ' + $(if ($Options) { "$Options " } else { '' }) + $pub[0] + ' ' + $pub[1]
        $f = Join-Path $script:Dir ([IO.Path]::GetFileName($Key) + '.allowed')
        [IO.File]::WriteAllText($f, $line + "`n")
        return $f
    }

    $script:Keygen = @(Get-Command ssh-keygen -CommandType Application -ErrorAction SilentlyContinue)[0].Source
    $script:Dir = Join-Path ([IO.Path]::GetTempPath()) ('vsat-probe-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:Dir | Out-Null
    $ver = if (-not $script:Keygen) { '' } elseif ($env:OS -eq 'Windows_NT') { (Get-Item $script:Keygen).VersionInfo.ProductVersion } else { try { (& ssh -V 2>&1 | Out-String).Trim() } catch { '' } }
    Write-Host ("Signer probe: ssh-keygen = '{0}' {1}; PowerShell {2} {3}" -f $script:Keygen, $ver, $PSVersionTable.PSEdition, $PSVersionTable.PSVersion)
    $script:Msg = [Text.Encoding]::UTF8.GetBytes('{"format":"vsat-evidence-signature/1","manifestSha256":"00"}')
}
AfterAll { Remove-Item -Recurse -Force $script:Dir -ErrorAction SilentlyContinue }

Describe 'Signer probe (ssh-keygen -Y on this runner)' {
    It 'finds ssh-keygen on PATH' { $script:Keygen | Should -Not -BeNullOrEmpty }
    Context 'ed25519' {
        BeforeAll {
            $script:Ed = New-ProbeKey 'ed25519' 'ed'
            $script:EdSig = New-ProbeSignature $script:Ed $script:Msg
            $script:EdSigners = Write-ProbeSigners $script:Ed ''
        }
        It 'ssh-keygen supports -Y sign and verify on this runner' {
            $script:EdSig.result.exit | Should -Be 0 -Because $script:EdSig.result.stderr
            $script:EdSig.result.stdout | Should -Match 'BEGIN SSH SIGNATURE'
            $v = Invoke-ProbeKeygen @('-Y', 'verify', '-f', $script:EdSigners, '-I', 'probe@vsat', '-n', 'vsat-evidence', '-s', $script:EdSig.path) $script:Msg
            $v.exit | Should -Be 0 -Because $v.stderr
        }
        It '-Y verify rejects a tampered message' {
            $bad = [Text.Encoding]::UTF8.GetBytes('{"format":"vsat-evidence-signature/1","manifestSha256":"01"}')
            (Invoke-ProbeKeygen @('-Y', 'verify', '-f', $script:EdSigners, '-I', 'probe@vsat', '-n', 'vsat-evidence', '-s', $script:EdSig.path) $bad).exit | Should -Not -Be 0
        }
        It '-Y verify rejects the wrong namespace' {
            (Invoke-ProbeKeygen @('-Y', 'verify', '-f', $script:EdSigners, '-I', 'probe@vsat', '-n', 'vsat-attestation', '-s', $script:EdSig.path) $script:Msg).exit | Should -Not -Be 0
        }
        It '-Y find-principals names the signer' {
            $r = Invoke-ProbeKeygen @('-Y', 'find-principals', '-f', $script:EdSigners, '-s', $script:EdSig.path)
            $r.exit | Should -Be 0 -Because $r.stderr
            $r.stdout.Trim() | Should -Be 'probe@vsat'
        }
        It '-Y check-novalidate accepts a good signature and rejects a tampered message' {
            $r = Invoke-ProbeKeygen @('-Y', 'check-novalidate', '-n', 'vsat-evidence', '-s', $script:EdSig.path) $script:Msg
            $r.exit | Should -Be 0 -Because $r.stderr
            (Invoke-ProbeKeygen @('-Y', 'check-novalidate', '-n', 'vsat-evidence', '-s', $script:EdSig.path) ([Text.Encoding]::UTF8.GetBytes('x'))).exit | Should -Not -Be 0
        }
        It '-Y verify -Overify-time rejects a key past valid-before and accepts it before' {
            $stale = Write-ProbeSigners $script:Ed 'valid-before="20200101"'
            $now = (Get-Date).ToUniversalTime().ToString('yyyyMMddHHmmss') + 'Z'
            $late = Invoke-ProbeKeygen @('-Y', 'verify', '-f', $stale, '-I', 'probe@vsat', '-n', 'vsat-evidence', '-s', $script:EdSig.path, "-Overify-time=$now") $script:Msg
            $late.exit | Should -Not -Be 0
            $early = Invoke-ProbeKeygen @('-Y', 'verify', '-f', $stale, '-I', 'probe@vsat', '-n', 'vsat-evidence', '-s', $script:EdSig.path, '-Overify-time=20190601000000Z') $script:Msg
            $early.exit | Should -Be 0 -Because $early.stderr
        }
    }
    Context 'ecdsa-sha2-nistp256' {
        It 'signs and verifies with a P-256 key' {
            $k = New-ProbeKey 'ecdsa' 'p256'
            ([IO.File]::ReadAllText("$k.pub")) | Should -Match '^ecdsa-sha2-nistp256 '
            $s = New-ProbeSignature $k $script:Msg
            $s.result.exit | Should -Be 0 -Because $s.result.stderr
            $v = Invoke-ProbeKeygen @('-Y', 'verify', '-f', (Write-ProbeSigners $k ''), '-I', 'probe@vsat', '-n', 'vsat-evidence', '-s', $s.path) $script:Msg
            $v.exit | Should -Be 0 -Because $v.stderr
        }
    }
}
