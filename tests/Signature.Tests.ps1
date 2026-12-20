BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    # Signing and verification of evidence packages (plan Task 13). Keys are throwaway keys made here
    # in TestDrive with no passphrase and removed with it; no key is committed.
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    $script:Base = Join-Path $TestDrive 'sig'
    New-Item -ItemType Directory -Path $script:Base | Out-Null
    function New-TestKey([string]$Name, [string]$Type = 'ed25519') {
        $p = Join-Path $script:Base $Name
        $a = @('-q', '-t', $Type, '-N', '', '-C', 'vsat-test', '-f', $p)
        if ($Type -eq 'ecdsa') { $a += @('-b', '256') }
        $r = Invoke-VsatSshKeygen -Arguments $a
        if ($r.exit -ne 0) { throw "key generation failed: $($r.stderr)" }
        return $p
    }
    function New-Signers([string]$Name, [string]$Key, [string]$Options) {
        $pub = ([IO.File]::ReadAllText("$Key.pub")).Trim() -split ' '
        $f = Join-Path $script:Base $Name
        [IO.File]::WriteAllText($f, 'auditor@vsat.test ' + $(if ($Options) { "$Options " }) + $pub[0] + ' ' + $pub[1] + "`n")
        return $f
    }
    function Get-Entries([string]$Zip) {
        $z = [System.IO.Compression.ZipFile]::OpenRead($Zip)
        try { $l = [System.Collections.Generic.List[object]]::new(); foreach ($e in $z.Entries) { $l.Add(@{ name = $e.FullName; bytes = (Read-VsatZipEntryBytes $e) }) }; return , $l }
        finally { $z.Dispose() }
    }
    function New-CaseZip([string]$Name, [scriptblock]$Mutate, [string]$From = $script:SignedZip) {
        # A copy of a signed package with its .sig and statement, after $Mutate edits the entry list.
        $entries = Get-Entries $From
        & $Mutate $entries
        $dir = Join-Path $script:Base "case-$Name"
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $zip = Join-Path $dir 'assessment.vsat.zip'
        $fs = [IO.File]::Open($zip, [IO.FileMode]::CreateNew)
        try {
            $za = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create)
            try { foreach ($e in $entries) { $s = $za.CreateEntry($e.name).Open(); try { $s.Write($e.bytes, 0, $e.bytes.Length) } finally { $s.Dispose() } } }
            finally { $za.Dispose() }
        }
        finally { $fs.Dispose() }
        foreach ($x in '.sig', '.sigstatement.json') { Copy-Item -LiteralPath "$From$x" -Destination "$zip$x" }
        return $zip
    }
    function Set-Entry($Entries, [string]$Name, [scriptblock]$Edit) {
        $e = @($Entries | Where-Object { $_.name -eq $Name })[0]
        $e.bytes = [Text.Encoding]::UTF8.GetBytes((& $Edit ([Text.Encoding]::UTF8.GetString($e.bytes))))
    }
    function Get-Codes($Verify) { @($Verify.integrity.problems | ForEach-Object { $_.code }) }
    function Get-Text($Records) { @($Records | ForEach-Object { [string]$_ }) }

    $script:KeyA = New-TestKey 'signer-a'
    $script:KeyB = New-TestKey 'signer-b'
    $script:TrustA = New-Signers 'trust-a' $script:KeyA
    $script:TrustB = New-Signers 'trust-b' $script:KeyB
    $script:FpA = (Get-VsatSshKeyInfo -KeyRef $script:KeyA).fingerprint

    # A small package with the import fixture (redacting the demo lab takes minutes), then a replay
    # of it that signs both the package and the redacted package, as an operator would run it.
    $ev = New-VsatEvidence -Mode fixture
    Import-VsatFacilityEvidence -Evidence $ev -Path (Join-Path $PSScriptRoot 'fixtures/v3/import/valid')
    $null = Write-VsatOutputs -Evidence $ev -Results (Get-TestResults $ev) -OutputDir (Join-Path $script:Base 'small')
    $script:SignedDir = Join-Path $script:Base 'signed'
    $script:SignOut = @(Invoke-VsatMain -A @{ Replay = (Join-Path $script:Base 'small/assessment.vsat.zip'); Cli = $true; NoBrowser = $true; Redact = $true; SignEvidence = $script:KeyA; OutputPath = $script:SignedDir } 6>&1)
    $script:SignedZip = Join-Path $script:SignedDir 'assessment.vsat.zip'
}

Describe 'Signing an evidence package (-SignEvidence)' {
    It 'writes a signed statement and a signature beside the package and the redacted package' {
        @($script:SignOut | Where-Object { $_ -is [int] })[-1] | Should -Be 0
        foreach ($z in 'assessment.vsat.zip', 'assessment.redacted.vsat.zip') {
            $zip = Join-Path $script:SignedDir $z
            "$zip.sig" | Should -Exist
            [IO.File]::ReadAllText("$zip.sig") | Should -Match 'BEGIN SSH SIGNATURE'
            $st = ConvertFrom-VsatJson ([IO.File]::ReadAllText("$zip.sigstatement.json"))
            $st.format | Should -Be 'vsat-evidence-signature/1'
            $st.package | Should -Be $z
            $st.signerFingerprint | Should -Be $script:FpA
            $st.keyType | Should -Be 'ED25519'
            $st.timeSource | Should -Be 'signer clock (asserted, not trusted)'
            $st.signedUtc | Should -Match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$'
            $em = @((Get-Entries $zip) | Where-Object { $_.name -eq 'evidence-manifest.json' })[0]
            $st.manifestSha256 | Should -Be (Get-VsatSha256 -Bytes $em.bytes)
            [IO.File]::ReadAllText("$zip.sigstatement.json") | Should -BeExactly (ConvertTo-VsatCanonicalJson $st)
        }
    }
    It 'keeps the receipt line last when signing' {
        $lines = @(Get-Text ($script:SignOut | Where-Object { $_ -isnot [int] }) | Where-Object { $_.Trim() })
        $lines[-1] | Should -Match '^ Receipt: [0-9A-Z-]+'
        @($lines | Where-Object { $_ -match '^ Signed by SHA256:\S+ \(ED25519\) at \S+Z: assessment(\.redacted)?\.vsat\.zip\.sig$' }).Count | Should -Be 2
        # The zip and its receipt are unchanged by signing.
        (Get-Content -Raw (Join-Path $script:SignedDir 'manifest.json') | ConvertFrom-Json).receipt | Should -Be (Get-VsatReceipt -Path $script:SignedZip)
    }
    It 'never writes the private key or its path into any output' {
        $body = @([IO.File]::ReadAllLines($script:KeyA) | Where-Object { $_ -notmatch '^-----' })
        foreach ($f in Get-ChildItem -Recurse -File $script:SignedDir) {
            $t = [IO.File]::ReadAllText($f.FullName)
            $t.Contains($script:KeyA) | Should -BeFalse -Because $f.Name
            $t.Contains('signer-a') | Should -BeFalse -Because $f.Name
            # The PEM marker, case-sensitive: ATT&CK coverage names technique T1552.004 'Private Keys'.
            $t | Should -Not -MatchExactly 'PRIVATE KEY'
            foreach ($b in $body) { $t.Contains($b) | Should -BeFalse -Because $f.Name }
        }
        (Get-Text $script:SignOut) -join "`n" | Should -Not -Match ([regex]::Escape($script:KeyA))
    }
    It 'resolves a relative key and signers path against the PowerShell folder, not the process folder' {
        Push-Location $script:Base
        try {
            (Get-VsatSshKeyInfo -KeyRef 'signer-a').fingerprint | Should -Be $script:FpA
            (Test-VsatEvidencePackage -Path $script:SignedZip -TrustedSigners 'trust-a').outcome | Should -Be 'trusted'
        }
        finally { Pop-Location }
    }
    It 'signs with an ECDSA P-256 key and refuses an RSA key' {
        $p256 = New-TestKey 'p256' 'ecdsa'
        $zip = Join-Path $script:Base 'p256.vsat.zip'
        Copy-Item -LiteralPath (Join-Path $script:Base 'small/assessment.vsat.zip') -Destination $zip
        (Add-VsatEvidenceSignature -ZipPath $zip -KeyRef $p256).keyType | Should -Be 'ECDSA-P256'
        (Test-VsatEvidencePackage -Path $zip -TrustedSigners (New-Signers 'trust-p256' $p256)).outcome | Should -Be 'trusted'
        { Get-VsatSshKeyInfo -KeyRef (New-TestKey 'rsa' 'rsa') } | Should -Throw '*RSA*not accepted*'
    }
    It 'refuses to sign a -CollectOnly package, before any output' {
        $out = Join-Path $script:Base 'collect'
        $all = @(Invoke-VsatMain -A @{ Demo = $true; Cli = $true; CollectOnly = $true; SignEvidence = $script:KeyA; NoBrowser = $true; OutputPath = $out } 6>&1)
        @($all | Where-Object { $_ -is [int] })[-1] | Should -Be 3
        (Get-Text $all) -join "`n" | Should -Match 'CollectOnly package has no evidence manifest'
        Join-Path $out 'assessment.vsat.zip' | Should -Not -Exist
    }
}

Describe 'Verifying an evidence package (-VerifyEvidence)' {
    It 'reports trusted with -TrustedSigners (exit 0) and self-asserted without (exit 2)' {
        [IO.File]::WriteAllText("$($script:SignedZip).tsr", 'token')
        try { $v = Test-VsatEvidencePackage -Path $script:SignedZip -TrustedSigners $script:TrustA }
        finally { Remove-Item -LiteralPath "$($script:SignedZip).tsr" }
        $v.outcome | Should -Be 'trusted'
        $v.exitCode | Should -Be 0
        $v.signature.state | Should -Be 'trusted'
        $v.signature.principal | Should -Be 'auditor@vsat.test'
        $v.signature.fingerprint | Should -Be $script:FpA
        $v.integrity.state | Should -Be 'ok'
        $v.integrity.checkedFiles | Should -Be @($v.evidenceManifest.files).Count
        $v.evidenceManifest.digests.normalizedFacts | Should -Match '^[0-9a-f]{64}$'
        $v.integrity.digests.normalizedFacts, $v.integrity.digests.catalog, $v.integrity.digests.rules | Should -Be @('same', 'same', 'same')
        $v.receipt | Should -Be (Get-VsatReceipt -Path $script:SignedZip)
        $v.timestamp.note | Should -Be 'timestamp token present, not verified by VSAT'
        $s = Test-VsatEvidencePackage -Path $script:SignedZip
        $s.outcome | Should -Be 'self-asserted'
        $s.exitCode | Should -Be 2
        $s.signature.fingerprint | Should -Be $script:FpA
    }
    It 'verifies the redacted package on its own' {
        $v = Test-VsatEvidencePackage -Path (Join-Path $script:SignedDir 'assessment.redacted.vsat.zip') -TrustedSigners $script:TrustA
        $v.outcome | Should -Be 'trusted'
        $v.evidenceManifest.parent.manifestSha256 | Should -Match '^[0-9a-f]{64}$'
    }
    It 'treats an unsigned v3 package as unsigned and a 2.8 package as legacy, exit 2' {
        $u = Test-VsatEvidencePackage -Path (Join-Path $script:Base 'small/assessment.vsat.zip') -TrustedSigners $script:TrustA
        $u.outcome, $u.exitCode, $u.signature.state | Should -Be @('unsigned', 2, 'absent')
        $l = Test-VsatEvidencePackage -Path (Join-Path $PSScriptRoot 'fixtures/compat-2.8/assessment.vsat.zip')
        $l.outcome, $l.exitCode, $l.integrity.state | Should -Be @('legacy', 2, 'legacy')
        $l.integrity.checkedFiles | Should -BeGreaterThan 0
        $l.assessmentStatus | Should -Be 'COMPLETE: FINDINGS PRESENT'
    }
    It 'detects <Case> (exit 3)' -ForEach @(
        @{ Case = 'a tampered results.json'; Code = 'digest-mismatch'; Detail = 'results.json*'; Mutate = { param($e) Set-Entry $e 'results.json' { param($t) $t + "`n" } } }
        @{ Case = 'a missing file'; Code = 'missing-entry'; Detail = 'findings.csv*'; Mutate = { param($e) $e.RemoveAll({ param($x) $x.name -eq 'findings.csv' }) | Out-Null } }
        @{ Case = 'an extra entry'; Code = 'unlisted-entry'; Detail = 'extra.txt*'; Mutate = { param($e) $e.Add(@{ name = 'extra.txt'; bytes = [byte[]](65, 66) }) } }
        @{ Case = 'an extra entry named like the manifest plus a zero-width space'; Code = 'unlisted-entry'; Detail = "evidence-manifest.json$([char]0x200B)*"; Mutate = { param($e) $e.Add(@{ name = "evidence-manifest.json$([char]0x200B)"; bytes = [byte[]](65, 66) }) } }
        @{ Case = 'a duplicate entry'; Code = 'unreadable-package'; Detail = '*duplicate*'; Mutate = { param($e) $e.Add(@{ name = 'evidence.json'; bytes = @($e | Where-Object { $_.name -eq 'evidence.json' })[0].bytes }) } }
        @{ Case = 'a ../ entry'; Code = 'unreadable-package'; Detail = '*unsafe path*'; Mutate = { param($e) $e.Add(@{ name = '../evil.txt'; bytes = [byte[]](65) }) } }
        @{ Case = 'an unsupported manifest format'; Code = 'unsupported-manifest-format'; Detail = '*vsat-evidence-manifest/9*'; Mutate = { param($e) Set-Entry $e 'evidence-manifest.json' { param($t) $t.Replace('vsat-evidence-manifest/1', 'vsat-evidence-manifest/9') } } }
        @{ Case = 'statusLabel edited in the zipped manifest.json'; Code = 'digest-mismatch'; Detail = 'manifest.json*'; Mutate = { param($e) Set-Entry $e 'manifest.json' { param($t) $t -replace '"statusLabel":\s*"[^"]*"', '"statusLabel": "COMPLETE: ALL CLEAR"' } } }
    ) {
        $zip = New-CaseZip ($Case -replace '\W', '') $Mutate
        $v = Test-VsatEvidencePackage -Path $zip -TrustedSigners $script:TrustA
        $v.exitCode | Should -Be 3
        $v.outcome | Should -Be 'invalid'
        @(Get-Codes $v)[0] | Should -Be $Code
        @($v.integrity.problems)[0].detail | Should -BeLike $Detail
        $v.signature.state | Should -Be 'invalid'
        $v.assessmentStatus | Should -BeNullOrEmpty
    }
    It 'detects a wrong key and a key outside valid-before (stale), and accepts the key inside its window' {
        (Get-Codes (Test-VsatEvidencePackage -Path $script:SignedZip -TrustedSigners $script:TrustB)) | Should -Be @('untrusted-key')
        $stale = New-Signers 'trust-stale' $script:KeyA 'valid-before="20200101000000Z"'
        $v = Test-VsatEvidencePackage -Path $script:SignedZip -TrustedSigners $stale
        $v.exitCode | Should -Be 3
        (Get-Codes $v) | Should -Be @('untrusted-key')
        # The window is read at the package's creation time, not today.
        $window = New-Signers 'trust-window' $script:KeyA 'valid-after="20200101000000Z",valid-before="20991231000000Z"'
        (Test-VsatEvidencePackage -Path $script:SignedZip -TrustedSigners $window).outcome | Should -Be 'trusted'
    }
    It 'detects a statement that names another manifest or another key' {
        $em = @((Get-Entries $script:SignedZip) | Where-Object { $_.name -eq 'evidence-manifest.json' })[0]
        foreach ($c in @(@{ code = 'statement-mismatch'; sha = ('0' * 64); fp = $script:FpA }, @{ code = 'fingerprint-mismatch'; sha = (Get-VsatSha256 -Bytes $em.bytes); fp = (Get-VsatSshKeyInfo -KeyRef $script:KeyB).fingerprint })) {
            $zip = New-CaseZip $c.code { param($e) }
            $st = [ordered]@{ format = 'vsat-evidence-signature/1'; manifestSha256 = $c.sha; package = 'assessment.vsat.zip'; signedUtc = '2026-12-18T00:00:00Z'; signerFingerprint = $c.fp; keyType = 'ED25519'; timeSource = 'signer clock (asserted, not trusted)' }
            $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-VsatCanonicalJson $st))
            [IO.File]::WriteAllBytes("$zip.sigstatement.json", $bytes)
            [IO.File]::WriteAllText("$zip.sig", (Invoke-VsatSshKeygen -Arguments @('-Y', 'sign', '-f', $script:KeyA, '-n', 'vsat-evidence') -InputBytes $bytes).stdout)
            $v = Test-VsatEvidencePackage -Path $zip -TrustedSigners $script:TrustA
            $v.exitCode | Should -Be 3
            (Get-Codes $v) | Should -Contain $c.code
        }
    }
    It 'fails with exit 3 and an install hint when ssh-keygen is not found' {
        $saved = $env:PATH
        $env:PATH = Join-Path $script:Base 'empty'
        try { $v = Test-VsatEvidencePackage -Path $script:SignedZip -TrustedSigners $script:TrustA }
        finally { $env:PATH = $saved }
        $v.exitCode | Should -Be 3
        (Get-Codes $v) | Should -Be @('signer-unavailable')
        @($v.integrity.problems)[0].detail | Should -BeLike '*Install the OpenSSH client*'
    }
    It 'replays a trusted package with the provenance signed, prints signature and assessment status separately, and exits 0' {
        $out = Join-Path $script:Base 'verified'
        $all = @(Invoke-VsatMain -A @{ VerifyEvidence = $script:SignedZip; TrustedSigners = $script:TrustA; Cli = $true; NoBrowser = $true; OutputPath = $out } 6>&1)
        @($all | Where-Object { $_ -is [int] })[-1] | Should -Be 0
        $lines = @(Get-Text ($all | Where-Object { $_ -isnot [int] }) | Where-Object { $_.Trim() })
        $lines[-1] | Should -Match '^ Receipt: [0-9A-Z-]+'
        @($lines | Where-Object { $_ -match "^ Signature: trusted \($([regex]::Escape($script:FpA)), signed \S+Z, signer-asserted time\)$" }).Count | Should -Be 1
        @($lines | Where-Object { $_ -eq ' Assessment status: COMPLETE: NO FAILING AUTOMATED CONTROLS' }).Count | Should -Be 1
        $res = ConvertFrom-VsatJson ([IO.File]::ReadAllText((Join-Path $out 'results.json')))
        $res.provenance.state | Should -Be 'signed'
        $res.provenance.signature | Should -Be 'trusted'
        $res.verify.outcome | Should -Be 'trusted'
        (ConvertFrom-VsatJson ([IO.File]::ReadAllText((Join-Path $out 'verify.json')))).signature.fingerprint | Should -Be $script:FpA
        # A verify run without -SignEvidence writes no signature of its own.
        @(Get-ChildItem -Recurse -File $out | Where-Object { $_.Name -like '*.sig' }) | Should -BeNullOrEmpty
    }
    It 'stops a tampered package before the replay: verify.json, exit 3, no receipt line' {
        $zip = New-CaseZip 'cli' { param($e) Set-Entry $e 'results.json' { param($t) $t + ' ' } }
        $out = Join-Path $script:Base 'tampered'
        $all = @(Invoke-VsatMain -A @{ VerifyEvidence = $zip; TrustedSigners = $script:TrustA; Cli = $true; NoBrowser = $true; OutputPath = $out } 6>&1)
        @($all | Where-Object { $_ -is [int] })[-1] | Should -Be 3
        $text = (Get-Text ($all | Where-Object { $_ -isnot [int] })) -join "`n"
        $text | Should -Match 'Integrity: FAILED, results\.json does not match'
        $text | Should -Match ' Signature: invalid '
        $text | Should -Match ' Assessment status: not read'
        $text | Should -Not -Match 'Receipt:'
        Join-Path $out 'verify.json' | Should -Exist
        Join-Path $out 'results.json' | Should -Not -Exist
    }

    It 'keeps a sign-off reviewer out of every redacted output of collect, replay and verify' {
        $canary = 'Dana Reviewer-Canary-6634'
        $ev = New-VsatEvidence -Mode fixture
        Import-VsatFacilityEvidence -Evidence $ev -Path (Join-Path $PSScriptRoot 'fixtures/v3/import/valid')
        $ev.scope.signoffs = @([ordered]@{ ruleId = 'ESXI-SVC-SSH'; asset = '*'; decision = 'satisfied'; reviewer = $canary; dateUtc = '2026-12-01'; evidenceRef = 'ticket-1' })
        $collect = Join-Path $script:Base 'rc-collect'
        $null = Write-VsatOutputs -Evidence $ev -Results (Get-TestResults $ev) -OutputDir $collect -Redact
        $replay = Join-Path $script:Base 'rc-replay'
        $null = @(Invoke-VsatMain -A @{ Replay = (Join-Path $collect 'assessment.vsat.zip'); Cli = $true; NoBrowser = $true; Redact = $true; SignEvidence = $script:KeyA; OutputPath = $replay } 6>&1)
        $verify = Join-Path $script:Base 'rc-verify'
        $null = @(Invoke-VsatMain -A @{ VerifyEvidence = (Join-Path $replay 'assessment.redacted.vsat.zip'); TrustedSigners = $script:TrustA; Cli = $true; NoBrowser = $true; OutputPath = $verify } 6>&1)
        # The paths under test are present: the replay copies the manifest's sign-offs, the verify checks them.
        (ConvertFrom-VsatJson ([IO.File]::ReadAllText((Join-Path $replay 'results.json')))).evidenceManifest.signoffs[0].reviewer | Should -Be $canary
        $vres = ConvertFrom-VsatJson ([IO.File]::ReadAllText((Join-Path $verify 'results.json')))
        $vres.verify.outcome | Should -Be 'trusted'
        @($vres.verify.evidenceManifest.signoffs).Count | Should -Be 1
        # Every redacted file and zip entry of collect and replay, and every output of the verify run.
        $files = @(foreach ($d in $collect, $replay) { Get-ChildItem -Recurse -File $d | Where-Object { $_.FullName -like '*redacted*' } }) + @(Get-ChildItem -Recurse -File $verify)
        $files.Count | Should -BeGreaterThan 10
        foreach ($f in $files) {
            $texts = if ($f.Extension -eq '.zip') { foreach ($e in (Get-Entries $f.FullName)) { @{ n = "$($f.Name)!$($e.name)"; t = [Text.Encoding]::UTF8.GetString($e.bytes) } } } else { @{ n = $f.FullName; t = [IO.File]::ReadAllText($f.FullName) } }
            foreach ($x in $texts) { $x.t | Should -Not -Match ([regex]::Escape($canary)) -Because $x.n }
        }
        # The original package keeps the name.
        [IO.File]::ReadAllText((Join-Path $collect 'evidence-manifest.json')) | Should -Match ([regex]::Escape($canary))
    }

    It 'keeps exception owners, approvers and import contacts out of every redacted output of collect and replay' {
        $canaries = 'Omar Owner-Canary-7712', 'Ada Approver-Canary-8823', 'Cy Contact-Canary-9934'
        $ev = New-VsatEvidence -Mode fixture
        Import-VsatFacilityEvidence -Evidence $ev -Path (Join-Path $PSScriptRoot 'fixtures/v3/import/valid')
        $ev.scope.exceptions = @([ordered]@{ ruleId = 'ESXI-SVC-SSH'; asset = '*'; owner = $canaries[0]; approver = $canaries[1]; rationale = 'jump host'; expires = '2099-01-01' })
        # An import record's free-text contact (the fixture's is an e-mail, which the e-mail pass already covers).
        $rec = @($ev.assets | Where-Object { $_.facts.Contains('import') -and $_.facts.import.value.Contains('contact') })[0]
        $rec.facts.import.value.contact = $canaries[2]
        $collect = Join-Path $script:Base 'rx-collect'
        $null = Write-VsatOutputs -Evidence $ev -Results (Get-TestResults $ev) -OutputDir $collect -Redact
        $replay = Join-Path $script:Base 'rx-replay'
        $null = @(Invoke-VsatMain -A @{ Replay = (Join-Path $collect 'assessment.vsat.zip'); Cli = $true; NoBrowser = $true; Redact = $true; OutputPath = $replay } 6>&1)
        # The paths under test are present: findings and the exception register carry the owner and approver.
        $res = ConvertFrom-VsatJson ([IO.File]::ReadAllText((Join-Path $replay 'results.json')))
        @($res.compliance.exceptions)[0].owner | Should -Be $canaries[0]
        @($res.compliance.exceptions)[0].approver | Should -Be $canaries[1]
        $files = @(foreach ($d in $collect, $replay) { Get-ChildItem -Recurse -File $d | Where-Object { $_.FullName -like '*redacted*' } })
        $files.Count | Should -BeGreaterThan 10
        foreach ($f in $files) {
            $texts = if ($f.Extension -eq '.zip') { foreach ($e in (Get-Entries $f.FullName)) { @{ n = "$($f.Name)!$($e.name)"; t = [Text.Encoding]::UTF8.GetString($e.bytes) } } } else { @{ n = $f.FullName; t = [IO.File]::ReadAllText($f.FullName) } }
            foreach ($x in $texts) { foreach ($c in $canaries) { $x.t | Should -Not -Match ([regex]::Escape($c)) -Because $x.n } }
        }
        # The original package keeps the names.
        $orig = [IO.File]::ReadAllText((Join-Path $collect 'evidence.json'))
        foreach ($c in $canaries) { $orig | Should -Match ([regex]::Escape($c)) }
    }
}

Describe 'Command line: a signed demo run and its verification' {
    BeforeAll {
        # Child processes of the edition under test: the demo lab has findings (exit 1), so the verify
        # run shows that -VerifyEvidence replaces the findings exit code.
        $script:CliDemo = Join-Path $script:Base 'cli-demo'
        $script:DemoLines = @(& $script:Shell -NoProfile -File $script:VsatScript -Demo -Cli -NoBrowser -SignEvidence $script:KeyA -OutputPath $script:CliDemo 2>&1 | ForEach-Object { [string]$_ })
        $script:DemoExit = $LASTEXITCODE
        $script:CliVerify = Join-Path $script:Base 'cli-verify'
        $script:VerLines = @(& $script:Shell -NoProfile -File $script:VsatScript -VerifyEvidence (Join-Path $script:CliDemo 'assessment.vsat.zip') -TrustedSigners $script:TrustA -Cli -NoBrowser -OutputPath $script:CliVerify 2>&1 | ForEach-Object { [string]$_ })
        $script:VerExit = $LASTEXITCODE
    }
    It 'signs the demo package and keeps the receipt line last' {
        $script:DemoExit | Should -Be 1
        $lines = @($script:DemoLines | Where-Object { $_.Trim() })
        $lines[-1] | Should -Match '^ Receipt: [0-9A-Z-]+'
        @($lines | Where-Object { $_ -match '^ Signed by SHA256:' }).Count | Should -Be 1
        Join-Path $script:CliDemo 'assessment.vsat.zip.sig' | Should -Exist
        ($script:DemoLines -join "`n").Contains($script:KeyA) | Should -BeFalse
    }
    It 'verifies it with exit 0 (never the findings exit 1), two separate lines and the receipt last' {
        $script:VerExit | Should -Be 0
        $lines = @($script:VerLines | Where-Object { $_.Trim() })
        $lines[-1] | Should -Match '^ Receipt: [0-9A-Z-]+'
        @($lines | Where-Object { $_ -match '^ Signature: trusted \(SHA256:' }).Count | Should -Be 1
        @($lines | Where-Object { $_ -eq ' Assessment status: COMPLETE: FINDINGS PRESENT' }).Count | Should -Be 1
        $res = ConvertFrom-VsatJson ([IO.File]::ReadAllText((Join-Path $script:CliVerify 'results.json')))
        $res.status.exitCode | Should -Be 1
        $res.provenance.state | Should -Be 'signed'
    }
}

Describe 'Signed manual attestations (-ImportEvidence)' {
    It 'reads a signed attestation as signed-trusted, self-asserted without -TrustedSigners, an unsigned one as unsigned, and rejects a bad signature' {
        $dir = Join-Path $script:Base 'attest'
        New-Item -ItemType Directory -Path $dir | Out-Null
        foreach ($n in 'signed', 'plain', 'forged') { [IO.File]::WriteAllText((Join-Path $dir "$n.json"), "[{ `"id`": `"att-$n`", `"name`": `"UPS bypass closed`", `"attestedBy`": `"facilities`" }]") }
        $sign = { param($file, $bytes) [IO.File]::WriteAllText("$file.sig", (Invoke-VsatSshKeygen -Arguments @('-Y', 'sign', '-f', $script:KeyA, '-n', 'vsat-attestation') -InputBytes $bytes).stdout) }
        & $sign (Join-Path $dir 'signed.json') ([IO.File]::ReadAllBytes((Join-Path $dir 'signed.json')))
        & $sign (Join-Path $dir 'forged.json') ([Text.Encoding]::UTF8.GetBytes('something else'))
        $src = foreach ($n in 'signed', 'plain', 'forged') { "{ `"id`": `"$n`", `"kind`": `"attestation`", `"file`": `"$n.json`", `"format`": `"json`", `"collectedUtc`": `"2026-12-01T08:00:00Z`", `"owner`": `"facilities`" }" }
        [IO.File]::WriteAllText((Join-Path $dir 'import.json'), "{ `"format`": `"vsat-import/1`", `"sources`": [ $($src -join ', ') ] }")
        $state = {
            param($Signers)
            $ev = New-VsatEvidence -Mode fixture
            Import-VsatFacilityEvidence -Evidence $ev -Path $dir -TrustedSigners $Signers
            $h = @{}
            foreach ($a in $ev.assets) { $h[$a.id] = $a.provenance.signature }
            foreach ($c in $ev.collection.collectors) { $h[$c.name] = $c.status }
            return $h
        }
        $t = & $state $script:TrustA
        $t['import:signed:att-signed'] | Should -Be 'signed-trusted'
        $t['import:plain:att-plain'] | Should -Be 'unsigned'
        $t['import:forged'] | Should -Be 'error'
        $t.ContainsKey('import:forged:att-forged') | Should -BeFalse
        (& $state '')['import:signed:att-signed'] | Should -Be 'signed-self-asserted'
        (& $state $script:TrustB)['import:signed'] | Should -Be 'error'
    }
}

Describe 'Signed bytes are the statement file bytes on every PowerShell edition' {
    # .NET Framework's Process.Start writes Console.InputEncoding's preamble into a redirected stdin;
    # with a UTF-8 console (code page 65001) that put EF BB BF in front of every signed message on 5.1.
    BeforeAll {
        $script:SavedInputEncoding = $null
        if ($PSVersionTable.PSEdition -eq 'Desktop') {
            # Reproduce the UTF-8 console of the GitHub runner on any 5.1 host.
            $script:SavedInputEncoding = [Console]::InputEncoding
            [Console]::InputEncoding = New-Object Text.UTF8Encoding $true
        }
        function Invoke-ViaShell([string]$Command) {
            # The documented command uses '<', which PowerShell lacks: run it in cmd or sh.
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            if ($env:OS -eq 'Windows_NT') { $psi.FileName = 'cmd.exe'; $psi.Arguments = "/d /s /c `"$Command`"" }
            else { $psi.FileName = '/bin/sh'; $psi.Arguments = "-c `"$Command`"" }
            $psi.UseShellExecute = $false
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true
            $p = [System.Diagnostics.Process]::Start($psi)
            try {
                $out = $p.StandardOutput.ReadToEndAsync(); $err = $p.StandardError.ReadToEndAsync()
                $p.WaitForExit()
                return @{ exit = $p.ExitCode; text = $out.Result + $err.Result }
            }
            finally { $p.Dispose() }
        }
    }
    AfterAll { if ($script:SavedInputEncoding) { [Console]::InputEncoding = $script:SavedInputEncoding } }

    It 'gives ssh-keygen the exact message bytes on stdin, with no BOM' {
        # Ed25519 signatures are deterministic: signing the file by path and the same bytes on stdin
        # gives the same signature only when stdin carried exactly those bytes.
        $file = Join-Path $script:Base 'stdin-probe.json'
        $bytes = [Text.Encoding]::UTF8.GetBytes('{"probe":"stdin bytes"}')
        [IO.File]::WriteAllBytes($file, $bytes)
        $byPath = Invoke-VsatSshKeygen -Arguments @('-Y', 'sign', '-f', $script:KeyA, '-n', 'vsat-evidence', $file)
        $byPath.exit | Should -Be 0
        $byStdin = Invoke-VsatSshKeygen -Arguments @('-Y', 'sign', '-f', $script:KeyA, '-n', 'vsat-evidence') -InputBytes $bytes
        $byStdin.exit | Should -Be 0
        # Win32-OpenSSH writes CRLF to stdout and LF to the .sig file; the armored signature is the same.
        (([string]$byStdin.stdout) -replace "`r", '').Trim() | Should -BeExactly (([IO.File]::ReadAllText("$file.sig")) -replace "`r", '').Trim()
        if ($script:SavedInputEncoding) { [Console]::InputEncoding.GetPreamble().Length | Should -Be 3 -Because 'the console input encoding is restored' }
    }
    It 'passes the documented ssh-keygen -Y verify command on a VSAT-signed package' {
        $r = Invoke-ViaShell "ssh-keygen -Y verify -f $($script:TrustA) -I auditor@vsat.test -n vsat-evidence -s $($script:SignedZip).sig < $($script:SignedZip).sigstatement.json"
        $r.exit | Should -Be 0 -Because $r.text
        $r.text | Should -Match 'Good "vsat-evidence" signature'
    }
    It 'verifies a VSAT 3.0.0 Windows PowerShell 5.1 signature (EF BB BF + statement) and marks it legacy' {
        # What 3.0.0 signed on a UTF-8 5.1 console: the BOM, then the statement file bytes.
        $zip = New-CaseZip 'bom-signed' { param($e) }
        $bom = Join-Path $script:Base 'bom-statement.json'
        [IO.File]::WriteAllBytes($bom, [byte[]](@(0xEF, 0xBB, 0xBF) + [IO.File]::ReadAllBytes("$zip.sigstatement.json")))
        (Invoke-VsatSshKeygen -Arguments @('-Y', 'sign', '-f', $script:KeyA, '-n', 'vsat-evidence', $bom)).exit | Should -Be 0
        Copy-Item -LiteralPath "$bom.sig" -Destination "$zip.sig" -Force
        $v = Test-VsatEvidencePackage -Path $zip -TrustedSigners $script:TrustA
        $v.outcome, $v.exitCode, $v.signature.state, $v.signature.legacyBom | Should -Be @('trusted', 0, 'trusted', $true)
        $v.signature.fingerprint | Should -Be $script:FpA
        $s = Test-VsatEvidencePackage -Path $zip
        $s.outcome, $s.exitCode, $s.signature.legacyBom | Should -Be @('self-asserted', 2, $true)
        # Get-Text, not Out-String: 5.1 wraps Out-String at the console width.
        ((Get-Text (Write-VsatVerifyLines $v 6>&1)) -join "`n") | Should -Match 'Signature: trusted \(.*VSAT 3\.0\.0 on Windows PowerShell 5\.1'
        # A current signature is not legacy, and a changed statement fails with or without the BOM.
        (Test-VsatEvidencePackage -Path $script:SignedZip -TrustedSigners $script:TrustA).signature.legacyBom | Should -BeFalse
        [IO.File]::WriteAllText("$zip.sigstatement.json", [IO.File]::ReadAllText("$zip.sigstatement.json").Replace('signer clock', 'signer Clock'))
        $t = Test-VsatEvidencePackage -Path $zip -TrustedSigners $script:TrustA
        $t.exitCode | Should -Be 3
        (Get-Codes $t) | Should -Contain 'bad-signature'
    }
}
