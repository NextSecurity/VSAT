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

function Get-VsatBuildDigests {
    # The catalog and rule digests of this build (manifest definitions in evidence-manifest-1.json).
    $ruleNames = [string[]]@(Get-VsatEmbeddedNames 'rules/')
    [Array]::Sort($ruleNames, [StringComparer]::Ordinal)
    return @{
        catalog = (Get-VsatSha256 -Text (Get-VsatEmbeddedText 'data/attack/attack-catalog.json'))
        rules = (Get-VsatCanonicalHash @($ruleNames | ForEach-Object { [ordered]@{ name = $_; sha256 = (Get-VsatSha256 -Text (Get-VsatEmbeddedText $_)) } }))
    }
}

function New-VsatEvidenceManifest {
    # -Names: the package entries already written to -OutputDir (manifest.json included; this file
    # cannot list itself). -Parent: lineage of a redacted package, never a reverse mapping.
    param([Parameter(Mandatory)][string]$OutputDir, [Parameter(Mandatory)][string[]]$Names, [Parameter(Mandatory)]$Results, [Parameter(Mandatory)]$Evidence, $Parent)
    $roles = @{ 'evidence.json' = 'raw-evidence'; 'results.json' = 'results'; 'manifest.json' = 'package-manifest'; 'report.html' = 'report'; 'collection.log' = 'log' }
    $build = Get-VsatBuildDigests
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
            catalog = $build.catalog
            rules = $build.rules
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
# (evidence manifest, no signature checked); Task 13 sets signed. Fresh runs carry none, and no
# results.evidenceManifest either (results.json cannot list its own digest).
$script:VsatAnalyzers.Add(@{
        name = 'provenance'; order = 0
        run = {
            param($Evidence, $Results)
            $p = $script:VsatPackageProvenance
            if ($p -and [object]::ReferenceEquals($p.evidence, $Evidence)) {
                $Results.provenance = $p.provenance
                # A replay may carry the input package's manifest: it describes that package, so no cycle.
                if ($p.evidenceManifest) { $Results.evidenceManifest = $p.evidenceManifest }
            }
        }
    })

#endregion Evidence manifest (v3)

#region Evidence signature and verification (v3)
# Signing uses the operator's own OpenSSH (SSHSIG, namespace vsat-evidence), so VSAT holds no crypto
# code and no keys. SSHSIG carries no signing time, so VSAT signs a small statement
# (vsat-evidence-signature/1): the sha256 of the zipped evidence-manifest.json, the signer's clock time
# and the key fingerprint. It sits beside the zip as <zip>.sigstatement.json, its signature as <zip>.sig;
# the zip, its receipt and the zipped manifests never change.

$script:VsatSignatureFormat = 'vsat-evidence-signature/1'
$script:VsatVerifyFormat = 'vsat-verify/1'
# The verify report of this session's -VerifyEvidence run and the evidence object it was replayed into.
$script:VsatVerifyState = $null

function ConvertTo-VsatProcessArgument {
    # CommandLineToArgvW quoting for ProcessStartInfo.Arguments (5.1 has no ArgumentList, C20); '' -> "".
    param([AllowEmptyString()][string]$Value)
    if ($Value -and $Value -notmatch '[\s"]') { return $Value }
    $s = [regex]::Replace($Value, '(\\*)"', '$1$1\"')
    $s = [regex]::Replace($s, '(\\+)$', '$1$1')
    return '"' + $s + '"'
}

function Invoke-VsatSshKeygen {
    # The only process VSAT starts (C20). Absolute path from Get-Command (CreateProcess would search
    # the current folder for a bare name), hand-quoted Arguments, message bytes on stdin, async reads,
    # 60 s then kill. Throws with an install hint when the program is missing.
    param([Parameter(Mandatory)][AllowEmptyString()][string[]]$Arguments, [byte[]]$InputBytes)
    $exe = @(Get-Command ssh-keygen -CommandType Application -ErrorAction SilentlyContinue)[0]
    if (-not $exe) { throw 'ssh-keygen was not found on PATH. Install the OpenSSH client (8.1 or later, with ssh-keygen -Y) to sign or verify evidence.' }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe.Source
    $psi.Arguments = (@($Arguments | ForEach-Object { ConvertTo-VsatProcessArgument $_ })) -join ' '
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    # .NET Framework (5.1) writes Console.InputEncoding's preamble into the redirected stdin as the
    # process starts; on a UTF-8 console that is EF BB BF before the message. 5.1 has no
    # StandardInputEncoding, so start with a UTF-8 encoding without one and put the old one back.
    $savedEncoding = $null
    if ($PSVersionTable.PSEdition -eq 'Desktop' -and [Console]::InputEncoding.GetPreamble().Length) {
        $savedEncoding = [Console]::InputEncoding
        [Console]::InputEncoding = New-Object System.Text.UTF8Encoding $false
        if ([Console]::InputEncoding.GetPreamble().Length) { [Console]::InputEncoding = $savedEncoding; throw 'ssh-keygen cannot be given the exact message: the console input encoding adds a byte order mark.' }
    }
    try { $p = [System.Diagnostics.Process]::Start($psi) }
    finally { if ($savedEncoding) { [Console]::InputEncoding = $savedEncoding } }
    try {
        $out = $p.StandardOutput.ReadToEndAsync()
        $err = $p.StandardError.ReadToEndAsync()
        if ($InputBytes) { $p.StandardInput.BaseStream.Write($InputBytes, 0, $InputBytes.Length) }
        $p.StandardInput.Close()
        if (-not $p.WaitForExit(60000)) { try { $p.Kill() } catch { }; throw 'ssh-keygen did not finish within 60 seconds.' }
        $p.WaitForExit()
        return @{ exit = $p.ExitCode; stdout = $out.Result; stderr = $err.Result }
    }
    finally { $p.Dispose() }
}

function Resolve-VsatKeyPath {
    # Resolve-Path's own "Cannot find path '...'" would carry the key path to the console and the log.
    param([Parameter(Mandatory)][string]$KeyRef)
    try { return (Resolve-Path -LiteralPath $KeyRef -ErrorAction Stop).ProviderPath }
    catch { throw 'the signing key file was not found: <path to your signing key>.' }
}

function Get-VsatSshKeyInfo {
    # Fingerprint and type of the signing key. -l reads the public part, so no passphrase prompt.
    # D2: Ed25519, or ECDSA P-256. The key path never goes into a message or an output.
    param([Parameter(Mandatory)][string]$KeyRef)
    # Resolved here: the child process knows neither PowerShell's current folder nor '~'.
    $r = Invoke-VsatSshKeygen -Arguments @('-l', '-f', (Resolve-VsatKeyPath $KeyRef))
    $line = @(([string]$r.stdout) -split "`r?`n" | Where-Object { $_.Trim() })[0]
    if ($r.exit -ne 0 -or [string]$line -notmatch '^(\d+) (SHA256:[A-Za-z0-9+/=]+) .*\(([A-Z0-9-]+)\)\s*$') { throw 'the signing key could not be read (give a private key file, or its .pub file when the key is in ssh-agent or on a hardware token).' }
    $type = switch ($Matches[3]) { 'ED25519' { 'ED25519' } 'ECDSA' { if ($Matches[1] -eq '256') { 'ECDSA-P256' } } }
    if (-not $type) { throw "a $($Matches[3]) $($Matches[1])-bit key is not accepted; use an Ed25519 or ECDSA P-256 key." }
    return @{ fingerprint = $Matches[2]; keyType = $type }
}

function Get-VsatSignedFingerprint {
    # The SHA256 fingerprint ssh-keygen prints for a good signature (stdout or stderr, by version).
    param($Result)
    if ((([string]$Result.stdout) + "`n" + ([string]$Result.stderr)) -match 'key (SHA256:[A-Za-z0-9+/=]+)') { return $Matches[1] }
    return $null
}

function Read-VsatPackageEntries {
    # name -> bytes for every entry; Read-VsatPackage has already checked names and limits.
    param([Parameter(Mandatory)][string]$Path)
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    $zip = [System.IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $Path).ProviderPath)
    try {
        $h = [ordered]@{}
        foreach ($e in $zip.Entries) { $h[$e.FullName] = Read-VsatZipEntryBytes $e }
        return $h
    }
    finally { $zip.Dispose() }
}

function Add-VsatEvidenceSignature {
    # Signs one package: the canonical statement bytes go to <zip>.sigstatement.json and, unchanged,
    # to the signer on stdin; the signature goes to <zip>.sig. Returns the statement.
    param([Parameter(Mandatory)][string]$ZipPath, [Parameter(Mandatory)][string]$KeyRef)
    $key = Get-VsatSshKeyInfo -KeyRef $KeyRef
    $keyPath = Resolve-VsatKeyPath $KeyRef
    $entries = Read-VsatPackageEntries -Path $ZipPath
    if (-not $entries.Contains('evidence-manifest.json')) { throw 'the package has no evidence-manifest.json to sign.' }
    $st = [ordered]@{
        format = $script:VsatSignatureFormat
        manifestSha256 = (Get-VsatSha256 -Bytes $entries['evidence-manifest.json'])
        package = [IO.Path]::GetFileName($ZipPath)
        signedUtc = (Get-VsatUtcNow)
        signerFingerprint = $key.fingerprint
        keyType = $key.keyType
        timeSource = 'signer clock (asserted, not trusted)'
    }
    $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-VsatCanonicalJson $st))
    $r = Invoke-VsatSshKeygen -Arguments @('-Y', 'sign', '-f', $keyPath, '-n', 'vsat-evidence') -InputBytes $bytes
    if ($r.exit -ne 0 -or [string]$r.stdout -notmatch 'BEGIN SSH SIGNATURE') {
        # The signer's messages name the key file; the path never reaches the console or the log.
        $why = ([string]$r.stderr).Replace($keyPath, '<key>').Replace($KeyRef, '<key>').Trim()
        throw "the signer failed (exit $($r.exit)): $why"
    }
    [IO.File]::WriteAllBytes("$ZipPath.sigstatement.json", $bytes)
    Write-VsatFile -Path "$ZipPath.sig" -Content ([string]$r.stdout)
    return $st
}

function Test-VsatSshSignature {
    # One SSHSIG check over -Message. With -TrustedSigners: principals from find-principals, then
    # -Y verify; -VerifyTime (yyyyMMddHHmmssZ) applies the keys' valid-after/valid-before at that time.
    # Without it: check-novalidate, self-asserted. Returns @{ state; fingerprint; principal; reason }.
    # VSAT 3.0.0 on a UTF-8 Windows PowerShell 5.1 console signed EF BB BF + message (see
    # Invoke-VsatSshKeygen). When the message fails, the same message after those 3 bytes is tried;
    # that still binds every byte of the message, and the result carries legacyBom.
    param([Parameter(Mandatory)][byte[]]$Message, [Parameter(Mandatory)][string]$SigPath, [Parameter(Mandatory)][string]$Namespace, [string]$TrustedSigners, [string]$VerifyTime)
    $time = @(if ($VerifyTime) { "-Overify-time=$VerifyTime" })
    $bomMessage = [byte[]](@(0xEF, 0xBB, 0xBF) + $Message)
    $check = {
        param([string[]]$CheckArgs)
        $r = Invoke-VsatSshKeygen -Arguments $CheckArgs -InputBytes $Message
        if ($r.exit -eq 0) { return @{ result = $r; legacyBom = $false } }
        $b = Invoke-VsatSshKeygen -Arguments $CheckArgs -InputBytes $bomMessage
        return @{ result = $b; legacyBom = ($b.exit -eq 0) }
    }
    if ($TrustedSigners) {
        $TrustedSigners = (Resolve-Path -LiteralPath $TrustedSigners).ProviderPath
        $f = Invoke-VsatSshKeygen -Arguments (@('-Y', 'find-principals', '-f', $TrustedSigners, '-s', $SigPath) + $time)
        $principals = @(([string]$f.stdout) -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        if ($f.exit -ne 0 -or -not $principals.Count) { return @{ state = 'invalid'; code = 'untrusted-key'; reason = 'the signing key is not in -TrustedSigners, or not valid at the package time (valid-after/valid-before)' } }
        foreach ($pr in $principals) {
            $v = & $check (@('-Y', 'verify', '-f', $TrustedSigners, '-I', $pr, '-n', $Namespace, '-s', $SigPath) + $time)
            if ($v.result.exit -eq 0) { return @{ state = 'trusted'; principal = $pr; fingerprint = (Get-VsatSignedFingerprint $v.result); legacyBom = $v.legacyBom } }
        }
        return @{ state = 'invalid'; code = 'bad-signature'; reason = 'the signature does not match the signed statement' }
    }
    $c = & $check @('-Y', 'check-novalidate', '-n', $Namespace, '-s', $SigPath)
    if ($c.result.exit -ne 0) { return @{ state = 'invalid'; code = 'bad-signature'; reason = 'the signature does not match the signed statement' } }
    return @{ state = 'self-asserted'; fingerprint = (Get-VsatSignedFingerprint $c.result); legacyBom = $c.legacyBom }
}

function Test-VsatAttestationSignature {
    # D6: an optional <file>.sig (namespace vsat-attestation) beside a manual attestation. Returns
    # signed-trusted, signed-self-asserted or unsigned; throws when a signature is there and fails.
    param([Parameter(Mandatory)][string]$Path, [string]$TrustedSigners)
    $sig = "$Path.sig"
    if (-not (Test-Path -LiteralPath $sig -PathType Leaf)) { return 'unsigned' }
    $r = Test-VsatSshSignature -Message ([IO.File]::ReadAllBytes($Path)) -SigPath $sig -Namespace 'vsat-attestation' -TrustedSigners $TrustedSigners
    if ($r.state -eq 'invalid') { throw "the attestation signature does not verify: $($r.reason)" }
    return "signed-$($r.state)"
}

function Test-VsatEvidencePackage {
    # -VerifyEvidence: checks a package and its detached signature without replaying it. Returns the
    # verify report (verify.json); exitCode per D8: 0 trusted, 2 unsigned, self-asserted or legacy,
    # 3 tamper, wrong or stale key, unsupported format, unsafe zip.
    param([Parameter(Mandatory)][string]$Path, [string]$TrustedSigners)
    $full = (Resolve-Path -LiteralPath $Path).ProviderPath
    $problems = [System.Collections.Generic.List[object]]::new()
    $fail = { param($code, $detail) $problems.Add([ordered]@{ code = $code; detail = $detail }) }
    $sig = [ordered]@{ state = 'absent'; fingerprint = $null; keyType = $null; principal = $null; signedUtc = $null; timeSource = $null; statementSha256 = $null; verifyTimeUtc = $null; trustedSigners = [bool]$TrustedSigners; legacyBom = $false; reason = $null }
    $em = $null; $label = $null; $integrity = 'ok'; $checked = 0; $recomputed = $null
    $entries = $null; $pkg = $null
    try { $pkg = Read-VsatPackage -Path $full; $entries = Read-VsatPackageEntries -Path $full }
    catch { & $fail 'unreadable-package' $_.Exception.Message }
    if ($entries) {
        # The file list to check: the evidence manifest's, or for a legacy package the zipped manifest.json's.
        $listed = $null; $exempt = 'evidence-manifest.json'
        if ($entries.Contains('evidence-manifest.json')) {
            try { $em = ConvertFrom-VsatJson ([Text.Encoding]::UTF8.GetString($entries['evidence-manifest.json'])) } catch { $em = $null }
            if (-not ($em -is [System.Collections.IDictionary]) -or [string]$em['format'] -ne $script:VsatEvidenceManifestFormat) {
                & $fail 'unsupported-manifest-format' "evidence-manifest.json format '$(if ($em -is [System.Collections.IDictionary]) { $em['format'] })' is not $($script:VsatEvidenceManifestFormat)"
                $em = $null
            }
            else { $listed = @($em.files) }
        }
        else {
            $integrity = 'legacy'
            $exempt = 'manifest.json'
            if ($entries.Contains('manifest.json')) { try { $listed = @((ConvertFrom-VsatJson ([Text.Encoding]::UTF8.GetString($entries['manifest.json']))).files) } catch { & $fail 'unreadable-package' 'manifest.json is not JSON' } }
        }
        if ($null -ne $listed) {
            $names = @{}
            foreach ($f in $listed) {
                $n = [string]$f.name
                if ($names.ContainsKey($n)) { & $fail 'duplicate-listing' "$n is listed twice"; continue }
                $names[$n] = $true
                if (-not $entries.Contains($n)) { & $fail 'missing-entry' "$n is listed but not in the package"; continue }
                if ((Get-VsatSha256 -Bytes $entries[$n]) -ne [string]$f.sha256) { & $fail 'digest-mismatch' "$n does not match its listed sha256"; continue }
                $checked++
            }
            # Ordinal: -ne and -cne compare by culture and ignore zero-width characters.
            foreach ($n in $entries.Keys) { if (-not [string]::Equals($n, $exempt, [StringComparison]::Ordinal) -and -not $names.ContainsKey($n)) { & $fail 'unlisted-entry' "$n is in the package but not listed" } }
        }
        if ($em -and -not $problems.Count) {
            # rawEvidence and results restate file digests. The other three are recomputed and reported,
            # not failed: evidence.json is already checked byte for byte, so a difference there means a
            # different VSAT build computed them, not a changed package.
            $d = $em.digests
            if ([string]$d.rawEvidence -ne (Get-VsatSha256 -Bytes $entries['evidence.json'])) { & $fail 'digest-mismatch' 'digests.rawEvidence does not match evidence.json' }
            if ($entries.Contains('results.json') -and [string]$d.results -ne (Get-VsatSha256 -Bytes $entries['results.json'])) { & $fail 'digest-mismatch' 'digests.results does not match results.json' }
            $build = Get-VsatBuildDigests
            $same = { param($a, $b) if ([string]$a -eq [string]$b) { 'same' } else { 'differs' } }
            $recomputed = [ordered]@{
                normalizedFacts = (& $same $d.normalizedFacts (Get-VsatNormalizedFactsDigest -Evidence $pkg.evidence))
                catalog = (& $same $d.catalog $build.catalog)
                rules = (& $same $d.rules $build.rules)
                note = 'normalizedFacts is recomputed from evidence.json; catalog and rules are compared with this VSAT build.'
            }
        }
        if (-not $problems.Count -and $entries.Contains('manifest.json')) {
            try { $label = [string](ConvertFrom-VsatJson ([Text.Encoding]::UTF8.GetString($entries['manifest.json']))).statusLabel } catch { $label = $null }
        }
    }
    # Signature over the statement; the statement must name this package's evidence manifest.
    $sigPath = "$full.sig"; $stPath = "$full.sigstatement.json"
    if (Test-Path -LiteralPath $sigPath -PathType Leaf) {
        $sig.state = 'invalid'
        if (-not (Test-Path -LiteralPath $stPath -PathType Leaf)) { & $fail 'statement-missing' "$([IO.Path]::GetFileName($stPath)) is missing" }
        elseif ($entries -and -not $entries.Contains('evidence-manifest.json')) { & $fail 'statement-mismatch' 'a signature beside a package with no evidence manifest' }
        else {
            $stBytes = [IO.File]::ReadAllBytes($stPath)
            $sig.statementSha256 = Get-VsatSha256 -Bytes $stBytes
            $st = $null
            try { $st = ConvertFrom-VsatJson ([Text.Encoding]::UTF8.GetString($stBytes)) } catch { $st = $null }
            if (-not ($st -is [System.Collections.IDictionary]) -or [string]$st['format'] -ne $script:VsatSignatureFormat) { & $fail 'statement-invalid' "the signed statement is not $($script:VsatSignatureFormat)" }
            else {
                $sig.signedUtc = [string]$st.signedUtc; $sig.keyType = [string]$st.keyType; $sig.timeSource = [string]$st.timeSource
                if ($entries -and [string]$st.manifestSha256 -ne (Get-VsatSha256 -Bytes $entries['evidence-manifest.json'])) { & $fail 'statement-mismatch' 'the signed statement names a different evidence-manifest.json' }
                # Key validity windows apply at the package's own time (manifest createdUtc), not today.
                $created = if ($em) { [string]$em.createdUtc } else { '' }
                if ($created -match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$') { $sig.verifyTimeUtc = $created }
                try {
                    $r = Test-VsatSshSignature -Message $stBytes -SigPath $sigPath -Namespace 'vsat-evidence' -TrustedSigners $TrustedSigners -VerifyTime $(if ($sig.verifyTimeUtc) { ($sig.verifyTimeUtc -replace '[-:T]', '') })
                    if ($r.state -eq 'invalid') { & $fail $r.code $r.reason }
                    elseif ($r.fingerprint -ne [string]$st.signerFingerprint) { & $fail 'fingerprint-mismatch' 'the statement names a different key than the one that signed it' }
                    else { $sig.fingerprint = $r.fingerprint; $sig.principal = $r.principal; $sig.legacyBom = [bool]$r.legacyBom; if (-not $problems.Count) { $sig.state = $r.state } }
                }
                catch { & $fail 'signer-unavailable' $_.Exception.Message }
            }
        }
        if ($sig.state -eq 'invalid') { $sig.reason = @($problems | ForEach-Object { $_.detail })[-1] }
    }
    if ($problems.Count) { $integrity = 'failed'; $label = $null; if ($sig.state -ne 'absent') { $sig.state = 'invalid' } }
    $outcome = if ($problems.Count) { 'invalid' } elseif ($sig.state -eq 'trusted' -and $em) { 'trusted' } elseif ($sig.state -eq 'self-asserted') { 'self-asserted' } elseif ($integrity -eq 'legacy') { 'legacy' } else { 'unsigned' }
    $tsr = "$full.tsr"
    return [ordered]@{
        format = $script:VsatVerifyFormat
        verifiedUtc = (Get-VsatUtcNow)
        package = [IO.Path]::GetFileName($full)
        packageSha256 = (Get-VsatSha256 -Path $full)
        receipt = (Get-VsatReceipt -Path $full)
        outcome = $outcome
        exitCode = $(switch ($outcome) { 'invalid' { 3 } 'trusted' { 0 } default { 2 } })
        integrity = [ordered]@{ state = $integrity; checkedFiles = $checked; problems = $problems.ToArray(); digests = $recomputed }
        signature = $sig
        assessmentStatus = $label
        evidenceManifest = $em
        timestamp = $(if (Test-Path -LiteralPath $tsr -PathType Leaf) { [ordered]@{ file = [IO.Path]::GetFileName($tsr); sha256 = (Get-VsatSha256 -Path $tsr); note = 'timestamp token present, not verified by VSAT' } } else { $null })
        note = 'A signature proves the package is unchanged since signing and that the signer held the key. It says nothing about whether the assessment is complete or the source systems reported truthfully.'
    }
}

function Write-VsatVerifyLines {
    # Signature and assessment completeness on two separate lines (R57). Package text is untrusted.
    param([Parameter(Mandatory)]$Verify)
    foreach ($p in @($Verify.integrity.problems)) { Write-Host (" Integrity: FAILED, {0}" -f (Protect-VsatText $p.detail)) -ForegroundColor Red }
    $s = $Verify.signature
    $detail = switch ($s.state) {
        'absent' { if ($Verify.integrity.state -eq 'legacy') { 'legacy package, no evidence manifest' } else { "no $($Verify.package).sig beside the package" } }
        'invalid' { Protect-VsatText $s.reason }
        default { '{0}, signed {1}, signer-asserted time{2}' -f $s.fingerprint, (Protect-VsatText $s.signedUtc), $(if ($s.legacyBom) { '; signed by VSAT 3.0.0 on Windows PowerShell 5.1, over a byte order mark and the statement' }) }
    }
    $color = switch ($s.state) { 'trusted' { 'Green' } 'invalid' { 'Red' } default { 'Yellow' } }
    Write-Host (" Signature: {0} ({1})" -f $s.state, $detail) -ForegroundColor $color
    $status = if ($Verify.assessmentStatus) { Protect-VsatText $Verify.assessmentStatus } elseif ($Verify.outcome -eq 'invalid') { 'not read (the package failed verification)' } else { 'unknown (no manifest.json in the package)' }
    Write-Host (" Assessment status: {0}" -f $status) -ForegroundColor Cyan
}

$script:VsatModeHandlers['SignEvidence'] = @{
    validate     = {
        param($A)
        if ($A.CollectOnly) { throw 'a -CollectOnly package has no evidence manifest to sign. Sign the evaluated package instead: -Replay <assessment.vsat.zip> -Cli -SignEvidence <key>.' }
        $null = Get-VsatSshKeyInfo -KeyRef ([string]$A.SignEvidence)
    }
    # After the zip and receipt, before the summary and the audit pack (which copies the signature).
    afterPackage = {
        param($A, $OutputDir, $Results)
        Stop-VsatProgressRenderer
        foreach ($name in @('assessment.vsat.zip', 'assessment.redacted.vsat.zip')) {
            $zip = Join-Path $OutputDir $name
            if ($name -ne 'assessment.vsat.zip' -and -not ($A.Redact -and (Test-Path -LiteralPath $zip))) { continue }
            try { $st = Add-VsatEvidenceSignature -ZipPath $zip -KeyRef ([string]$A.SignEvidence) }
            catch {
                Write-VsatLog -Level error -Source 'signature' -Message "Signing $name failed: $($_.Exception.Message)" -ErrorRecord $_ -Phase sign -ProblemId signing
                Write-Host (" SIGNING FAILED for {0}: {1}" -f $name, (Protect-VsatText $_.Exception.Message)) -ForegroundColor Red
                return @{ exitCode = 3 }
            }
            Write-VsatLog -Source 'signature' -Message "Signed $name with $($st.signerFingerprint) ($($st.keyType)); signature $name.sig over $name.sigstatement.json"
            Write-Host (" Signed by {0} ({1}) at {2}: {3}.sig" -f $st.signerFingerprint, $st.keyType, $st.signedUtc, $name) -ForegroundColor Green
        }
    }
}

$script:VsatModeHandlers['VerifyEvidence'] = @{
    validate       = { param($A) if ([string]$A.VerifyEvidence -match '\.json$') { throw 'verifies an evidence package (.vsat.zip), not a plain evidence.json.' } }
    # Before the package is opened for replay: a failed check stops here, with verify.json and exit 3.
    beforeReplay   = {
        param($A, $OutputDir)
        $v = Test-VsatEvidencePackage -Path ([string]$A.VerifyEvidence) -TrustedSigners ([string]$A.TrustedSigners)
        $script:VsatVerifyState = @{ verify = $v; evidence = $null }
        Write-VsatLog -Level $(if ($v.exitCode -eq 3) { 'error' } else { 'info' }) -Source 'verify' -Message "Verified $($v.package): $($v.outcome), signature $($v.signature.state), integrity $($v.integrity.state)"
        if ($v.exitCode -eq 3) {
            Stop-VsatProgressRenderer
            Add-VsatProblem -Phase verify -Id package -Message "Verification failed: $($v.outcome), signature $($v.signature.state), integrity $($v.integrity.state)"
            Write-VsatFile -Path (Join-Path $OutputDir 'verify.json') -Content (ConvertTo-VsatJson $v)
            Write-VsatVerifyLines $v
            return @{ exitCode = 3 }
        }
    }
    beforeAnalysis = {
        param($A, $Evidence)
        $s = $script:VsatVerifyState
        if (-not $s) { return }
        $s.evidence = $Evidence
        # Read-VsatPackage just set the provenance of this evidence; a checked signature makes it signed.
        $p = $script:VsatPackageProvenance
        if ($p -and [object]::ReferenceEquals($p.evidence, $Evidence) -and $s.verify.signature.state -in @('trusted', 'self-asserted')) {
            $p.provenance.state = 'signed'
            $p.provenance.signature = $s.verify.signature.state
            $p.provenance.signerFingerprint = $s.verify.signature.fingerprint
            $p.provenance.signedUtc = $s.verify.signature.signedUtc
        }
    }
    afterPackage   = {
        param($A, $OutputDir, $Results)
        # D8: a verify run exits 0/2/3, never with the findings code. Invoke-VsatMainBody returns
        # results.status.exitCode after the summary; results.json on disk keeps the replay's own code.
        if ($Results -and $Results.Contains('verify')) { $Results.status.exitCode = [int]$Results.verify.exitCode }
    }
}

# results.verify (the report reads it) and verify.json, only for the evidence the verify run replayed.
$script:VsatAnalyzers.Add(@{
        name = 'verify'; order = 1
        run = {
            param($Evidence, $Results)
            $s = $script:VsatVerifyState
            if ($s -and [object]::ReferenceEquals($s.evidence, $Evidence)) { $Results.verify = $s.verify }
        }
    })
$script:VsatOutputWriters.Add(@{
        name = 'verify.json'; order = 40
        write = {
            param($Evidence, $Results)
            if ($Results.Contains('verify')) { ConvertTo-VsatJson $Results.verify }
            else { ConvertTo-VsatJson ([ordered]@{ format = $script:VsatVerifyFormat; status = 'not-requested' }) }
        }
    })
$script:VsatSummaryLines.Add({ param($Results) if ($Results.Contains('verify')) { Write-VsatVerifyLines $Results.verify } })

#endregion Evidence signature and verification (v3)
