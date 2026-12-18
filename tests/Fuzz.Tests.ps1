BeforeDiscovery {
    $script:GitOk = [bool](Get-Command git -CommandType Application -ErrorAction SilentlyContinue) -and (Test-Path (Join-Path (Split-Path -Parent $PSScriptRoot) '.git'))
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    # Parser fuzzing (R82, plan Task 18): fixed seed, 500 mutated inputs per parser. Each case must
    # parse, or throw a controlled VSAT error (a VSAT 'throw "<message>"'), within a per-case timeout,
    # and write nothing outside TestDrive. Cases run in a second runspace with vsat.ps1 loaded, so a
    # case that hangs is stopped instead of hanging the run.
    $script:FuzzSeed = 20261217
    $script:Cases = 500
    $script:CaseTimeoutMs = 15000
    $script:Fx = Join-Path $PSScriptRoot 'fixtures/v3'
    $script:GitBefore = if (Test-Path (Join-Path $script:RepoRoot '.git')) { (& git -C $script:RepoRoot status --porcelain --untracked-files=all) -join "`n" } else { $null }

    # Mutation vocabulary: JSON values and keys VSAT readers look at, and characters that break parsers.
    $script:FuzzValues = @('null', 'true', 'false', '0', '-1', '1e308', '1.5', '""', '"any"', '"../../x"', '"/etc/passwd"', '"C:\\x"', '"2026-02-30T25:61:00Z"',
        '[]', '{}', '[null]', '[1,"a",{}]', '{"id":null}', '{"id":1}', '{"results":[]}', '{"Members":[]}', '"import:x:y"', '"deny"', '"allow"', '"any"',
        ('"' + ('A' * 5000) + '"'), '"\u0000"', '"\ud800"', '"password"', '"redundancy-group"', '"vsat-scenario/1"', '"vsat-evidence-manifest/1"')
    $script:FuzzKeys = @('"id"', '"kind"', '"password"', '"results"', '"count"', '"next"', '"Members"', '"Members@odata.count"', '"@odata.id"', '"Links"', '"format"', '"files"',
        '"scenarios"', '"remove"', '"nodeId"', '"control"', '"edgeKind"', '"members"', '"mode"', '"from"', '"to"', '"type"', '""', '"__proto__"', '"sha256"', '"name"', '"digests"')
    $script:FuzzChars = @('{', '}', '[', ']', '"', ',', ':', '\', '\u', [string][char]0, [string][char]0xFEFF, [string][char]0xD800, [string][char]0x202E, "`r`n", "`n", "`r", '=cmd|', '../', ';', [string][char]0xE9, '1e999', 'null')
    $script:TokenRx = [regex]'"(?:[^"\\]|\\.)*"(\s*:)?|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|\btrue\b|\bfalse\b|\bnull\b'
    function Get-FuzzMutant {
        # One to three mutations: replace a JSON value or key token (weighted: keeps the input
        # parseable and reaches the semantic checks), flip, insert, delete, duplicate, truncate, nest, splice.
        param([string]$Text, [string[]]$Others, [System.Random]$R)
        $t = $Text
        for ($i = 1 + $R.Next(3); $i -gt 0; $i--) {
            $len = $t.Length
            $pos = if ($len) { $R.Next($len) } else { 0 }
            $span = [math]::Min($len - $pos, 1 + $R.Next(24))
            switch ($R.Next(11)) {
                { $_ -le 3 } {
                    $ms = $script:TokenRx.Matches($t)
                    if ($ms.Count) {
                        $m = $ms[$R.Next($ms.Count)]
                        $rep = if ($m.Groups[1].Success) { $script:FuzzKeys[$R.Next($script:FuzzKeys.Count)] + ':' } else { $script:FuzzValues[$R.Next($script:FuzzValues.Count)] }
                        $t = $t.Substring(0, $m.Index) + $rep + $t.Substring($m.Index + $m.Length)
                    }
                }
                4 { if ($len) { $t = $t.Substring(0, $pos) + $script:FuzzChars[$R.Next($script:FuzzChars.Count)] + $t.Substring($pos + 1) } }
                5 { $t = $t.Insert($pos, $script:FuzzChars[$R.Next($script:FuzzChars.Count)]) }
                6 { $t = $t.Remove($pos, $span) }
                7 { $t = $t.Insert($pos, $t.Substring($pos, $span) * (1 + $R.Next(40))) }
                8 { $t = $t.Substring(0, $pos) }
                9 { $k = 1 + $R.Next(40); $t = $t.Insert($pos, $(if ($R.Next(2)) { '[' * $k } else { '{"a":' * $k })) }
                10 { $o = $Others[$R.Next($Others.Count)]; $t = $t.Substring(0, $pos) + $o.Substring($R.Next([math]::Max(1, $o.Length))) }
            }
        }
        return $t
    }

    # The case runner, inside the second runspace. Returns @{ outcome = parsed|rejected|crash; detail; exit }.
    $script:Runner = @'
param([string]$Target, [string]$Path, [string]$Kind)
# Engine errors that a wrapper would hand back as text: a crash, not a VSAT rejection.
$engine = '(?i)null-valued|cannot index into a null|index was outside|object reference not set|method invocation failed|cannot convert|cannot find an overload|cannot be found on this object|is not recognized as'
$r = @{ outcome = 'parsed'; detail = $null; exit = $null }
$classify = {
    param($e)
    if ($e.Exception -is [System.Management.Automation.RuntimeException] -and $e.FullyQualifiedErrorId -eq $e.Exception.Message) { $r.outcome = 'rejected'; $r.detail = $e.Exception.Message }
    else { $r.outcome = 'crash'; $r.detail = "$($e.FullyQualifiedErrorId): $($e.Exception.Message)" }
}
$dir = Split-Path -Parent $Path
$text = [IO.File]::ReadAllText($Path)
switch ($Target) {
    { $_ -in 'csv', 'json', 'netbox', 'redfish' } {
        try { $null = @(& $VsatImportReaders[$Target] $text @{ id = 'fz' }) } catch { & $classify $_ }
        # The whole file check (limits, secrets, record checks) must reject quietly, never throw.
        try {
            $x = Read-VsatImportSource -Source @{ id = 'fz'; kind = $Kind; format = $Target; file = (Split-Path -Leaf $Path) } -Dir $dir
            if (-not $x.ContainsKey('records') -and -not $x.ContainsKey('error')) { $r.outcome = 'crash'; $r.detail = 'Read-VsatImportSource returned neither records nor error' }
            elseif ($x.error -match $engine) { $r.outcome = 'crash'; $r.detail = "Read-VsatImportSource: $($x.error)" }
            elseif ($r.outcome -eq 'rejected' -and -not $x.error) { $r.outcome = 'crash'; $r.detail = "the reader rejected it ($($r.detail)) but Read-VsatImportSource accepted it" }
        }
        catch { $r.outcome = 'crash'; $r.detail = "Read-VsatImportSource threw: $($_.Exception.Message)" }
    }
    'manifest' { try { $null = Read-VsatImportManifest -Path $dir } catch { & $classify $_ } }
    'scenario' { try { $null = Read-VsatScenarioFile -Path $Path } catch { & $classify $_ } }
    'plan' { try { $null = Read-VsatPlanFile -Path $Path } catch { & $classify $_ } }
    'templates' {
        # The templates ship inside vsat.ps1, so JSON that does not parse never reaches the checker.
        $d = $null
        try { $d = ConvertFrom-VsatJson $text } catch { $r.outcome = 'rejected'; $r.detail = 'not JSON' }
        if ($r.outcome -eq 'parsed') { try { $null = Get-VsatPlanTemplates -Data $d } catch { & $classify $_ } }
    }
    'package' {
        try { $null = Read-VsatPackage -Path $Path } catch { & $classify $_ }
        try {
            $v = Test-VsatEvidencePackage -Path $Path
            $r.exit = $v.exitCode
            foreach ($p in @($v.integrity.problems)) { if ([string]$p.detail -match $engine) { $r.outcome = 'crash'; $r.detail = "verify: $($p.detail)" } }
        }
        catch { $r.outcome = 'crash'; $r.detail = "Test-VsatEvidencePackage threw: $($_.Exception.Message)" }
    }
}
$r
'@
    $script:Ps = [powershell]::Create()
    $q = { param([string]$s) "'" + $s.Replace("'", "''") + "'" }
    [void]$script:Ps.AddScript(". $(& $q $script:VsatScript) -LibraryMode; Initialize-VsatProgress; `$script:VsatQuiet = `$true; Set-Location -LiteralPath $(& $q $TestDrive)", $false)
    [void]$script:Ps.Invoke()
    if ($script:Ps.HadErrors) { throw "fuzz runspace did not load vsat.ps1: $($script:Ps.Streams.Error | Select-Object -First 1)" }

    function Invoke-FuzzTarget {
        # Runs $script:Cases cases. Text targets write each case to <dir>/$File: cases below the seed
        # count are the seeds unmutated and must parse. -Make (the verifier) writes case $i itself and
        # returns @{ path; seed; mustFail; why }; a mustFail case must exit 3.
        param([string]$Target, [int]$Offset, [string[]]$Seeds, [string]$File, [string]$Kind, [scriptblock]$Make)
        $R = [System.Random]::new($script:FuzzSeed + $Offset)
        if (-not $Make) {
            $dir = Join-Path $TestDrive $Target
            $null = New-Item -ItemType Directory -Path $dir
            $path = Join-Path $dir $File
            $utf8 = [System.Text.UTF8Encoding]::new($false)
        }
        $bad = [System.Collections.Generic.List[string]]::new()
        $count = @{ parsed = 0; rejected = 0; crash = 0 }
        $slowest = 0; $sw = [Diagnostics.Stopwatch]::StartNew()
        for ($i = 0; $i -lt $script:Cases; $i++) {
            $c = if ($Make) { & $Make $i $R } else {
                $t = if ($i -lt $Seeds.Count) { $Seeds[$i] } else { Get-FuzzMutant -Text $Seeds[$R.Next($Seeds.Count)] -Others $Seeds -R $R }
                [IO.File]::WriteAllText($path, $t, $utf8)
                @{ path = $path; kind = $Kind; seed = ($i -lt $Seeds.Count) }
            }
            $script:Ps.Commands.Clear(); $script:Ps.Streams.ClearStreams()
            [void]$script:Ps.AddScript($script:Runner).AddArgument($Target).AddArgument($c.path).AddArgument([string]$c.kind)
            $t0 = $sw.ElapsedMilliseconds
            $h = $script:Ps.BeginInvoke()
            if (-not $h.AsyncWaitHandle.WaitOne($script:CaseTimeoutMs)) {
                [void]$script:Ps.BeginStop($null, $null)
                $script:Hung = $true   # a case stuck in .NET code ignores the stop; Dispose would wait for it
                $bad.Add("case ${i}: no result within $($script:CaseTimeoutMs) ms (hang); later cases not run")
                break
            }
            $out = @($script:Ps.EndInvoke($h))
            $slowest = [math]::Max($slowest, $sw.ElapsedMilliseconds - $t0)
            $res = if ($out.Count) { $out[-1].psobject.BaseObject } else { @{ outcome = 'crash'; detail = 'no result' } }
            if ($script:Ps.Streams.Error.Count) { $res = @{ outcome = 'crash'; detail = "error stream: $($script:Ps.Streams.Error[0])"; exit = $res.exit } }
            $count[$res.outcome]++
            if ($res.outcome -eq 'crash') { $bad.Add("case ${i}: $($res.detail)") }
            elseif ($c.seed -and $res.outcome -ne 'parsed') { $bad.Add("case ${i} (unmutated seed) was rejected: $($res.detail)") }
            if ($Target -eq 'package') {
                if ($res.exit -notin 2, 3) { $bad.Add("case ${i}: verify exit $($res.exit) without a trusted signer") }
                elseif ($c.mustFail -and $res.exit -ne 3) { $bad.Add("case ${i}: $($c.why), verify exit $($res.exit), expected 3") }
                elseif ($c.seed -and $res.exit -ne 2) { $bad.Add("case ${i} (seed package): verify exit $($res.exit), expected 2") }
            }
        }
        Write-Host ("  fuzz {0}: {1} cases in {2:n1} s (slowest {3} ms): {4} parsed, {5} rejected, {6} crash" -f $Target, $i, $sw.Elapsed.TotalSeconds, $slowest, $count.parsed, $count.rejected, $count.crash)
        return $bad
    }

    $script:Read = { param([string[]]$Paths) @(foreach ($p in $Paths) { [IO.File]::ReadAllText($p) }) }
}

AfterAll {
    if ($script:Ps -and -not $script:Hung) { $script:Ps.Dispose() }
}

Describe 'Parser fuzzing (Task 18, R82)' {
    It 'import CSV reader' {
        $seeds = & $script:Read @(Get-ChildItem (Join-Path $script:Fx 'import/valid'), (Join-Path $script:Fx 'scenarios/estate') -Recurse -Filter '*.csv' | Sort-Object FullName | ForEach-Object FullName)
        @(Invoke-FuzzTarget 'csv' 1 $seeds 'data.csv' 'switch') | Should -BeNullOrEmpty
    }
    It 'import JSON reader' {
        $seeds = & $script:Read @(foreach ($f in 'import/valid/switches.json', 'import/valid/deps.json', 'scenarios/estate/services.json', 'scenarios/estate/deps.json') { Join-Path $script:Fx $f })
        @(Invoke-FuzzTarget 'json' 2 $seeds 'data.json' 'switch') | Should -BeNullOrEmpty
    }
    It 'NetBox export reader' {
        @(Invoke-FuzzTarget 'netbox' 3 (& $script:Read (Join-Path $script:Fx 'import/netbox/netbox.json')) 'netbox.json' 'dcim-device') | Should -BeNullOrEmpty
    }
    It 'Redfish export reader' {
        @(Invoke-FuzzTarget 'redfish' 4 (& $script:Read (Join-Path $script:Fx 'import/redfish/redfish.json')) 'redfish.json' 'bmc') | Should -BeNullOrEmpty
    }
    It 'import manifest (import.json)' {
        $seeds = & $script:Read @(foreach ($d in 'valid', 'netbox', 'redfish') { Join-Path $script:Fx "import/$d/import.json" })
        @(Invoke-FuzzTarget 'manifest' 5 $seeds 'import.json') | Should -BeNullOrEmpty
    }
    It 'scenario file' {
        $seeds = & $script:Read (Join-Path $script:Fx 'scenarios/estate-scenarios.json')
        @(Invoke-FuzzTarget 'scenario' 6 $seeds 'scenario.json') | Should -BeNullOrEmpty
    }
    It 'plan file (plan.json from -Plan)' {
        # Read-VsatPlanFile checks shape only (it does not recompute planId), so a hand-written plan is a valid seed.
        $seeds = @(
            '{"format":"vsat-plan/1","label":"simulated","planId":"P-0123456789abcdef","createdUtc":"2026-12-17T00:00:00Z","rulePack":"3.0.0","items":[{"rank":1,"itemId":"PLAN-0123456789ab","ruleId":"ESXI-SVC-SSH","ruleVersion":1,"assetId":"ep-vc01:host-1","templateId":"TPL-ESXI-SVC-SSH","validatorIds":["ESXI-SVC-SSH"],"patch":[{"assetId":"ep-vc01:host-1","fact":"services","key":"TSM-SSH","path":"running"},{"assetId":"ep-vc01:host-1","fact":"services","key":"TSM-SSH","path":"policy"}]},{"rank":2,"itemId":"PLAN-ba9876543210","ruleId":"ESXI-LOCKDOWN","ruleVersion":2,"assetId":"ep-vc01:host-2","templateId":"TPL-ESXI-LOCKDOWN","validatorIds":["ESXI-LOCKDOWN","ESXI-SVC-SSH"],"patch":[{"assetId":"ep-vc01:host-2","fact":"lockdown","key":"","path":"mode"}]}],"notes":[],"closure":{"status":"not-requested"}}',
            '{"format":"vsat-plan/1","planId":"P-fedcba9876543210","createdUtc":"2026-12-17T08:30:00+02:00","items":[]}')
        @(Invoke-FuzzTarget 'plan' 8 $seeds 'plan.json') | Should -BeNullOrEmpty
    }
    It 'plan templates (Get-VsatPlanTemplates -Data)' {
        @(Invoke-FuzzTarget 'templates' 9 (& $script:Read (Join-Path $PSScriptRoot '../data/plan-templates.json')) 'plan-templates.json') | Should -BeNullOrEmpty
    }
    It 'evidence package, evidence manifest and signed statement (verifier)' {
        # A tiny valid v3 package (verifies as unsigned, exit 2); cases change entry names, entries,
        # the manifests, the zip bytes, or add a .sig and statement beside it.
        $pk = Join-Path $TestDrive 'seedpkg'
        $null = New-Item -ItemType Directory -Path $pk
        $ev = New-VsatEvidence -Mode fixture
        $null = Add-VsatAsset -Evidence $ev -Id 'ep-fz:host-1' -Type 'host' -Name 'esx-fz-1' -Endpoint 'ep-fz'
        $null = Add-VsatAsset -Evidence $ev -Id 'ep-fz:vm-1' -Type 'vm' -Name 'vm-fz-1' -Endpoint 'ep-fz'
        Add-VsatRelationship -Evidence $ev -Source 'ep-fz:vm-1' -Target 'ep-fz:host-1' -Type 'runs-on'
        # Fixed ids and times: the same seed package, so the same cases, on every run.
        $ev.run.id = '00000000-0000-4000-8000-0000000f0221'; $ev.run.startedUtc = '2026-12-17T00:00:00Z'
        foreach ($a in $ev.assets) { $a.observedUtc = '2026-12-17T00:00:00Z' }
        $utf8 = [System.Text.UTF8Encoding]::new($false)
        [IO.File]::WriteAllText((Join-Path $pk 'evidence.json'), (ConvertTo-VsatJson $ev), $utf8)
        [IO.File]::WriteAllText((Join-Path $pk 'results.json'), '{"run":{"id":"fuzz"}}', $utf8)
        [IO.File]::WriteAllText((Join-Path $pk 'manifest.json'), (ConvertTo-VsatJson ([ordered]@{ statusLabel = 'Complete'; files = @([ordered]@{ name = 'evidence.json'; sha256 = (Get-VsatSha256 -Path (Join-Path $pk 'evidence.json')) }) })), $utf8)
        $em = New-VsatEvidenceManifest -OutputDir $pk -Names @('evidence.json', 'results.json', 'manifest.json') -Results @{ run = @{ id = 'fuzz' } } -Evidence $ev
        $em.createdUtc = '2026-12-17T00:00:00Z'
        [IO.File]::WriteAllText((Join-Path $pk 'evidence-manifest.json'), (ConvertTo-VsatCanonicalJson $em), $utf8)
        $listed = @('evidence.json', 'results.json', 'manifest.json')
        $seedEntries = @(foreach ($n in @($listed + 'evidence-manifest.json')) { , @($n, [IO.File]::ReadAllText((Join-Path $pk $n))) })
        $seedText = @{}; foreach ($e in $seedEntries) { $seedText[$e[0]] = $e[1] }
        $statement = ConvertTo-VsatCanonicalJson ([ordered]@{ format = $script:VsatSignatureFormat; manifestSha256 = (Get-VsatSha256 -Path (Join-Path $pk 'evidence-manifest.json')); package = 'assessment.vsat.zip'; signedUtc = '2026-12-17T00:00:00Z'; signerFingerprint = 'SHA256:fuzz'; keyType = 'ED25519'; timeSource = 'signer clock (asserted, not trusted)' })
        $sigText = "-----BEGIN SSH SIGNATURE-----`nU1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTk=`n-----END SSH SIGNATURE-----`n"
        $jsonSeeds = @($seedEntries | ForEach-Object { $_[1] }) + $statement
        $case = Join-Path $TestDrive 'pkgcase'
        $null = New-Item -ItemType Directory -Path $case
        $zipPath = Join-Path $case 'assessment.vsat.zip'
        $when = [DateTimeOffset]::new(2026, 12, 17, 0, 0, 0, [TimeSpan]::Zero)   # fixed entry times: same zip bytes on every run
        Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
        $make = {
            param($i, $R)
            $entries = [System.Collections.Generic.List[object]]::new(); foreach ($e in $seedEntries) { $entries.Add(@($e[0], $e[1])) }
            $sig = $null; $st = $null; $corrupt = $false
            if ($i -gt 0) {
                for ($k = 1 + $R.Next(2); $k -gt 0; $k--) {
                    $j = $R.Next($entries.Count)
                    switch ($R.Next(8)) {
                        0 { $names = @('../evidence.json', '/abs.json', 'C:/x.json', 'a\b.json', 'dir/../../x.json', 'evidence.json', 'manifest.json', 'EVIDENCE.JSON', 'Evidence-Manifest.json', 'x.json'); $entries[$j] = @($names[$R.Next($names.Count)], $entries[$j][1]) }
                        1 { $entries.RemoveAt($j) }
                        2 { $entries.Add(@('extra.txt', 'x')) }
                        3 { $entries.Add(@($entries[$j][0], $entries[$j][1])) }
                        { $_ -in 4, 5 } { $entries[$j] = @($entries[$j][0], (Get-FuzzMutant -Text $entries[$j][1] -Others $jsonSeeds -R $R)) }
                        6 { $st = Get-FuzzMutant -Text $statement -Others $jsonSeeds -R $R; $sig = $(if ($R.Next(2)) { $sigText } else { Get-FuzzMutant -Text $sigText -Others @($sigText) -R $R }) }
                        7 { $corrupt = $true }
                    }
                    if ($entries.Count -eq 0) { $entries.Add(@('evidence.json', '{}')) }
                }
            }
            # Oracle from the final package (names compare case-insensitively, like the reader): what
            # the verifier must reject with exit 3. Zip byte damage has no oracle beyond 'never a throw'.
            $must = $null; $h = @{}
            foreach ($e in $entries) {
                $n = $e[0]
                if ($n -match '(^|[\\/])\.\.([\\/]|$)' -or $n.StartsWith('/') -or $n -match '^[A-Za-z]:' -or $n.Contains('\')) { $must = "unsafe entry name $n" }
                if ($h.ContainsKey($n)) { $must = "duplicate entry $n" }
                $h[$n] = $e[1]
            }
            $check = if ($h.ContainsKey('evidence-manifest.json') -and $h['evidence-manifest.json'] -ceq $seedText['evidence-manifest.json']) { @($listed + 'evidence-manifest.json') }
            elseif (-not $h.ContainsKey('evidence-manifest.json') -and $h.ContainsKey('manifest.json') -and $h['manifest.json'] -ceq $seedText['manifest.json']) { @('evidence.json', 'manifest.json') }
            else { $null }
            if ($check -and -not $corrupt) {
                foreach ($n in $check) { if (-not $h.ContainsKey($n) -or $h[$n] -cne $seedText[$n]) { $must = "entry $n missing or changed" } }
                foreach ($n in $h.Keys) { if ($n -notin $check) { $must = "unlisted entry $n" } }
            }
            if ($sig) { $must = 'an unverifiable signature beside the package' }
            if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
            $fs = [IO.File]::Open($zipPath, 'CreateNew')
            try {
                $zip = [System.IO.Compression.ZipArchive]::new($fs, [System.IO.Compression.ZipArchiveMode]::Create)
                foreach ($e in $entries) { $ze = $zip.CreateEntry($e[0]); $ze.LastWriteTime = $when; $w = [IO.StreamWriter]::new($ze.Open(), $utf8); $w.Write($e[1]); $w.Dispose() }
                $zip.Dispose()
            }
            finally { $fs.Dispose() }
            if ($corrupt) {
                # Flip or cut zip bytes: no oracle beyond 'never 0 and never a throw' (a flip in an unused field changes nothing).
                $b = [IO.File]::ReadAllBytes($zipPath)
                if ($R.Next(2)) { for ($f = 1 + $R.Next(8); $f -gt 0; $f--) { $b[$R.Next($b.Length)] = [byte]$R.Next(256) } } else { $b = $b[0..($R.Next($b.Length))] }
                [IO.File]::WriteAllBytes($zipPath, [byte[]]$b)
            }
            foreach ($x in @(@("$zipPath.sig", $sig), @("$zipPath.sigstatement.json", $st))) {
                if ($null -eq $x[1]) { if (Test-Path -LiteralPath $x[0]) { Remove-Item -LiteralPath $x[0] -Force } } else { [IO.File]::WriteAllText($x[0], $x[1], $utf8) }
            }
            @{ path = $zipPath; seed = ($i -eq 0); mustFail = [bool]$must; why = "$must (entries: $(@($entries | ForEach-Object { $_[0] }) -join ', ')$(if ($corrupt) { '; zip bytes changed' })$(if ($sig) { '; .sig present' }))" }
        }
        @(Invoke-FuzzTarget 'package' 7 -Make $make) | Should -BeNullOrEmpty
    }
    It 'hashes an empty zip entry (fuzz finding: the verifier threw on one)' {
        Get-VsatSha256 -Bytes ([byte[]]@()) | Should -Be 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    }
    It 'reports a damaged zip and a non-JSON evidence.json as VSAT errors (fuzz finding)' {
        $bad = Join-Path $TestDrive 'damaged.vsat.zip'
        [IO.File]::WriteAllBytes($bad, [byte[]](80, 75, 3, 4, 1, 2, 3))
        { Read-VsatPackage -Path $bad } | Should -Throw 'Package is not a readable zip file*'
        $nj = Join-Path $TestDrive 'nojson.vsat.zip'
        Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
        $z = [IO.Compression.ZipFile]::Open($nj, 'Create'); $w = [IO.StreamWriter]::new($z.CreateEntry('evidence.json').Open()); $w.Write('{"a":'); $w.Dispose(); $z.Dispose()
        { Read-VsatPackage -Path $nj } | Should -Throw 'Package entry evidence.json is not valid JSON.'
    }
    It 'writes nothing outside TestDrive' -Skip:(-not $script:GitOk) {
        ((& git -C $script:RepoRoot status --porcelain --untracked-files=all) -join "`n") | Should -Be $script:GitBefore
    }
}
