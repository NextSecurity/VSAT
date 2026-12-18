#region Canonical JSON
# Deterministic JSON used for hashing and signing (RFC 8785 subset): ordinal key
# order, no insignificant whitespace, invariant numbers, hand-rolled string escaping.
#
# Note: the single-argument [System.Text.Json.JsonSerializer]::Serialize($x) does not
# bind from PowerShell (it is a generic method with no plain object overload), and the
# default encoder escapes '<', '>' and '&' as \uXXXX, which this format does not want.
# String encoding is therefore implemented directly below rather than via JsonSerializer.

$script:VsatJsonEscapeRx = [regex]::new('[\u0000-\u001F"\\\uD800-\uDFFF]')

function ConvertTo-VsatJsonString {
    # Encodes a raw string as a JSON string literal: '"', '\', and control characters
    # (U+0000-U+001F) are escaped; everything else, including '<', '>' and '&', passes
    # through unchanged so output is stable across runtimes.
    param([string]$Value)
    # Fast path: nothing to escape and no surrogate, so the literal is the string itself.
    if (-not $script:VsatJsonEscapeRx.IsMatch($Value)) { return '"' + $Value + '"' }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $sb =[System.Text.StringBuilder]::new($Value.Length + 2)
    [void]$sb.Append('"')
    $i = 0
    while ($i -lt $Value.Length) {
        $ch = $Value[$i]
        $code = [int]$ch
        if ([char]::IsHighSurrogate($ch)) {
            if (($i + 1) -lt $Value.Length -and [char]::IsLowSurrogate($Value[$i + 1])) {
                # Valid surrogate pair: emit both UTF-16 code units raw; they form one scalar.
                [void]$sb.Append($ch)
                [void]$sb.Append($Value[$i + 1])
                $i += 2
                continue
            }
            # Lone high surrogate: not a valid scalar on its own. [System.Text.Encoding]::UTF8
            # maps every unpaired surrogate to U+FFFD, so leaving it raw would let distinct lone
            # surrogates collide once hashed. Escape it instead so the hash stays injective.
            [void]$sb.Append('\u' + $code.ToString('x4', $inv))
            $i++
            continue
        }
        if ([char]::IsLowSurrogate($ch)) {
            # Reached only for a low surrogate not consumed as the second half of a pair above,
            # i.e. a lone low surrogate (including one at the very start of the string). Escape
            # it for the same reason as a lone high surrogate.
            [void]$sb.Append('\u' + $code.ToString('x4', $inv))
            $i++
            continue
        }
        # Switch on the integer code point, not the char/string itself: PowerShell's
        # default switch/-eq comparison is culture-aware and can treat distinct control
        # characters (e.g. U+0001 and U+0008) as equal under some cultures' collation.
        switch ($code) {
            0x22 { [void]$sb.Append('\"') }
            0x5C { [void]$sb.Append('\\') }
            0x08 { [void]$sb.Append('\b') }
            0x0C { [void]$sb.Append('\f') }
            0x0A { [void]$sb.Append('\n') }
            0x0D { [void]$sb.Append('\r') }
            0x09 { [void]$sb.Append('\t') }
            default {
                if ($code -lt 0x20) {
                    [void]$sb.Append('\u' + $code.ToString('x4', $inv))
                } else {
                    [void]$sb.Append($ch)
                }
            }
        }
        $i++
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function ConvertTo-VsatCanonicalJson {
    # One loop over an explicit stack instead of one call per value: PowerShell function calls
    # cost far more than the encoding itself (a recursive form took seconds for the demo lab).
    # Stack items are values to encode, or [Tuple[string]] tokens appended as they are.
    param([AllowNull()]$Value)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $sb = [System.Text.StringBuilder]::new()
    $stack = [System.Collections.Generic.Stack[object]]::new()
    $stack.Push($Value)
    while ($stack.Count -gt 0) {
        $v = $stack.Pop()
        if ($v -is [System.Tuple[string]]) { [void]$sb.Append($v.Item1); continue }
        if ($v -is [System.Management.Automation.PSCustomObject]) {
            $d = [ordered]@{}; foreach ($p in $v.PSObject.Properties) { $d[$p.Name] = $p.Value }
            $v = $d
        }
        if ($null -eq $v) { [void]$sb.Append('null'); continue }
        if ($v -is [bool]) { [void]$sb.Append($(if ($v) { 'true' } else { 'false' })); continue }
        $s = $null
        if ($v -is [datetime]) { $s = $v.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', $inv) }
        elseif ($v -is [string] -or $v -is [char] -or $v -is [guid] -or $v -is [enum]) { $s = [string]$v }
        elseif ($v -is [double] -or $v -is [single] -or $v -is [decimal]) {
            if (($v -is [double] -or $v -is [single]) -and ([double]::IsNaN($v) -or [double]::IsInfinity($v))) { throw 'Canonical JSON: non-finite number' }
            # Documented divergence from RFC 8785's ECMAScript number form: 'R' round-trips
            # ('-0' stays '-0' rather than '0', and large/small magnitudes render as '1E+21' /
            # '1E-07' rather than ECMAScript's '1e+21' / '1e-7'). This format is stable within
            # .NET 8 (the pinned runtime), so it is an intra-VSAT canonical form, not RFC 8785's.
            if ($v -is [decimal]) { [void]$sb.Append($v.ToString($inv)) } else { [void]$sb.Append(([double]$v).ToString('R', $inv)) }
            continue
        }
        elseif ($v -is [int] -or $v -is [long] -or $v -is [int16] -or $v -is [byte] -or $v -is [uint32] -or $v -is [uint64] -or $v -is [sbyte] -or $v -is [uint16]) { [void]$sb.Append($v.ToString($inv)); continue }
        elseif ($v -is [System.Collections.IDictionary]) {
            $keys = [string[]]@($v.Keys | ForEach-Object { [string]$_ })
            [Array]::Sort($keys, [StringComparer]::Ordinal)
            [void]$sb.Append('{')
            $stack.Push([System.Tuple]::Create('}'))
            for ($i = $keys.Count - 1; $i -ge 0; $i--) {
                $stack.Push($v[$keys[$i]])
                $stack.Push([System.Tuple]::Create($(if ($i -gt 0) { ',' } else { '' }) + (ConvertTo-VsatJsonString $keys[$i]) + ':'))
            }
            continue
        }
        elseif ($v -is [System.Collections.IEnumerable]) {
            $items = [System.Collections.Generic.List[object]]::new()
            foreach ($x in $v) { $items.Add($x) }
            [void]$sb.Append('[')
            $stack.Push([System.Tuple]::Create(']'))
            for ($i = $items.Count - 1; $i -ge 0; $i--) {
                $stack.Push($items[$i])
                if ($i -gt 0) { $stack.Push([System.Tuple]::Create(',')) }
            }
            continue
        }
        else { $s = $v.ToString() }
        [void]$sb.Append($(if ($script:VsatJsonEscapeRx.IsMatch($s)) { ConvertTo-VsatJsonString $s } else { '"' + $s + '"' }))
    }
    return $sb.ToString()
}

function Get-VsatCanonicalHash {
    param([AllowNull()]$Value)
    # Get-VsatSha256 hashes the same UTF-8 bytes to the same lowercase hex and also runs on .NET Framework (Windows PowerShell 5.1).
    return (Get-VsatSha256 -Text (ConvertTo-VsatCanonicalJson $Value))
}
#endregion Canonical JSON
