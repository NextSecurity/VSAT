#region Transport
# Read-only HTTPS client for NSX and the vCenter appliance REST API.
# - Only GET, plus an explicit allowlist of session create/destroy operations.
# - Redirects are never followed (credentials must not be forwarded to another host).
# - TLS validation uses the OS trust store. Alternatives: an operator-approved per-endpoint SHA-256
#   pin, or -SkipCertificateCheck for one run (per connection, recorded in evidence).
#   VSAT never sets ServicePointManager's process-wide callback.

$script:VsatPins = @{}
$script:VsatPinTypeLoaded = $false
$script:VsatTlsType = $null
$script:VsatTlsError = ''
$script:VsatSkipCertAll = $false   # -SkipCertificateCheck: this run only, never saved
$script:VsatSkipWarned = $false    # the run-wide red warning prints once per run
$script:VsatRestAllowlist = @(
    @{ Method = 'POST';   Path = '/api/session/create' }    # NSX session login
    @{ Method = 'POST';   Path = '/api/session/destroy' }   # NSX session logout
    @{ Method = 'POST';   Path = '/api/session' }           # vCenter REST session login
    @{ Method = 'DELETE'; Path = '/api/session' }           # vCenter REST session logout
)
$script:VsatRestMaxBytes = 64MB
$script:VsatRestTimeoutSec = 60
$script:VsatRestOperations = [System.Collections.Generic.List[string]]::new()

function Initialize-VsatTls {
    if ($script:VsatPinTypeLoaded) { return $true }
    # Windows PowerShell 5.1 (Desktop) can default to TLS 1.0; PS 7 keeps the OS default. NSX and vCenter require TLS 1.2. Additive: no protocol is removed.
    if ($PSVersionTable.PSEdition -eq 'Desktop') { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 }
    try {
        if ($PSVersionTable.PSVersion.Major -lt 6) { Add-Type -AssemblyName System.Net.Http }
        $refs = @('System.Net.Http', 'System.Net.Primitives', 'System.Net.Security', 'System.Net.Sockets', 'System.Security.Cryptography.X509Certificates', 'System.Security.Cryptography', 'System.Runtime', 'System.Collections')
        # .NET Framework has no such facade assemblies: the same types live in System.dll, System.Net.Http.dll and mscorlib.
        if ($PSVersionTable.PSEdition -eq 'Desktop') { $refs = @('System.Net.Http', 'System') }
        $src = @'
using System;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
public static class __VSATTLS__ {
    public static string Sha256(X509Certificate cert) {
        using (var sha = SHA256.Create()) {
            return BitConverter.ToString(sha.ComputeHash(cert.GetRawCertData())).Replace("-", "").ToLowerInvariant();
        }
    }
    // Accepts a certificate only when it chains to a trusted root with a matching name,
    // or when its SHA-256 fingerprint equals the operator-approved pin for this endpoint.
    // skipCheck (no pin, -SkipCertificateCheck): accepts any certificate for this handler only.
    // seen[0] gets the fingerprint of the presented certificate; seen may be null.
    public static HttpClientHandler CreateHandler(string pin, bool skipCheck, string[] seen) {
        var h = new HttpClientHandler();
        h.AllowAutoRedirect = false;
        h.UseCookies = true;
        h.CookieContainer = new System.Net.CookieContainer();
        h.UseProxy = false;
        h.UseDefaultCredentials = false;
        if (!String.IsNullOrEmpty(pin)) {
            string expected = pin.Replace(":", "").ToLowerInvariant();
            h.ServerCertificateCustomValidationCallback = (req, cert, chain, errors) => {
                if (cert == null) return false;
                string fp = Sha256(cert);
                if (seen != null && seen.Length > 0) seen[0] = fp;
                return String.Equals(fp, expected, StringComparison.Ordinal);
            };
        }
        else if (skipCheck) {
            h.ServerCertificateCustomValidationCallback = (req, cert, chain, errors) => {
                if (cert != null && seen != null && seen.Length > 0) seen[0] = Sha256(cert);
                return true;
            };
        }
        return h;
    }
    // Reads the presented certificate without sending any application data or credentials.
    // tls12: pin TLS 1.2 (Windows PowerShell 5.1, where the OS default may be TLS 1.0); otherwise use the OS default.
    public static string[] Probe(string host, int port, int timeoutMs, bool tls12) {
        using (var client = new TcpClient()) {
            var ar = client.BeginConnect(host, port, null, null);
            if (!ar.AsyncWaitHandle.WaitOne(timeoutMs)) throw new TimeoutException("TCP connect timeout");
            client.EndConnect(ar);
            X509Certificate seen = null; SslPolicyErrors seenErrors = SslPolicyErrors.None;
            using (var ssl = new SslStream(client.GetStream(), false, (s, c, ch, e) => { seen = c; seenErrors = e; return true; })) {
                ssl.ReadTimeout = timeoutMs; ssl.WriteTimeout = timeoutMs;
                if (tls12) ssl.AuthenticateAsClient(host, null, SslProtocols.Tls12, false); else ssl.AuthenticateAsClient(host);
                var c2 = new X509Certificate2(seen);
                string sans = "";
                foreach (X509Extension ext in c2.Extensions) { if (ext.Oid != null && ext.Oid.Value == "2.5.29.17") sans = ext.Format(false); }
                return new string[] { Sha256(seen), c2.Subject, c2.Issuer, c2.NotAfter.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"), seenErrors.ToString(), sans };
            }
        }
    }
}
'@
        # An older VSAT in the same session may have loaded a different helper; a name per source keeps them apart.
        $name = 'VsatTls_' + (Get-VsatSha256 -Text $src).Substring(0, 12)
        if (-not ($name -as [type])) {
            Add-Type -TypeDefinition $src.Replace('__VSATTLS__', $name) -Language CSharp -ReferencedAssemblies $refs -ErrorAction Stop -WarningAction SilentlyContinue 2>$null
        }
        $script:VsatTlsType = $name -as [type]
        $script:VsatPinTypeLoaded = $true
        return $true
    }
    catch {
        if ($_.Exception.Message -match 'ServerCertificateCustomValidationCallback') {
            $fw = if ('System.Runtime.InteropServices.RuntimeInformation' -as [type]) { [System.Runtime.InteropServices.RuntimeInformation]::FrameworkDescription } else { 'a .NET Framework older than 4.7.1' }
            $script:VsatTlsError = "Certificate pinning needs .NET Framework 4.7.1 or later on Windows PowerShell 5.1 (this machine has $fw)."
            Write-VsatLog -Level warn -Source 'tls' -Message "Certificate pinning needs .NET Framework 4.7.1 or later on Windows PowerShell 5.1 (this machine has $fw). Install it, or use PowerShell 7.4+. $(Get-VsatTlsFallbackNote)"
            return $false
        }
        $script:VsatTlsError = "TLS helper unavailable (Add-Type blocked?): $($_.Exception.Message)"
        Write-VsatLog -Level warn -Source 'tls' -Message "TLS helper unavailable (Add-Type blocked?): $($_.Exception.Message). $(Get-VsatTlsFallbackNote)"
        return $false
    }
}

function Get-VsatTlsFallbackNote {
    # What still holds without the TLS helper. With -SkipCertificateCheck the trust store is not enforced for vCenter and ESXi.
    if ($script:VsatSkipCertAll) { return 'Certificate pinning disabled. -SkipCertificateCheck still connects to vCenter and ESXi without a check; VSAT refuses it for NSX.' }
    return 'Certificate pinning disabled; OS trust store is still enforced.'
}

function Register-VsatPins {
    param([string[]]$Pins)
    # pwsh -File (VSAT.cmd) delivers "a=HEX","b=HEX" as one string "a=HEX,b=HEX"; pins never contain commas.
    foreach ($p in @($Pins | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() })) {
        if (-not $p) { continue }
        if ($p -match '^\s*([^=\s]+)\s*=\s*(SHA256:[A-Za-z0-9+/]{43}=?)\s*$') { $script:VsatSshPins[$Matches[1].ToLowerInvariant()] = $Matches[2].TrimEnd('='); continue }
        $bad = $null
        if ($p -notmatch '^\s*([^=\s]+)\s*=\s*([0-9A-Fa-f:]{64,95})\s*$') { $bad = "Invalid -TrustedThumbprint '$p'. Expected host=SHA256HEX." }
        elseif (($Matches[2] -replace ':', '').Length -ne 64) { $bad = "Invalid SHA-256 fingerprint for $($Matches[1])." }
        if ($bad) { $x = [System.Exception]::new($bad); $x.Data['vsat.phase'] = 'arguments'; throw $x }
        $hex = ($Matches[2] -replace ':', '').ToLowerInvariant()
        $script:VsatPins[(ConvertTo-VsatEndpointAddress $Matches[1])] = $hex
    }
}

function ConvertTo-VsatEndpointAddress {
    # Operators paste "https://host:port/" from a browser; every connect path needs "host" or "host:port".
    param([Parameter(Mandatory)][string]$Address)
    $a = $Address.Trim() -replace '^[A-Za-z][A-Za-z0-9+.-]*://', '' -replace '[/?#].*$', ''
    if (-not $a) { throw "Invalid endpoint address '$Address'. Expected host or host:port." }
    if ($Address.Trim() -match '^http://') { Write-VsatLog -Level warn -Source 'session' -Message "$Address uses http://; VSAT connects to $a over https." }
    return $a.ToLowerInvariant()
}

function Split-VsatAddress {
    # "host", "host:port", "[v6]:port" or bare IPv6 -> @{ host; port }
    param([Parameter(Mandatory)][string]$Address, [int]$DefaultPort = 443)
    if ($Address -match '^\[(.+)\](?::(\d+))?$') { return @{ host = $Matches[1]; port = $(if ($Matches[2]) { [int]$Matches[2] } else { $DefaultPort }) } }
    if ($Address -match '^([^:]+):(\d{1,5})$') { return @{ host = $Matches[1]; port = [int]$Matches[2] } }
    return @{ host = $Address; port = $DefaultPort }
}

function Resolve-VsatEndpointAddress {
    # Records endpoint.resolvedAddresses at connect time. This is a lookup of the operator-named
    # target through the local resolver only (no other egress). An IP literal is used as is.
    # The graph correlates VM IPs against these recorded addresses and never resolves names later.
    param([Parameter(Mandatory)]$Endpoint)
    $raw = ([string]$Endpoint.address) -replace '^[A-Za-z][A-Za-z0-9+.-]*://', '' -replace '/.*$', ''
    $h = (Split-VsatAddress $raw).host
    $ip = $null
    if ([System.Net.IPAddress]::TryParse($h, [ref]$ip)) { $Endpoint.resolvedAddresses = @($ip.ToString()); return }
    try {
        $list = @([System.Net.Dns]::GetHostAddresses($h) | ForEach-Object { $_.ToString() } | Sort-Object -Unique)
        $Endpoint.resolvedAddresses = $list
        if (-not $list.Count) { $Endpoint.resolvedAddressesNote = "Address $h not resolved: no addresses returned" }
    }
    catch {
        $Endpoint.resolvedAddresses = @()
        $Endpoint.resolvedAddressesNote = Protect-VsatText "Address $h not resolved: $($_.Exception.Message)"
        Write-VsatLog -Level warn -Source 'session' -Message "Could not resolve $h; VM-to-endpoint correlation for $($Endpoint.id) is unknown"
    }
}

function Get-VsatCertificateInfo {
    param([Parameter(Mandatory)][string]$HostName, [int]$Port = 0)
    if (-not (Initialize-VsatTls)) { return $null }
    $a = Split-VsatAddress $HostName
    if ($Port -eq 0) { $Port = $a.port }
    $r = $script:VsatTlsType::Probe($a.host, $Port, 8000, ($PSVersionTable.PSEdition -eq 'Desktop'))
    return [ordered]@{ sha256 = $r[0]; subject = $r[1]; issuer = $r[2]; notAfter = $r[3]; policyErrors = $r[4]; trusted = ($r[4] -eq 'None'); sansRaw = $r[5] }
}

function Assert-VsatRestAllowed {
    # Read-only is defined by operation semantics: GET, or an allowlisted session operation.
    param([Parameter(Mandatory)][string]$Method, [Parameter(Mandatory)][string]$Path)
    $m = $Method.ToUpperInvariant()
    $p = ($Path -split '\?')[0]
    if ($p -notmatch '^/[A-Za-z0-9_\-./%:=,~@]*$' -or $p -match '\.\.|//|\\') { throw "VSAT read-only guard: rejected path '$Path'." }
    if ($m -eq 'GET') { return }
    foreach ($a in $script:VsatRestAllowlist) { if ($a.Method -eq $m -and $a.Path -eq $p) { return } }
    throw "VSAT read-only guard: $m $p is not an approved session/read operation."
}

function New-VsatRestSession {
    param([Parameter(Mandatory)][string]$Address, [ValidateSet('nsx', 'vcenter')][string]$Kind = 'nsx', [switch]$SkipCertificateCheck)
    $seen = $null
    if (-not (Initialize-VsatTls)) {
        $pinned = $script:VsatPins.ContainsKey($Address.ToLowerInvariant())
        if ($pinned) { throw "A certificate pin was supplied for $Address but the TLS helper is unavailable; refusing to connect without the requested pin." }
        if ($SkipCertificateCheck) { throw "-SkipCertificateCheck for $Address needs the VSAT TLS helper, and the TLS helper is unavailable on this machine; refusing to connect." }
        if ($PSVersionTable.PSVersion.Major -lt 6) { Add-Type -AssemblyName System.Net.Http }
        $handler = New-Object System.Net.Http.HttpClientHandler
        $handler.AllowAutoRedirect = $false; $handler.UseProxy = $false
        $handler.CookieContainer = New-Object System.Net.CookieContainer
    }
    else {
        $pin = $script:VsatPins[$Address.ToLowerInvariant()]
        if ($pin) { Write-VsatLog -Source 'tls' -Message "Using operator-approved TLS certificate pin for $Address (this session only)." }
        $seen = [string[]]::new(1)
        $handler = $script:VsatTlsType::CreateHandler($pin, ([bool]$SkipCertificateCheck -and -not $pin), $seen)
    }
    $client = New-Object System.Net.Http.HttpClient($handler)
    $client.Timeout = [TimeSpan]::FromSeconds($script:VsatRestTimeoutSec)
    $baseAddr = if ($Address -match '^[0-9a-fA-F:]+$' -and $Address.Contains(':')) { "[$Address]" } else { $Address }
    return [ordered]@{ address = $Address; base = "https://$baseAddr"; kind = $Kind; client = $client; handler = $handler; headers = @{}; calls = 0; seen = $seen }
}

function Invoke-VsatRest {
    param(
        [Parameter(Mandatory)]$Session,
        [ValidateSet('GET', 'POST', 'DELETE')][string]$Method = 'GET',
        [Parameter(Mandatory)][string]$Path,
        [string]$Body,
        [string]$ContentType = 'application/json',
        [hashtable]$Headers,
        [switch]$Raw
    )
    Assert-VsatRestAllowed -Method $Method -Path $Path
    $attempt = 0
    $op = "$Method $(($Path -split '\?')[0])"
    # Same message text as before; the operation, attempt and HTTP status travel in Exception.Data for the log.
    $fail = { param([string]$Text, $Inner, $Status)
        $x = [System.Exception]::new($Text, $Inner); $x.Data['vsat.operation'] = $op; $x.Data['vsat.attempt'] = $attempt
        if ($Status) { $x.Data['vsat.status'] = [int]$Status }
        $x }
    while ($true) {
        $attempt++
        $req = New-Object System.Net.Http.HttpRequestMessage((New-Object System.Net.Http.HttpMethod($Method)), ($Session.base + $Path))
        [void]$req.Headers.TryAddWithoutValidation('Accept', 'application/json')
        foreach ($k in $Session.headers.Keys) { [void]$req.Headers.TryAddWithoutValidation($k, [string]$Session.headers[$k]) }
        if ($Headers) { foreach ($k in $Headers.Keys) { [void]$req.Headers.TryAddWithoutValidation($k, [string]$Headers[$k]) } }
        if ($null -ne $Body) { $req.Content = New-Object System.Net.Http.StringContent($Body, [System.Text.Encoding]::UTF8, $ContentType) }
        $Session.calls++
        $script:VsatRestOperations.Add("$Method $($Session.address)$(($Path -split '\?')[0])")
        try {
            $resp = $Session.client.SendAsync($req, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
        }
        catch {
            $inner = $_.Exception
            while ($inner.InnerException) { $inner = $inner.InnerException }
            throw (& $fail "Connection to $($Session.address) failed: $($inner.Message)" $_.Exception)
        }
        finally { $req.Dispose() }
        $code = [int]$resp.StatusCode
        if (($code -eq 429 -or $code -eq 503) -and $attempt -lt 4) {
            $delay = [Math]::Min(30, [Math]::Pow(2, $attempt))
            $ra = $resp.Headers.RetryAfter
            if ($ra -and $ra.Delta) { $delay = [Math]::Min(60, $ra.Delta.TotalSeconds) }
            $resp.Dispose()
            Write-VsatLog -Level warn -Source 'rest' -Message "$($Session.address) throttled ($code); backing off $delay s"
            Start-Sleep -Seconds $delay
            continue
        }
        if ($code -ge 300 -and $code -lt 400) {
            $resp.Dispose()
            throw (& $fail "Endpoint $($Session.address) returned redirect $code for $Path; redirects are not followed to protect credentials." $null $code)
        }
        $len = $resp.Content.Headers.ContentLength
        if ($len -and $len -gt $script:VsatRestMaxBytes) { $resp.Dispose(); throw (& $fail "Response from $Path exceeds size limit." $null $code) }
        $text = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        if ($text.Length -gt $script:VsatRestMaxBytes) { $resp.Dispose(); throw (& $fail "Response from $Path exceeds size limit." $null $code) }
        if ($code -ge 400) {
            $resp.Dispose()
            $snippet = if ($text.Length -gt 300) { $text.Substring(0, 300) } else { $text }
            throw (& $fail ("HTTP {0} {1} on {2}: {3}" -f $code, $resp.ReasonPhrase, ($Path -split '\?')[0], (Protect-VsatText $snippet)) $null $code)
        }
        if ($Raw) { $out = @{ status = $code; headers = $resp.Headers; body = $text }; $resp.Dispose(); return $out }
        $resp.Dispose()
        if ([string]::IsNullOrWhiteSpace($text)) { return $null }
        return (ConvertFrom-VsatJson $text)
    }
}

function Get-VsatNsxPaged {
    # Follows NSX cursors; detects repeated cursors and truncated result sets.
    param([Parameter(Mandatory)]$Session, [Parameter(Mandatory)][string]$Path, [int]$MaxPages = 2000, [int]$PageSize = 1000)
    $items = [System.Collections.Generic.List[object]]::new()
    $cursor = $null; $seen = @{}; $expected = $null; $pages = 0
    do {
        $sep = if ($Path.Contains('?')) { '&' } else { '?' }
        $p = "$Path${sep}page_size=$PageSize"
        if ($cursor) { $p += '&cursor=' + [uri]::EscapeDataString($cursor) }
        $r = Invoke-VsatRest -Session $Session -Path $p
        $pages++
        foreach ($i in @(Get-VsatProp $r 'results' @())) { $items.Add($i) }
        $rc = Get-VsatProp $r 'result_count'
        if ($null -ne $rc) { $expected = [int]$rc }
        $cursor = Get-VsatProp $r 'cursor'
        if ($cursor) {
            if ($seen.ContainsKey($cursor)) { throw "NSX pagination loop detected on $Path" }
            $seen[$cursor] = $true
        }
        if ($pages -ge $MaxPages) { throw "NSX pagination exceeded $MaxPages pages on $Path" }
    } while ($cursor)
    $truncated = ($null -ne $expected -and $items.Count -lt $expected)
    return [ordered]@{ items = $items.ToArray(); truncated = $truncated; expected = $expected }
}

function Close-VsatRestSession {
    param($Session)
    if (-not $Session) { return }
    try {
        if ($Session.kind -eq 'nsx' -and $Session.headers.ContainsKey('X-XSRF-TOKEN')) { [void](Invoke-VsatRest -Session $Session -Method POST -Path '/api/session/destroy' -Raw) }
        elseif ($Session.kind -eq 'vcenter' -and $Session.headers.ContainsKey('vmware-api-session-id')) { [void](Invoke-VsatRest -Session $Session -Method DELETE -Path '/api/session' -Raw) }
    }
    catch { Write-VsatLog -Level debug -Source 'rest' -Message "Logout from $($Session.address) failed: $($_.Exception.Message)" }
    finally {
        $Session.headers.Clear()
        try { $Session.client.Dispose() } catch { }
    }
}

#endregion Transport
