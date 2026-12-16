function Get-UniwallVlan {
    param([string] $Address, [object[]] $Vlans)

    $ip = $null
    if (-not [Net.IPAddress]::TryParse($Address, [ref] $ip)) { return }
    $actual = $ip.GetAddressBytes()
    foreach ($vlan in $Vlans) {
        $parts = $vlan.Cidr -split '/', 2
        $subnet = $null
        $bits = 0
        if ($parts.Count -ne 2 -or -not [Net.IPAddress]::TryParse($parts[0], [ref] $subnet) -or
            -not [int]::TryParse($parts[1], [ref] $bits) -or $bits -lt 0 -or $bits -gt ($actual.Length * 8)) { continue }
        $expected = $subnet.GetAddressBytes()
        if ($expected.Length -ne $actual.Length) { continue }
        $matchesSubnet = $true
        for ($byte = 0; $byte -lt [Math]::Ceiling($bits / 8.0); $byte++) {
            $mask = (255 -shl (8 - [Math]::Min(8, $bits - 8 * $byte))) -band 255
            if (($actual[$byte] -band $mask) -ne ($expected[$byte] -band $mask)) { $matchesSubnet = $false; break }
        }
        if ($matchesSubnet) { $vlan; return }
    }
}

function New-UniwallEvent {
    param(
        $Settings, [DateTimeOffset] $Time, [string] $Feed, [string] $Direction, [string] $Action,
        [string] $Source, [string] $Destination, [string] $SourcePort, [string] $DestinationPort,
        [string] $SourceZone, [string] $DestinationZone, [string] $Interface, [string] $OutputInterface,
        [string] $Protocol, [string] $Rule, [string] $RuleId, [string] $Detail, [string] $Id
    )
    $sourceIp = $null
    $destinationIp = $null
    if (-not [Net.IPAddress]::TryParse($Source, [ref] $sourceIp) -or
        -not [Net.IPAddress]::TryParse($Destination, [ref] $destinationIp)) { return }
    $sourceNetwork = Get-UniwallVlan $Source $Settings.Vlans
    $destinationNetwork = Get-UniwallVlan $Destination $Settings.Vlans
    $fromInternet = $Direction -in @('incoming', 'inbound') -or $SourceZone -eq 'External' -or
        $Interface -in $Settings.WanInterfaces -or $RuleId -like 'WAN_*'
    $toInternet = $Direction -in @('outgoing', 'outbound') -or $DestinationZone -eq 'External' -or
        $OutputInterface -in $Settings.WanInterfaces -or $RuleId -like '*_WAN-*'
    $fromGateway = $SourceZone -eq 'Gateway' -or $RuleId -like 'LOCAL_*'
    $toGateway = $DestinationZone -eq 'Gateway' -or $RuleId -like '*_LOCAL-*'
    $category = 'Other'
    if ($fromInternet) {
        $category = 'WAN inbound'
    } elseif ($fromGateway -or $toGateway) {
        $category = 'Gateway'
    } elseif ($sourceNetwork -and $SourceZone -notin @('External', 'VPN') -and $toInternet) {
        $category = 'LAN to Internet'
    } elseif ($sourceNetwork -and $destinationNetwork -and $sourceNetwork.Cidr -ne $destinationNetwork.Cidr) {
        $category = 'Inter-VLAN'
    }

    [pscustomobject]@{
        Time = $Time
        Action = $Action
        Category = $category
        SourceIP = $sourceIp.ToString()
        SourcePort = $SourcePort
        SourceNetwork = if ($fromInternet) { 'Internet' } elseif ($fromGateway) { 'Gateway' } elseif ($sourceNetwork) { $sourceNetwork.Name } else { $SourceZone }
        DestinationIP = $destinationIp.ToString()
        DestinationPort = $DestinationPort
        DestinationNetwork = if ($toGateway) { 'Gateway' } elseif ($toInternet) { 'Internet' } elseif ($destinationNetwork) { $destinationNetwork.Name } else { $DestinationZone }
        Protocol = $Protocol.ToUpperInvariant()
        Rule = if ($Rule -and $Rule -ne 'no rule description') { $Rule } else { $RuleId }
        RuleId = $RuleId
        Feed = $Feed
        Detail = $Detail
        Id = $Id
    }
}

function Get-UniwallAction {
    param([string] $Value)

    switch -Regex ($Value.Trim()) {
        '^(?:D|R|block(?:ed)?|drop(?:ped)?|reject(?:ed)?|deny|denied)$' { 'Blocked'; break }
        '^(?:A|allow(?:ed)?|accept(?:ed)?|pass(?:ed)?|permit(?:ted)?)$' { 'Passed'; break }
    }
}

function ConvertFrom-UniwallSyslog {
    param([string] $Line, $Settings)

    try { $item = ConvertFrom-Json -InputObject $Line -ErrorAction Stop } catch { return }
    $time = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse([string]$item.timestamp, [ref]$time)) { return }
    $message = [string]$item.message
    $fields = @{}
    $action = $null
    $direction = $sourceZone = $destinationZone = ''
    if ($message -match '\[(?<rule>[^\]\s]+-(?<action>[ADR])-\d+)\]') {
        $ruleId = $Matches.rule
        $action = Get-UniwallAction $Matches.action
        foreach ($field in [regex]::Matches($message, '(?:^|\s)(?<key>[A-Za-z]+)=(?:"(?<value>(?:\\.|[^"\\])*)"|(?<value>\S+))')) {
            $fields[$field.Groups['key'].Value] = $field.Groups['value'].Value
        }
        $rule = $fields.DESCR
    } elseif ($message -match '(?<cef>(?:CEF:|CEF\[[^\]]*\]:\s*)\d+\|Ubiquiti\|UniFi Network\|[\s\S]*)') {
        $header = $Matches.cef -split '(?<!\\)\|', 8
        if ($header.Count -ne 8) { return }
        foreach ($field in [regex]::Matches($header[7], '(?:^|\s+)(?<key>[A-Za-z][\w.]*)=(?<value>.*?)(?=\s+[A-Za-z][\w.]*=|$)', 'Singleline')) {
            $key = $field.Groups['key'].Value
            if ($key -eq 'msg') { break }
            $fields[$key] = $field.Groups['value'].Value.Trim() -replace '\\([=\\])', '$1'
        }
        $categoryIsFirewall = $fields.UNIFIpolicyType -eq 'Firewall' -or $fields.UNIFIsubCategory -eq 'Firewall'
        if ($header[5] -eq 'Blocked by Firewall') { $action = 'Blocked' }
        elseif ($header[5] -in @('Allowed by Firewall', 'Passed by Firewall')) { $action = 'Passed' }
        elseif ($categoryIsFirewall) { $action = Get-UniwallAction $fields.act }
        if (-not $action) { return }
        $rule = $fields.UNIFIpolicyName
        $ruleId = $fields.UNIFIpolicyId
        $direction = $fields.UNIFIdirection
        $sourceZone = $fields.UNIFIsrcZone
        $destinationZone = $fields.UNIFIdstZone
        $fields.in = $fields.deviceInboundInterface
        $fields.out = $fields.deviceOutboundInterface
    } else { return }

    $eventParams = @{
        Settings=$Settings; Time=$time; Feed='Syslog'; Direction=$direction; Action=$action; Source=$fields.src; Destination=$fields.dst
        SourcePort=$fields.spt; DestinationPort=$fields.dpt; SourceZone=$sourceZone; DestinationZone=$destinationZone
        Interface=$fields.in; OutputInterface=$fields.out; Protocol=$fields.proto; Rule=$rule; RuleId=$ruleId; Detail=$message
    }
    New-UniwallEvent @eventParams
}

function Read-UniwallSyslog {
    param([string] $Path, [hashtable] $State, $Settings)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
    $file = Get-Item -LiteralPath $Path
    $stream = [IO.File]::Open($file.FullName, 'Open', 'Read', ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    try {
        if ($State.Path -ne $file.FullName -or $State.Creation -ne $file.CreationTimeUtc -or $stream.Length -lt $State.Offset) {
            $State.Path = $file.FullName
            $State.Creation = $file.CreationTimeUtc
            $State.Offset = [Math]::Max(0, $stream.Length - 524288)
            $State.SkipFragment = $State.Offset -gt 0
        }
        $stream.Position = $State.Offset
        $size = [int][Math]::Min(1048576, $stream.Length - $stream.Position)
        if ($size -le 0) { return }
        $bytes = New-Object byte[] $size
        $read = $stream.Read($bytes, 0, $size)
        if ($read -eq 0) { return }
        $end = [Array]::LastIndexOf($bytes, [byte]10, $read - 1, $read)
        if ($end -lt 0) {
            if ($read -eq 1048576) { $State.Offset += $read; $State.SkipFragment = $true }
            return
        }
        $State.Offset += $end + 1
        $lines = [Text.Encoding]::UTF8.GetString($bytes, 0, $end + 1).Split([char]10)
        foreach ($line in $lines) {
            if ($State.SkipFragment) { $State.SkipFragment = $false; continue }
            if ($line.Trim()) { ConvertFrom-UniwallSyslog ($line.TrimStart([char]0xFEFF)) $Settings }
        }
    } finally { $stream.Dispose() }
}

function Get-UniwallApiKey {
    param($Settings)

    if ($Settings.ApiKeyProtected) {
        try { $secret = ConvertTo-SecureString -String $Settings.ApiKeyProtected -ErrorAction Stop }
        catch { throw 'Windows could not unlock the saved Network API key. Open Settings and paste it again.' }
        $pointer = [IntPtr]::Zero
        try {
            $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret)
            [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
        } finally {
            if ($pointer -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }
            $secret.Dispose()
        }
    } elseif ($Settings.ApiKeyFile) {
        try { [IO.File]::ReadAllText($Settings.ApiKeyFile).Trim() }
        catch { throw 'The previous Network API key file is unavailable. Open Settings and paste the key.' }
    }
}

function Read-UniwallFlows {
    param($Settings, [DateTimeOffset] $Since)

    $ErrorActionPreference = 'Stop'
    $gateway = [uri]$Settings.GatewayUrl
    if (-not $gateway.IsAbsoluteUri -or $gateway.Scheme -ne 'https' -or $gateway.UserInfo -or
        $Settings.Site -notmatch '\A[A-Za-z0-9_-]+\z') { throw 'Flows requires a UniFi HTTPS URL and valid site.' }
    $key = Get-UniwallApiKey -Settings $Settings
    if ($key -notmatch '\A[A-Za-z0-9._~+/\-]+=*\z') { throw 'Open Settings and paste a valid UniFi Network API key.' }
    $pin = [string]$Settings.CertificateSha256 -replace '[:\s]', ''
    if ($pin -and $pin -notmatch '\A[A-Fa-f0-9]{64}\z') { throw 'The gateway certificate fingerprint is invalid.' }
    if ($pin -and -not ('UniwallPowerShell.Tls' -as [type])) {
        # A managed delegate is needed because the TLS callback runs outside the PowerShell runspace.
        Add-Type -TypeDefinition @'
using System;
using System.Net;
using System.Security.Cryptography;
namespace UniwallPowerShell {
    public static class Tls {
        public static void Pin(HttpWebRequest request, string fingerprint) {
            request.ServerCertificateValidationCallback = (sender, certificate, chain, errors) => {
                if (certificate == null) return false;
                using (var sha = SHA256.Create()) {
                    var hash = BitConverter.ToString(sha.ComputeHash(certificate.GetRawCertData())).Replace("-", "");
                    return string.Equals(hash, fingerprint, StringComparison.OrdinalIgnoreCase);
                }
            };
        }
    }
}
'@
    }
    $now = [DateTimeOffset]::UtcNow
    $uri = [uri]::new($gateway, "/proxy/network/v2/api/site/$($Settings.Site)/traffic-flows")
    $records = [Collections.Generic.List[object]]::new()
    $more = $false
    for ($page = 0; $page -lt 8; $page++) {
        $body = ConvertTo-Json -Compress -InputObject @{
            timestampFrom=$Since.ToUnixTimeMilliseconds(); timestampTo=$now.ToUnixTimeMilliseconds()
            pageSize=250; pageNumber=$page
        }
        $request = [Net.HttpWebRequest][Net.WebRequest]::Create($uri)
        $request.Method = 'POST'
        $request.ContentType = 'application/json'
        $request.Timeout = 10000
        $request.ReadWriteTimeout = 10000
        $request.AllowAutoRedirect = $false
        $request.Proxy = $null
        $request.Headers.Add('X-API-Key', $key)
        if ($pin) { [UniwallPowerShell.Tls]::Pin($request, $pin) }
        $bytes = [Text.Encoding]::UTF8.GetBytes($body)
        $request.ContentLength = $bytes.Length
        $stream = $request.GetRequestStream()
        try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
        $response = $request.GetResponse()
        try {
            $reader = [IO.StreamReader]::new($response.GetResponseStream())
            try { $result = ConvertFrom-Json -InputObject $reader.ReadToEnd() } finally { $reader.Dispose() }
        } finally { $response.Dispose() }
        if ($result.PSObject.Properties.Name -notcontains 'data') { throw 'Unexpected UniFi Flows response.' }
        foreach ($row in $result.data) {
            $action = Get-UniwallAction $row.action
            if (-not $action) { continue }
            $policies = @($row.policies | Where-Object { $_.type -eq 'FIREWALL' -or $_.internal_type -eq 'FIREWALL_POLICY' })
            if ($action -eq 'Blocked' -and -not $policies.Count) { continue }
            $time = [DateTimeOffset]::FromUnixTimeMilliseconds([long]$row.time)
            $eventParams = @{
                Settings=$Settings; Time=$time; Feed='Flows'; Direction=$row.direction; Action=$action
                Source=$row.source.ip; SourcePort=$row.source.port; SourceZone=$row.source.zone_name
                Destination=$row.destination.ip; DestinationPort=$row.destination.port; DestinationZone=$row.destination.zone_name
                Protocol=$row.protocol; Rule=($policies.name -join ' / '); RuleId=($policies.id -join ', ')
                Detail=(ConvertTo-Json -InputObject $row -Depth 20); Id=$row.id
            }
            $entry = New-UniwallEvent @eventParams
            if ($entry) {
                if (-not $entry.Id) { $entry.Id = "$($entry.Time.ToString('O'))|$($entry.Action)|$($entry.Protocol)|$($entry.SourceIP)|$($entry.SourcePort)|$($entry.DestinationIP)|$($entry.DestinationPort)|$($entry.RuleId)" }
                $records.Add($entry)
            }
        }
        $more = [bool]$result.has_next
        if (-not $more) { break }
    }
    [pscustomobject]@{ Records=$records; More=$more; Time=$now }
}
