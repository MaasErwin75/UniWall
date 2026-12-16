using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Uniwall;

internal sealed class SyslogTail(FirewallParser parser)
{
    private readonly Decoder _decoder = Encoding.UTF8.GetDecoder();
    private string? _path;
    private long _position;
    private string _partial = "";
    private DateTime _creation;
    private bool _skipFragment;

    internal List<FirewallEvent> Read(string path)
    {
        var records = new List<FirewallEvent>();
        if (!File.Exists(path)) return records;
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var creation = File.GetCreationTimeUtc(path);
        if (_path != path || _creation != creation || stream.Length < _position)
        {
            _path = path;
            _creation = creation;
            _position = Math.Max(0, stream.Length - 1_048_576);
            _partial = "";
            _skipFragment = _position > 0;
            _decoder.Reset();
        }
        stream.Position = _position;
        int length = (int)Math.Min(1_048_576, stream.Length - _position);
        if (length == 0) return records;
        var bytes = new byte[length];
        int read = stream.Read(bytes, 0, bytes.Length);
        _position += read;
        var chars = new char[Encoding.UTF8.GetMaxCharCount(read)];
        int decoded = _decoder.GetChars(bytes, 0, read, chars, 0, false);
        var lines = (_partial + new string(chars, 0, decoded)).Split('\n');
        _partial = lines[^1];
        if (_partial.Length > 1_048_576) { _partial = ""; _skipFragment = true; }
        for (int i = 0; i < lines.Length - 1; i++)
        {
            if (_skipFragment) { _skipFragment = false; continue; }
            if (parser.Syslog(lines[i].TrimStart('\uFEFF')) is { } entry) records.Add(entry);
        }
        return records;
    }
}

internal sealed class UniFiFlows : IDisposable
{
    private readonly MonitorSettings _settings;
    private readonly FirewallParser _parser;
    private readonly HttpClient _client;
    private readonly Uri _endpoint;
    private readonly Dictionary<string, DateTimeOffset> _seen = new(StringComparer.Ordinal);
    private DateTimeOffset _lastSuccess = DateTimeOffset.UtcNow.AddMinutes(-60);

    internal UniFiFlows(MonitorSettings settings, FirewallParser parser)
    {
        _settings = settings;
        _parser = parser;
        var gateway = GatewayUri(settings.GatewayUrl);
        if (!Regex.IsMatch(settings.Site, @"\A[A-Za-z0-9_-]+\z"))
            throw new InvalidDataException("Enter a valid UniFi site name.");
        var pin = Regex.Replace(settings.CertificateSha256, @"[\s:]", "");
        if (pin.Length != 0 && !Regex.IsMatch(pin, @"\A[0-9a-fA-F]{64}\z"))
            throw new InvalidDataException("The gateway certificate fingerprint must contain 64 hexadecimal characters.");

        _endpoint = new Uri(gateway, $"/proxy/network/v2/api/site/{settings.Site}/traffic-flows");
        var handler = new HttpClientHandler { AllowAutoRedirect = false, UseProxy = false };
        if (pin.Length != 0)
        {
            byte[] expected = Convert.FromHexString(pin);
            handler.ServerCertificateCustomValidationCallback = (_, certificate, _, errors) =>
                certificate is not null && errors != SslPolicyErrors.RemoteCertificateNotAvailable &&
                CryptographicOperations.FixedTimeEquals(SHA256.HashData(certificate.RawData), expected);
        }
        _client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
    }

    internal static Uri GatewayUri(string address)
    {
        if (!Uri.TryCreate(address, UriKind.Absolute, out var gateway) || gateway.Scheme != "https" ||
            gateway.UserInfo.Length != 0 || gateway.AbsolutePath != "/" || gateway.Query.Length != 0 || gateway.Fragment.Length != 0)
            throw new InvalidDataException("Enter the UniFi gateway HTTPS address without a path or credentials.");
        return gateway;
    }

    internal static async Task<string> FetchFingerprintAsync(string gateway)
    {
        var address = GatewayUri(gateway);
        string? fingerprint = null;
        using var handler = new HttpClientHandler { AllowAutoRedirect = false, UseProxy = false };
        handler.ServerCertificateCustomValidationCallback = (_, certificate, _, _) =>
        {
            if (certificate is not null) fingerprint = Convert.ToHexString(SHA256.HashData(certificate.RawData));
            return false;
        };
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
        try { using var response = await client.GetAsync(address, HttpCompletionOption.ResponseHeadersRead); }
        catch (HttpRequestException) when (fingerprint is not null) { }
        return fingerprint ?? throw new InvalidDataException("The gateway did not present a TLS certificate.");
    }

    internal async Task<(List<FirewallEvent> Records, bool More)> ReadAsync(CancellationToken cancellation)
    {
        string key;
        try { key = _settings.ReadApiKey(); }
        catch (Exception ex) when (ex is CryptographicException or FormatException)
        {
            throw new InvalidDataException("Paste a Network API key in Settings for this Windows account.", ex);
        }
        if (!Regex.IsMatch(key, @"\A[A-Za-z0-9._~+/\-]+=*\z"))
            throw new InvalidDataException("Paste a valid UniFi Network API key in Settings.");

        DateTimeOffset now = DateTimeOffset.UtcNow;
        long start = Max(_lastSuccess.AddSeconds(-90), now.AddHours(-2)).ToUnixTimeMilliseconds();
        var records = new List<FirewallEvent>();
        var batch = new Dictionary<string, DateTimeOffset>(StringComparer.Ordinal);
        bool more = false;
        for (int page = 0; page < 8; page++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, _endpoint);
            request.Headers.Add("X-API-Key", key);
            request.Content = new StringContent(JsonSerializer.Serialize(new
            {
                timestampFrom = start, timestampTo = now.ToUnixTimeMilliseconds(),
                pageSize = 250, pageNumber = page
            }), Encoding.UTF8, "application/json");
            using var response = await _client.SendAsync(request, cancellation);
            if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
                throw new HttpRequestException("UniFi rejected the Network API key. Replace or renew it in Settings.");
            response.EnsureSuccessStatusCode();
            using var data = JsonDocument.Parse(await response.Content.ReadAsStreamAsync(cancellation));
            var rows = FirewallParser.Property(data.RootElement, "data");
            if (rows.ValueKind != JsonValueKind.Array) throw new InvalidDataException("UniFi returned an unexpected flow response.");
            foreach (var row in rows.EnumerateArray())
            {
                if (_parser.Flow(row) is not { } entry) continue;
                string id = FirewallParser.Read(row, "id");
                if (id.Length == 0) id = $"{entry.Time:O}|{entry.Action}|{entry.Protocol}|{entry.Source}|{entry.Destination}|{entry.RuleId}";
                if (!_seen.ContainsKey(id) && batch.TryAdd(id, entry.Time)) records.Add(entry);
            }
            more = FirewallParser.Property(data.RootElement, "has_next").ValueKind == JsonValueKind.True;
            if (!more) break;
        }
        foreach (var item in batch) _seen[item.Key] = item.Value;
        _lastSuccess = now;
        foreach (string id in _seen.Where(item => item.Value < now.AddHours(-2)).Select(item => item.Key).ToArray())
            _seen.Remove(id);
        return (records, more);
    }

    private static DateTimeOffset Max(DateTimeOffset first, DateTimeOffset second) => first > second ? first : second;
    public void Dispose() => _client.Dispose();
}

internal sealed class VectorCollector : IDisposable
{
    private Process? _process;
    internal string Status
    {
        get
        {
            if (_process?.HasExited == true) return "Vector exited. Open Settings to review the collector configuration.";
            return _process is null ? "Collector not started" : "Managed Vector";
        }
    }

    internal void Start(MonitorSettings settings)
    {
        if (!IPAddress.TryParse(settings.ListenAddress, out IPAddress? bind) ||
            bind.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork || bind.Equals(IPAddress.Any) ||
            settings.ListenPort is < 1 or > 65535 || settings.GatewaySenders.Length == 0 ||
            settings.GatewaySenders.Any(sender => !IPAddress.TryParse(sender, out _)))
            throw new InvalidDataException("Set a specific collector LAN IPv4 address, UDP port and allowed gateway IPs in Settings.");
        if (IPGlobalProperties.GetIPGlobalProperties().GetActiveUdpListeners()
            .Any(ep => ep.Port == settings.ListenPort && (ep.Address.Equals(bind) || ep.Address.Equals(IPAddress.Any))))
            throw new IOException("The UDP port is in use. Set SyslogFile to use the existing collector.");

        string binary = Path.Combine(AppContext.BaseDirectory, "Vector", "bin", "vector.exe");
        if (!File.Exists(binary)) throw new FileNotFoundException("The managed Vector dependency is missing. Run the Uniwall installer or build its release bundle.");
        string pattern = Path.Combine(MonitorSettings.Folder, "syslog-%Y-%m-%d.jsonl").Replace('\\', '/');
        string configPath = Path.Combine(MonitorSettings.Folder, "vector.toml");
        static string Quote(string value) => "\"" + value.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";
        string senders = string.Join(" || ", settings.GatewaySenders.Select(sender => $".host == {Quote(IPAddress.Parse(sender).ToString())}"));
        File.WriteAllText(configPath, $"""
            data_dir = {Quote(MonitorSettings.Folder.Replace('\\', '/'))}
            [sources.unifi]
            type = "socket"
            mode = "udp"
            address = "{bind}:{settings.ListenPort}"
            framing.method = "bytes"
            decoding.codec = "bytes"
            [transforms.known_senders]
            type = "filter"
            inputs = ["unifi"]
            condition = {Quote(senders)}
            [sinks.archive]
            type = "file"
            inputs = ["known_senders"]
            path = {Quote(pattern)}
            encoding.codec = "json"
            """);

        var start = new ProcessStartInfo(binary) { UseShellExecute = false, CreateNoWindow = true };
        start.ArgumentList.Add("--config");
        start.ArgumentList.Add(configPath);
        _process = Process.Start(start) ?? throw new IOException("Vector could not be started.");
    }

    public void Dispose()
    {
        if (_process is null) return;
        try { if (!_process.HasExited) { _process.Kill(); _process.WaitForExit(2000); } }
        catch (InvalidOperationException) { }
        finally { _process.Dispose(); }
    }
}
