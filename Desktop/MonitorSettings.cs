using Microsoft.Win32;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Uniwall;

internal sealed class MonitorSettings
{
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true, PropertyNameCaseInsensitive = true };
    internal static readonly string Folder = Environment.GetEnvironmentVariable("UNIWALL_DATA_DIR") is { Length: > 0 } overrideDirectory
        ? Path.GetFullPath(overrideDirectory)
        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Uniwall");
    internal static readonly string SettingsPath = Path.Combine(Folder, "settings.json");

    public string? SyslogFile { get; set; }
    public string ListenAddress { get; set; } = "";
    public int ListenPort { get; set; } = 5514;
    public string[] GatewaySenders { get; set; } = [];
    public string GatewayUrl { get; set; } = "";
    public string ApiKeyFile { get; set; } = "";
    public string ApiKeyProtected { get; set; } = "";
    public string CertificateSha256 { get; set; } = "";
    public string Site { get; set; } = "default";
    public string[] WanInterfaces { get; set; } = [];
    public Vlan[] Vlans { get; set; } = [];

    [JsonIgnore]
    internal bool UsesManagedCollector => string.IsNullOrWhiteSpace(SyslogFile) && ListenAddress.Length > 0;
    [JsonIgnore]
    internal bool HasApiKey => ApiKeyProtected.Length > 0 || ApiKeyFile.Length > 0;
    [JsonIgnore]
    internal string ManagedLogPath => Path.Combine(Folder, "syslog-" + DateTime.UtcNow.ToString("yyyy-MM-dd") + ".jsonl");

    internal static MonitorSettings Load()
    {
        Directory.CreateDirectory(Folder);
        if (File.Exists(SettingsPath))
            return JsonSerializer.Deserialize<MonitorSettings>(File.ReadAllText(SettingsPath), Json)
                ?? throw new InvalidDataException("Uniwall settings are empty.");

        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var deployment = machine.OpenSubKey(@"Software\Uniwall\Deployment");
        return FromDeployment(name => deployment?.GetValue(name) as string);
    }

    internal static MonitorSettings FromDeployment(Func<string, string?> get)
    {
        string Value(string name) => get(name)?.Trim() ?? "";
        var defaults = new MonitorSettings
        {
            SyslogFile = Value("SyslogFile") is { Length: > 0 } file ? file : null,
            ListenAddress = Value("ListenAddress"),
            GatewaySenders = Split(Value("GatewaySenders")),
            GatewayUrl = Value("GatewayUrl"),
            CertificateSha256 = Value("CertificateSha256"),
            Site = Value("Site") is { Length: > 0 } site ? site : "default",
            WanInterfaces = Split(Value("WanInterfaces"))
        };
        if (int.TryParse(Value("ListenPort"), out int port) && port is >= 1 and <= 65535)
            defaults.ListenPort = port;
        if (Value("Vlans") is { Length: > 0 } vlans)
            defaults.Vlans = ParseVlans(vlans.Split(';'));
        return defaults;
    }

    internal static string[] Split(string text) => text.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);

    internal static Vlan[] ParseVlans(IEnumerable<string> lines) => lines.Where(line => line.Trim().Length > 0).Select(line =>
    {
        string[] pair = line.Trim().Split([' ', '\t'], 2, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (pair.Length != 2 || !System.Net.IPNetwork.TryParse(pair[0], out _))
            throw new InvalidDataException($"Use a CIDR followed by a network name: {line}");
        return new Vlan(pair[0], pair[1]);
    }).ToArray();

    internal string ReadApiKey()
    {
        if (ApiKeyProtected.Length == 0)
            return ApiKeyFile.Length > 0 ? File.ReadAllText(ApiKeyFile).Trim() : "";
        byte[] clear = ProtectedData.Unprotect(Convert.FromHexString(ApiKeyProtected), null, DataProtectionScope.CurrentUser);
        try { return Encoding.Unicode.GetString(clear); }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }

    internal void SetApiKey(string key)
    {
        byte[] clear = Encoding.Unicode.GetBytes(key);
        try
        {
            ApiKeyProtected = key.Length == 0 ? "" : Convert.ToHexString(
                ProtectedData.Protect(clear, null, DataProtectionScope.CurrentUser)).ToLowerInvariant();
            ApiKeyFile = "";
        }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }

    internal MonitorSettings Copy() => (MonitorSettings)MemberwiseClone();
    internal void Save()
    {
        Directory.CreateDirectory(Folder);
        string temporary = SettingsPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllText(temporary, JsonSerializer.Serialize(this, Json));
            File.Move(temporary, SettingsPath, true);
        }
        finally { File.Delete(temporary); }
    }
}

internal sealed record Vlan(string Cidr, string Name);
