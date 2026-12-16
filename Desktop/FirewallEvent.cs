using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Uniwall;

internal sealed record FirewallEvent(
    DateTimeOffset Time, string Category, string SourceIp, int? SourcePort, string SourceNetwork,
    string DestinationIp, int? DestinationPort, string DestinationNetwork, string Protocol,
    string Rule, string RuleId, string Feed, string Detail, string Action)
{
    public string LocalTime => Time.ToLocalTime().ToString("HH:mm:ss");
    public string Source => Endpoint(SourceIp, SourcePort);
    public string Destination => Endpoint(DestinationIp, DestinationPort);
    public string SourceLabel => Tag(Source, SourceNetwork);
    public string DestinationLabel => Tag(Destination, DestinationNetwork);
    public string StatusLabel => $"\u25cf {Action}";
    private static string Tag(string endpoint, string network) => network.Length == 0 ? endpoint : $"{endpoint}  [{network}]";
    private static string Endpoint(string ip, int? port) =>
        port is null ? ip : ip.Contains(':') ? $"[{ip}]:{port}" : $"{ip}:{port}";
}

internal sealed class FirewallParser(MonitorSettings settings)
{
    private static readonly Regex KernelRule = new(@"\[(?<id>[^\]\s]+-(?<action>[ADR])-\d+)\]", RegexOptions.Compiled);
    private static readonly Regex KernelFields = new("""(?:^|\s)(?<key>[A-Za-z]+)=(?:"(?<value>(?:\\.|[^"\\])*)"|(?<value>\S+))""", RegexOptions.Compiled);
    private static readonly Regex CefHeader = new(@"(?:CEF:|CEF\[[^\]]*\]:\s*)\d+\|Ubiquiti\|UniFi Network\|", RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex CefFields = new(@"(?:^|\s+)(?<key>[A-Za-z][\w.]*)=(?<value>.*?)(?=\s+[A-Za-z][\w.]*=|$)", RegexOptions.Compiled | RegexOptions.Singleline);
    private readonly (IPNetwork Subnet, string Name)[] _vlans = settings.Vlans
        .Where(vlan => IPNetwork.TryParse(vlan.Cidr, out _))
        .Select(vlan => (IPNetwork.Parse(vlan.Cidr), vlan.Name))
        .OrderByDescending(entry => entry.Item1.PrefixLength).ToArray();

    internal FirewallEvent? Syslog(string line)
    {
        try
        {
            using var json = JsonDocument.Parse(line);
            JsonElement root = json.RootElement;
            string message = Read(root, "message");
            if (!DateTimeOffset.TryParse(Read(root, "timestamp"), out var time)) return null;
            var kernel = KernelRule.Match(message);
            if (kernel.Success)
            {
                var fields = Fields(KernelFields, message);
                string id = kernel.Groups["id"].Value;
                string rule = Read(fields, "DESCR");
                if (rule.Equals("no rule description", StringComparison.OrdinalIgnoreCase)) rule = "";
                return Make(time, Read(fields, "SRC"), Read(fields, "SPT"), "", Read(fields, "DST"),
                    Read(fields, "DPT"), "", Read(fields, "PROTO"), rule, id,
                    "", Read(fields, "IN"), Read(fields, "OUT"), "Syslog", message, Action(kernel.Groups["action"].Value));
            }

            var cef = CefHeader.Match(message);
            if (!cef.Success) return null;
            var header = Regex.Split(message[cef.Index..], @"(?<!\\)\|");
            if (header.Length < 8) return null;
            var values = Fields(CefFields, string.Join('|', header.Skip(7)));
            string action = header[5].ToLowerInvariant() switch
            {
                "blocked by firewall" => "Blocked",
                "allowed by firewall" or "passed by firewall" => "Passed",
                _ when IsFirewall(Read(values, "UNIFIpolicyType")) || IsFirewall(Read(values, "UNIFIsubCategory")) => Action(Read(values, "act")),
                _ => ""
            };
            if (action.Length == 0) return null;
            return Make(time, Read(values, "src"), Read(values, "spt"), Read(values, "UNIFIsrcZone"),
                Read(values, "dst"), Read(values, "dpt"), Read(values, "UNIFIdstZone"), Read(values, "proto"),
                Read(values, "UNIFIpolicyName"), Read(values, "UNIFIpolicyId"), Read(values, "UNIFIdirection"),
                Read(values, "deviceInboundInterface"), Read(values, "deviceOutboundInterface"), "Syslog", message, action);
        }
        catch (JsonException) { return null; }
    }

    internal FirewallEvent? Flow(JsonElement row)
    {
        string action = Action(Read(row, "action"));
        if (action.Length == 0 || !long.TryParse(Read(row, "time"), out var time) || time is < 0 or > 253402300799999)
            return null;
        var source = Property(row, "source");
        var destination = Property(row, "destination");
        var policies = Property(row, "policies");
        var firewall = policies.ValueKind == JsonValueKind.Array ? policies.EnumerateArray()
            .Where(policy => IsFirewall(Read(policy, "type")) ||
                Read(policy, "internal_type").Equals("FIREWALL_POLICY", StringComparison.OrdinalIgnoreCase)).ToArray() : [];
        if (action == "Blocked" && firewall.Length == 0) return null;
        return Make(DateTimeOffset.FromUnixTimeMilliseconds(time), Read(source, "ip"), Read(source, "port"),
            Read(source, "zone_name"), Read(destination, "ip"), Read(destination, "port"),
            Read(destination, "zone_name"), Read(row, "protocol"),
            string.Join(" / ", firewall.Select(policy => Read(policy, "name")).Where(name => name.Length > 0)),
            string.Join(", ", firewall.Select(policy => Read(policy, "id")).Where(id => id.Length > 0)),
            Read(row, "direction"), "", "", "Flows", row.GetRawText(), action);
    }

    private FirewallEvent? Make(DateTimeOffset time, string source, string sourcePort, string sourceZone,
        string destination, string destinationPort, string destinationZone, string protocol, string rule,
        string id, string direction, string input, string output, string feed, string detail, string action)
    {
        if (!IPAddress.TryParse(source, out var from) || !IPAddress.TryParse(destination, out var to)) return null;
        var origin = _vlans.FirstOrDefault(vlan => vlan.Subnet.Contains(from));
        var target = _vlans.FirstOrDefault(vlan => vlan.Subnet.Contains(to));
        bool fromInternet = direction.Equals("incoming", StringComparison.OrdinalIgnoreCase) ||
            direction.Equals("inbound", StringComparison.OrdinalIgnoreCase) || IsExternal(sourceZone) ||
            settings.WanInterfaces.Contains(input, StringComparer.OrdinalIgnoreCase) ||
            id.StartsWith("WAN_", StringComparison.OrdinalIgnoreCase);
        bool toInternet = direction.ToLowerInvariant() is "outgoing" or "outbound" || IsExternal(destinationZone) ||
            settings.WanInterfaces.Contains(output, StringComparer.OrdinalIgnoreCase) || id.Contains("_WAN-", StringComparison.OrdinalIgnoreCase);
        bool fromGateway = sourceZone.Equals("Gateway", StringComparison.OrdinalIgnoreCase) || id.StartsWith("LOCAL_", StringComparison.OrdinalIgnoreCase);
        bool toGateway = destinationZone.Equals("Gateway", StringComparison.OrdinalIgnoreCase) || id.Contains("_LOCAL-", StringComparison.OrdinalIgnoreCase);
        string category = "Other";
        if (fromInternet) category = "WAN inbound";
        else if (fromGateway || toGateway) category = "Gateway";
        else if (toInternet && (origin.Name is not null || sourceZone.ToLowerInvariant() is "internal" or "lan") &&
                 !sourceZone.Equals("VPN", StringComparison.OrdinalIgnoreCase)) category = "LAN to Internet";
        else if (origin.Name is not null && target.Name is not null)
        {
            if (origin.Subnet.Equals(target.Subnet)) return null;
            category = "Inter-VLAN";
        }
        string sourceNetwork = fromInternet ? "Internet" : fromGateway ? "Gateway" : origin.Name ?? sourceZone;
        string destinationNetwork = toGateway ? "Gateway" : toInternet ? "Internet" : target.Name ?? destinationZone;
        return new(time, category, from.ToString(), Port(sourcePort), sourceNetwork, to.ToString(), Port(destinationPort),
            destinationNetwork, protocol.ToUpperInvariant(), string.IsNullOrWhiteSpace(rule) ? id : rule, id, feed, detail, action);
    }

    private static bool IsFirewall(string value) => value.Equals("Firewall", StringComparison.OrdinalIgnoreCase);
    private static string Action(string value) => value.Trim().ToLowerInvariant() switch
    {
        "d" or "r" or "block" or "blocked" or "drop" or "dropped" or "reject" or "rejected" or "deny" or "denied" => "Blocked",
        "a" or "allow" or "allowed" or "accept" or "accepted" or "pass" or "passed" or "permit" or "permitted" => "Passed",
        _ => ""
    };
    private static bool IsExternal(string value) => value.Equals("External", StringComparison.OrdinalIgnoreCase);
    private static int? Port(string value) => int.TryParse(value, out int port) && port is >= 0 and <= 65535 ? port : null;
    private static Dictionary<string, string> Fields(Regex pattern, string data)
    {
        var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match match in pattern.Matches(data))
        {
            string key = match.Groups["key"].Value;
            if (key.Equals("msg", StringComparison.OrdinalIgnoreCase)) break;
            fields.TryAdd(key, match.Groups["value"].Value.Trim());
        }
        return fields;
    }

    private static string Read(Dictionary<string, string> fields, string key) => fields.GetValueOrDefault(key, "");
    internal static JsonElement Property(JsonElement element, string key) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(key, out var property) ? property : default;
    internal static string Read(JsonElement element, string key)
    {
        var value = Property(element, key);
        return value.ValueKind is JsonValueKind.String or JsonValueKind.Number ? value.ToString() : "";
    }
}
