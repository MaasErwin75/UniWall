using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Uniwall;

internal sealed class SettingsForm : Form
{
    private readonly MonitorSettings _settings;
    private readonly TextBox _syslog = new(), _address = new(), _senders = new(), _wan = new();
    private readonly TextBox _gateway = new(), _site = new(), _key = new(), _certificate = new(), _vlans = new();
    private readonly CheckBox _clearKey = new() { AutoSize = true, Text = "Remove saved key" };
    private readonly CheckBox _clearCertificate = new() { AutoSize = true, Text = "Remove fingerprint" };
    private readonly Label _certificatePreview = new() { AutoSize = true, Margin = new Padding(0, 5, 12, 0) };
    private readonly NumericUpDown _port = new() { Minimum = 1, Maximum = 65535 };

    internal SettingsForm(MonitorSettings settings)
    {
        _settings = settings.Copy();
        Text = "Uniwall settings";
        ClientSize = new Size(790, 760);
        MinimumSize = new Size(690, 480);
        StartPosition = FormStartPosition.CenterParent;
        Font = new Font("Segoe UI", 10);
        AutoScaleMode = AutoScaleMode.Font;
        BackColor = DialogStyle.Background;
        ForeColor = DialogStyle.Text;

        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2 };
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        Controls.Add(layout);

        var scroll = new Panel { Dock = DockStyle.Fill, AutoScroll = true, Margin = Padding.Empty };
        var fields = new TableLayoutPanel
        {
            Dock = DockStyle.Top, ColumnCount = 2, Padding = new Padding(18, 14, 18, 10),
            AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink
        };
        fields.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 186));
        fields.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        scroll.Controls.Add(fields);
        layout.Controls.Add(scroll, 0, 0);
        var intro = new Label
        {
            Text = "To use bundled Vector, set its LAN IP and allowed senders. An existing JSONL file takes priority.",
            AutoSize = true, ForeColor = DialogStyle.MutedText, Margin = new Padding(0, 0, 0, 12)
        };
        fields.Controls.Add(intro, 0, 0);
        fields.SetColumnSpan(intro, 2);

        _syslog.Text = settings.SyslogFile ?? "";
        _address.Text = settings.ListenAddress;
        _port.Value = Math.Clamp(settings.ListenPort, 1, 65535);
        _senders.Text = string.Join(", ", settings.GatewaySenders);
        _wan.Text = string.Join(", ", settings.WanInterfaces);
        _gateway.Text = settings.GatewayUrl;
        _site.Text = settings.Site;
        _key.UseSystemPasswordChar = true;
        _key.PlaceholderText = "Paste a new key";
        string keyStatus = "No API key saved";
        if (settings.HasApiKey)
        {
            try
            {
                string saved = settings.ReadApiKey();
                if (saved.Length > 0) keyStatus = saved.Length > 5 ? $"Saved key: •••••{saved[^5..]}" : "Key saved";
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or FormatException)
            {
                keyStatus = "Saved key unavailable. Paste a replacement.";
            }
        }
        _certificate.UseSystemPasswordChar = true;
        _certificate.PlaceholderText = "Paste a verified fingerprint";
        _vlans.Multiline = true;
        _vlans.ScrollBars = ScrollBars.Vertical;
        _vlans.Height = 150;
        _vlans.MinimumSize = new Size(0, 150);
        _vlans.AcceptsReturn = true;
        _vlans.WordWrap = false;
        _vlans.Lines = settings.Vlans.Select(vlan => $"{vlan.Cidr} {vlan.Name}").ToArray();

        Add(fields, 1, "Existing JSONL file", _syslog);
        Add(fields, 2, "Collector LAN IP", _address);
        Add(fields, 3, "Collector UDP port", _port);
        Add(fields, 4, "Allowed gateway IPs", _senders);
        Add(fields, 5, "WAN interfaces", _wan);
        Add(fields, 6, "UDM HTTPS URL", _gateway);
        Add(fields, 7, "UniFi site", _site);
        Add(fields, 8, "Network API key", _key);
        var credentials = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true };
        credentials.Controls.Add(new Label { AutoSize = true, Text = keyStatus, Margin = new Padding(0, 5, 15, 0) });
        credentials.Controls.Add(_clearKey);
        fields.Controls.Add(credentials, 1, 9);
        var keyHint = new Label
        {
            AutoSize = true,
            Text = "UniFi Network → Integrations → Create New API Key (under Control Plane on some versions).",
            ForeColor = DialogStyle.MutedText, Margin = new Padding(3, 5, 0, 9)
        };
        fields.Controls.Add(keyHint, 1, 10);
        void WrapHints()
        {
            int width = Math.Max(1, scroll.ClientSize.Width - fields.Padding.Horizontal - SystemInformation.VerticalScrollBarWidth);
            intro.MaximumSize = new Size(width, 0);
            keyHint.MaximumSize = new Size(Math.Max(1, width - (int)fields.ColumnStyles[0].Width - keyHint.Margin.Horizontal), 0);
        }
        scroll.SizeChanged += (_, _) => WrapHints();
        Shown += (_, _) => WrapHints();
        Add(fields, 11, "TLS certificate SHA-256", _certificate);
        var fetch = DialogStyle.Button("Get TLS fingerprint");
        fetch.Margin = new Padding(3, 4, 10, 4);
        fetch.Click += async (_, _) => await FetchFingerprint(fetch);
        var certificateActions = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true };
        certificateActions.Controls.AddRange([fetch, _certificatePreview, _clearCertificate]);
        fields.Controls.Add(certificateActions, 1, 12);
        _certificate.TextChanged += (_, _) => UpdateCertificatePreview();
        _clearCertificate.CheckedChanged += (_, _) => UpdateCertificatePreview();
        _gateway.TextChanged += (_, _) => UpdateCertificatePreview();
        UpdateCertificatePreview();
        Add(fields, 13, "VLANs (CIDR and name)", _vlans);
        var actions = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill, FlowDirection = FlowDirection.RightToLeft,
            AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Margin = Padding.Empty, Padding = new Padding(18, 6, 18, 14)
        };
        var save = DialogStyle.Button("Save", primary: true);
        var cancel = DialogStyle.Button("Cancel");
        cancel.DialogResult = DialogResult.Cancel;
        save.Click += (_, _) => Save();
        var test = DialogStyle.Button("Test sources");
        var import = DialogStyle.Button("Import JSON");
        var export = DialogStyle.Button("Export parts");
        test.Click += async (_, _) => await TestSources(test);
        import.Click += (_, _) => RunSettingsAction(ImportPart);
        export.Click += (_, _) => RunSettingsAction(ExportParts);
        actions.Controls.AddRange([save, cancel, test, export, import]);
        layout.Controls.Add(actions, 0, 1);
        AcceptButton = save;
        CancelButton = cancel;
    }

    private static void Add(TableLayoutPanel panel, int row, string label, Control field)
    {
        panel.Controls.Add(new Label { Text = label, AutoSize = true, Margin = new Padding(0, 8, 8, 0) }, 0, row);
        field.Dock = DockStyle.Top;
        field.Margin = new Padding(3, 4, 0, 7);
        field.BackColor = DialogStyle.Surface;
        field.ForeColor = DialogStyle.Text;
        field.AccessibleName = label;
        if (field is TextBoxBase input) input.BorderStyle = BorderStyle.FixedSingle;
        if (field is NumericUpDown number) number.BorderStyle = BorderStyle.FixedSingle;
        panel.Controls.Add(field, 1, row);
    }

    private void Save()
    {
        RunSettingsAction(() =>
        {
            ReadFields().Save();
            DialogResult = DialogResult.OK;
        });
    }

    private bool SameGateway(string newUrl) =>
        string.Equals(newUrl.TrimEnd('/'), _settings.GatewayUrl.Trim().TrimEnd('/'), StringComparison.OrdinalIgnoreCase);

    private string EnteredFingerprint() => Regex.Replace(_certificate.Text, @"[\s:]", "");

    private void UpdateCertificatePreview()
    {
        string entered = EnteredFingerprint();
        string stored = SameGateway(_gateway.Text.Trim()) ? Regex.Replace(_settings.CertificateSha256, @"[\s:]", "") : "";
        string value = entered.Length > 0 ? entered : stored;
        if (_clearCertificate.Checked || value.Length == 0)
            _certificatePreview.Text = "Windows certificate trust";
        else if (value.Length >= 5)
            _certificatePreview.Text = $"•••••{value[^5..]}";
        else
            _certificatePreview.Text = "Enter all 64 characters";
    }

    private MonitorSettings ReadFields()
    {
        var result = _settings.Copy();
        result.SyslogFile = _syslog.Text.Trim() is { Length: > 0 } file ? Path.GetFullPath(file) : null;
        result.ListenAddress = _address.Text.Trim();
        result.ListenPort = (int)_port.Value;
        result.GatewaySenders = MonitorSettings.Split(_senders.Text);
        result.WanInterfaces = MonitorSettings.Split(_wan.Text);
        result.GatewayUrl = _gateway.Text.Trim();
        result.Site = _site.Text.Trim() is { Length: > 0 } site ? site : "default";
        bool sameGateway = SameGateway(result.GatewayUrl);
        string fingerprint = EnteredFingerprint();
        result.CertificateSha256 = _clearCertificate.Checked ? "" : fingerprint.Length > 0 ? fingerprint :
            sameGateway ? Regex.Replace(_settings.CertificateSha256, @"[\s:]", "") : "";
        result.Vlans = MonitorSettings.ParseVlans(_vlans.Lines);
        if (result.UsesManagedCollector && (!IPAddress.TryParse(result.ListenAddress, out var bind) ||
            bind.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork || bind.Equals(IPAddress.Any) ||
            result.GatewaySenders.Length == 0 || result.GatewaySenders.Any(sender => !IPAddress.TryParse(sender, out _))))
            throw new InvalidDataException("Set a specific LAN IPv4 address and at least one valid gateway sender for Vector.");
        if (result.GatewayUrl.Length > 0) _ = UniFiFlows.GatewayUri(result.GatewayUrl);
        if (result.CertificateSha256.Length > 0 && !Regex.IsMatch(result.CertificateSha256, @"\A[0-9a-fA-F]{64}\z"))
            throw new InvalidDataException("The TLS fingerprint must have 64 hexadecimal characters.");
        string key = _key.Text.Trim();
        if (key.Length > 0 && !Regex.IsMatch(key, @"\A[A-Za-z0-9._~+/\-]+=*\z"))
            throw new InvalidDataException("Paste only the UniFi Network API key.");
        if (key.Length > 0 && result.GatewayUrl.Length == 0)
            throw new InvalidDataException("Set the gateway HTTPS URL for the new API key.");
        if (_clearKey.Checked) result.SetApiKey("");
        else if (key.Length > 0) result.SetApiKey(key);
        else if (!sameGateway || !string.Equals(result.Site, _settings.Site, StringComparison.Ordinal)) result.SetApiKey("");
        else if (result.ApiKeyFile.Length > 0 && result.ApiKeyProtected.Length == 0 && File.Exists(result.ApiKeyFile))
            result.SetApiKey(result.ReadApiKey());
        return result;
    }

    private async Task FetchFingerprint(Button button)
    {
        button.Enabled = false;
        string gateway = _gateway.Text.Trim();
        try
        {
            string value = await UniFiFlows.FetchFingerprintAsync(gateway);
            if (!IsDisposed && _gateway.Text.Trim() == gateway && MessageBox.Show(this,
                $"{value}\n\nCompare this SHA-256 fingerprint with the gateway certificate from a trusted source. Use it for this gateway?",
                "Verify TLS fingerprint", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) == DialogResult.Yes)
            {
                _clearCertificate.Checked = false;
                _certificate.Text = value;
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or InvalidDataException)
        {
            if (!IsDisposed) MessageBox.Show(this, ex.Message, "TLS fingerprint", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        finally { if (!IsDisposed) button.Enabled = true; }
    }

    private async Task TestSources(Button button)
    {
        button.Enabled = false;
        try
        {
            var candidate = ReadFields();
            var messages = new List<string>();
            if (candidate.SyslogFile is { } path)
                messages.Add(File.Exists(path) ? "JSONL file found." : "JSONL file will be read when it becomes available.");
            else if (candidate.UsesManagedCollector)
                messages.Add("Vector settings are valid. Save to start the collector, then send a UniFi test event.");
            if (candidate.GatewayUrl.Length > 0 && candidate.HasApiKey)
            {
                var parser = new FirewallParser(candidate);
                using var flows = new UniFiFlows(candidate, parser);
                var (records, _) = await flows.ReadAsync(CancellationToken.None);
                messages.Add($"UniFi Flows responded. {records.Count:N0} matching records.");
            }
            else if (candidate.GatewayUrl.Length > 0) messages.Add("Paste a Network API key to test Flows.");
            if (!IsDisposed) MessageBox.Show(this, messages.Count > 0 ? string.Join("\n", messages) : "Configure a source first.", "Test sources");
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException || IsSettingsError(ex))
        {
            if (!IsDisposed) MessageBox.Show(this, ex.Message, "Test sources", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        finally { if (!IsDisposed) button.Enabled = true; }
    }

    private void ImportPart()
    {
        using var picker = new OpenFileDialog { Filter = "JSON files (*.json)|*.json" };
        if (picker.ShowDialog(this) != DialogResult.OK) return;
        using var json = JsonDocument.Parse(File.ReadAllText(picker.FileName));
        var part = json.RootElement;
        switch (FirewallParser.Read(part, "kind"))
        {
            case "vlans":
                _vlans.Lines = MonitorSettings.ParseVlans(part.GetProperty("vlans").EnumerateArray()
                    .Select(vlan => $"{vlan.GetProperty("cidr").GetString()} {vlan.GetProperty("name").GetString()}"))
                    .Select(vlan => $"{vlan.Cidr} {vlan.Name}").ToArray();
                break;
            case "wan-interfaces":
                _wan.Text = string.Join(", ", part.GetProperty("wanInterfaces").EnumerateArray().Select(value => value.GetString()));
                break;
            case "feeds":
                _syslog.Text = FirewallParser.Read(part, "syslogFile");
                _gateway.Text = FirewallParser.Read(part, "gatewayUrl");
                _site.Text = FirewallParser.Read(part, "site");
                break;
            default:
                throw new InvalidDataException("Select a Uniwall VLAN, WAN interface, or feeds JSON file.");
        }
    }

    private void ExportParts()
    {
        using var picker = new FolderBrowserDialog { Description = "Select a folder for the three JSON settings files" };
        if (picker.ShowDialog(this) != DialogResult.OK) return;
        if (new[] { "vlans", "wan-interfaces", "feeds" }.Any(name => File.Exists(Path.Combine(picker.SelectedPath, name + ".json"))) &&
            MessageBox.Show(this, "Replace existing Uniwall settings parts in this folder?", "Export settings",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        var options = new JsonSerializerOptions { WriteIndented = true, PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
        void Write(string kind, object part) => File.WriteAllText(Path.Combine(picker.SelectedPath, kind + ".json"), JsonSerializer.Serialize(part, options));
        Write("vlans", new { kind = "vlans", vlans = MonitorSettings.ParseVlans(_vlans.Lines) });
        Write("wan-interfaces", new { kind = "wan-interfaces", wanInterfaces = MonitorSettings.Split(_wan.Text) });
        Write("feeds", new { kind = "feeds", syslogFile = _syslog.Text.Trim(), gatewayUrl = _gateway.Text.Trim(), site = _site.Text.Trim() });
    }

    private void RunSettingsAction(Action action)
    {
        try { action(); }
        catch (Exception ex) when (IsSettingsError(ex))
        {
            MessageBox.Show(this, ex.Message, "Uniwall settings", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private static bool IsSettingsError(Exception ex) => ex is IOException or InvalidDataException or UnauthorizedAccessException
        or ArgumentException or JsonException or CryptographicException or KeyNotFoundException or InvalidOperationException or FormatException;
}
