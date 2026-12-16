using System.ComponentModel;
using System.Diagnostics;
using System.Drawing.Drawing2D;

namespace Uniwall;

internal sealed class MonitorForm : Form
{
    private static readonly Color Ink = Color.FromArgb(229, 238, 250);
    private static readonly Color Muted = Color.FromArgb(150, 172, 197);
    private static readonly Color Base = Color.FromArgb(16, 23, 36);
    private static readonly Color PanelColor = Color.FromArgb(23, 34, 52);
    private static readonly Color Line = Color.FromArgb(43, 61, 83);
    private static readonly Color Mint = Color.FromArgb(90, 225, 184);
    private static readonly Color Blue = Color.FromArgb(114, 166, 255);
    private static readonly Color Lavender = Color.FromArgb(188, 156, 255);
    private static readonly Color Blocked = Color.FromArgb(255, 108, 120);
    private static readonly Color NetworkTag = Color.FromArgb(36, 57, 78);
    private static readonly Color NetworkText = Color.FromArgb(189, 215, 241);
    private static readonly Color InternetTag = Color.FromArgb(48, 47, 74);
    private static readonly Color GatewayTag = Color.FromArgb(62, 53, 38);
    private static readonly Color GatewayText = Color.FromArgb(248, 213, 147);
    private static readonly (string Name, Color Color)[] ChartSeries =
    [
        ("WAN inbound", Mint), ("LAN to Internet", Lavender), ("Inter-VLAN", Blue), ("Gateway and other", Muted)
    ];
    private readonly MonitorSettings _settings;
    private readonly SyslogTail _syslog;
    private readonly VectorCollector _collector = new();
    private readonly UniFiFlows? _flows;
    private readonly System.Windows.Forms.Timer _timer = new() { Interval = 2000 };
    private readonly CancellationTokenSource _stop = new();
    private readonly List<FirewallEvent> _events = [];
    private FirewallEvent[] _visible = [];
    private readonly Label _wan = new(), _vlan = new(), _outbound = new(), _other = new();
    private readonly Label _status = new(), _count = new(), _detail = new();
    private readonly DataGridView _table = new();
    private readonly TextBox _search = new();
    private readonly ComboBox _traffic = new(), _scope = new(), _feed = new(), _period = new();
    private readonly Button _pause = new();
    private readonly Panel _chart = new();
    private DateTimeOffset _nextFlow = DateTimeOffset.MinValue;
    private bool _readingLog, _readingFlows, _paused;
    private string _syslogStatus = "Waiting for syslog", _flowStatus = "Flows off";

    internal MonitorForm(MonitorSettings settings, bool smoke)
    {
        _settings = settings;
        var parser = new FirewallParser(settings);
        _syslog = new SyslogTail(parser);
        if (settings.UsesManagedCollector)
        {
            try { _collector.Start(settings); }
            catch (Exception ex) { _syslogStatus = ex.Message; }
        }
        if (settings.GatewayUrl.Length != 0 && settings.HasApiKey)
        {
            try { _flows = new UniFiFlows(settings, parser); _flowStatus = "Connecting to Flows"; }
            catch (Exception ex) { _flowStatus = ex.Message; }
        }
        else if (settings.GatewayUrl.Length != 0) _flowStatus = "Paste a Network API key in Settings";
        if (!settings.UsesManagedCollector && settings.SyslogFile is null) _syslogStatus = "Syslog off";

        Text = "Uniwall | Firewall monitor";
        Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        MinimumSize = new Size(1150, 680);
        Size = new Size(1320, 885);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Base;
        ForeColor = Ink;
        Font = new Font("Segoe UI", 10);
        AutoScaleMode = AutoScaleMode.Dpi;
        BuildView();
        HelpRequested += (_, args) =>
        {
            args.Handled = true;
            OpenHelp();
        };
        Shown += (_, _) =>
        {
            RefreshView();
            _timer.Start();
            Tick();
            if (!smoke && !File.Exists(MonitorSettings.SettingsPath) && !settings.HasApiKey &&
                (!settings.UsesManagedCollector && settings.SyslogFile is null || settings.GatewayUrl.Length > 0))
                OpenSettings();
        };
        _timer.Tick += (_, _) => Tick();
        FormClosed += (_, _) =>
        {
            _timer.Stop();
            _stop.Cancel();
            _timer.Dispose();
            _collector.Dispose();
            _flows?.Dispose();
            _stop.Dispose();
        };
    }

    private void BuildView()
    {
        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 7, Padding = new Padding(24, 16, 24, 16)
        };
        foreach (int height in new[] { 82, 88, 123, 54 }) layout.RowStyles.Add(new RowStyle(SizeType.Absolute, height));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 72));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 32));
        Controls.Add(layout);

        var header = new Panel { Dock = DockStyle.Fill };
        var headline = MakeLabel("Uniwall", 29, Ink, FontStyle.Bold);
        headline.Location = new Point(0, 0);
        header.Controls.Add(headline);
        var subtitle = MakeLabel("UniFi firewall monitor", 10, Muted);
        subtitle.Location = new Point(4, headline.Bottom + 3);
        header.Controls.Add(subtitle);
        var actions = new FlowLayoutPanel { Dock = DockStyle.Right, Width = 425, FlowDirection = FlowDirection.RightToLeft, WrapContents = false, Padding = new Padding(0, 16, 0, 0) };
        var settings = MakeButton("Settings");
        var help = MakeButton("Help");
        var export = MakeButton("Export CSV");
        ConfigureButton(_pause, "Pause");
        actions.Controls.AddRange([settings, help, export, _pause]);
        header.Controls.Add(actions);
        settings.Click += (_, _) => OpenSettings();
        help.Click += (_, _) => OpenHelp();
        export.Click += (_, _) => Export();
        _pause.Click += (_, _) => { _paused = !_paused; _pause.Text = _paused ? "Resume" : "Pause"; UpdateStatus(); if (!_paused) RefreshView(); };
        layout.Controls.Add(header, 0, 0);

        var cards = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 4, RowCount = 1, Margin = new Padding(0, 2, 0, 8) };
        for (int i = 0; i < 4; i++) cards.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 25));
        Label[] values = [_wan, _outbound, _vlan, _other];
        for (int i = 0; i < ChartSeries.Length; i++)
            cards.Controls.Add(Card(ChartSeries[i].Name, values[i], ChartSeries[i].Color), i, 0);
        layout.Controls.Add(cards, 0, 1);

        _chart.Dock = DockStyle.Fill;
        _chart.BackColor = PanelColor;
        _chart.Margin = new Padding(0, 2, 0, 8);
        _chart.Paint += PaintChart;
        _chart.Resize += (_, _) => _chart.Invalidate();
        layout.Controls.Add(_chart, 0, 2);

        var filters = new FlowLayoutPanel { Dock = DockStyle.Fill, WrapContents = false, Padding = new Padding(0, 7, 0, 0) };
        ConfigureFilter(_traffic, 115, ["All traffic", "Blocked", "Passed"]);
        ConfigureFilter(_scope, 157, ["All directions", "WAN inbound", "LAN to Internet", "Inter-VLAN", "Gateway", "Other"]);
        ConfigureFilter(_feed, 125, ["Both feeds", "Syslog", "Flows"]);
        ConfigureFilter(_period, 125, ["All loaded", "Last 24 hours", "Last hour", "Last 15 min"]);
        _search.Width = 253;
        _search.Margin = new Padding(10, 4, 0, 0);
        _search.BackColor = PanelColor;
        _search.ForeColor = Ink;
        _search.BorderStyle = BorderStyle.FixedSingle;
        _search.PlaceholderText = "Search IP, network, port or rule";
        _search.TextChanged += (_, _) => RefreshView();
        filters.Controls.AddRange([_traffic, _scope, _feed, _period, _search]);
        layout.Controls.Add(filters, 0, 3);

        ConfigureTable();
        layout.Controls.Add(_table, 0, 4);
        _detail.BackColor = PanelColor;
        _detail.Dock = DockStyle.Fill;
        _detail.Padding = new Padding(14, 8, 12, 0);
        _detail.Margin = new Padding(0, 7, 0, 0);
        _detail.AutoEllipsis = true;
        _detail.ForeColor = Ink;
        layout.Controls.Add(_detail, 0, 5);
        var footer = new Panel { Dock = DockStyle.Fill };
        _status.Dock = DockStyle.Fill;
        _status.ForeColor = Muted;
        _status.AutoEllipsis = true;
        _status.TextAlign = ContentAlignment.MiddleLeft;
        _count.Dock = DockStyle.Right;
        _count.Width = 130;
        _count.TextAlign = ContentAlignment.MiddleRight;
        _count.ForeColor = Muted;
        footer.Controls.Add(_status);
        footer.Controls.Add(_count);
        layout.Controls.Add(footer, 0, 6);
    }

    private void ConfigureTable()
    {
        _table.Dock = DockStyle.Fill;
        _table.Margin = Padding.Empty;
        _table.BackgroundColor = PanelColor;
        _table.BorderStyle = BorderStyle.None;
        _table.GridColor = Line;
        _table.CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal;
        _table.AutoGenerateColumns = false;
        _table.AllowUserToAddRows = false;
        _table.AllowUserToDeleteRows = false;
        _table.ReadOnly = true;
        _table.MultiSelect = false;
        _table.RowHeadersVisible = false;
        _table.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
        _table.EnableHeadersVisualStyles = false;
        _table.RowTemplate.Height = 34;
        _table.ColumnHeadersHeight = 34;
        _table.ColumnHeadersDefaultCellStyle = new DataGridViewCellStyle { BackColor = PanelColor, ForeColor = Muted, Padding = new Padding(8, 0, 0, 0) };
        _table.DefaultCellStyle = new DataGridViewCellStyle
        {
            BackColor = Base, ForeColor = Ink, SelectionBackColor = Color.FromArgb(39, 67, 91),
            SelectionForeColor = Ink, Padding = new Padding(8, 0, 0, 0)
        };
        _table.AlternatingRowsDefaultCellStyle.BackColor = PanelColor;
        AddColumn("Action", "StatusLabel", 90);
        AddColumn("Time", "LocalTime", 72);
        AddColumn("Traffic", "Category", 125);
        AddColumn("Source", nameof(FirewallEvent.SourceLabel), 220);
        AddColumn("Destination", nameof(FirewallEvent.DestinationLabel), 220);
        AddColumn("Protocol", "Protocol", 80);
        AddColumn("Dst port", "DestinationPort", 75);
        AddColumn("Firewall rule", "Rule", 120, true);
        AddColumn("Feed", "Feed", 63);
        _table.CellFormatting += (_, args) =>
        {
            if (args.ColumnIndex != 0 || args.RowIndex < 0 ||
                _table.Rows[args.RowIndex].DataBoundItem is not FirewallEvent entry || args.CellStyle is null) return;
            args.CellStyle.ForeColor = args.CellStyle.SelectionForeColor = entry.Action == "Blocked" ? Blocked : Mint;
        };
        _table.CellPainting += PaintEndpoint;
        _table.CellToolTipTextNeeded += (_, args) =>
        {
            if (args.RowIndex < 0 || args.ColumnIndex < 0 ||
                _table.Rows[args.RowIndex].DataBoundItem is not FirewallEvent entry) return;
            args.ToolTipText = _table.Columns[args.ColumnIndex].DataPropertyName switch
            {
                nameof(FirewallEvent.SourceLabel) => entry.SourceLabel,
                nameof(FirewallEvent.DestinationLabel) => entry.DestinationLabel,
                _ => args.ToolTipText
            };
        };
        _table.SelectionChanged += (_, _) => ShowDetail();
        _table.CellDoubleClick += (_, args) =>
        {
            if (args.RowIndex < 0 || _table.Rows[args.RowIndex].DataBoundItem is not FirewallEvent entry) return;
            using var dialog = new Form { Text = $"Uniwall | {entry.Feed} record", Width = 850, Height = 350, StartPosition = FormStartPosition.CenterParent };
            dialog.Controls.Add(new TextBox
            {
                Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical,
                Font = new Font("Consolas", 10), BackColor = Base, ForeColor = Ink, Text = entry.Detail
            });
            dialog.ShowDialog(this);
        };
    }

    private void PaintEndpoint(object? sender, DataGridViewCellPaintingEventArgs args)
    {
        if (args.RowIndex < 0 || args.ColumnIndex < 0 || args.Graphics is not { } graphics ||
            args.CellStyle is not { } style || _table.Rows[args.RowIndex].DataBoundItem is not FirewallEvent entry) return;

        var (endpoint, network) = _table.Columns[args.ColumnIndex].DataPropertyName switch
        {
            nameof(FirewallEvent.SourceLabel) => (entry.Source, entry.SourceNetwork),
            nameof(FirewallEvent.DestinationLabel) => (entry.Destination, entry.DestinationNetwork),
            _ => ("", "")
        };
        if (network.Length == 0) return;

        var bounds = args.CellBounds;
        int left = bounds.Left + style.Padding.Left;
        int room = bounds.Right - left - 8;
        const int gap = 6;
        const int inset = 6;
        const TextFormatFlags flags = TextFormatFlags.SingleLine | TextFormatFlags.VerticalCenter |
            TextFormatFlags.EndEllipsis | TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix;
        var font = style.Font ?? _table.Font;
        int badgeWidth = Math.Min(Measure(network) + 2 * inset, room * 46 / 100);
        int endpointWidth = Math.Min(Measure(endpoint) + 2, room - badgeWidth - gap);
        if (badgeWidth <= 2 * inset || endpointWidth <= 0) return;

        args.Paint(args.ClipBounds, args.PaintParts & ~DataGridViewPaintParts.ContentForeground);
        var clip = graphics.Save();
        try
        {
            graphics.SetClip(Rectangle.Intersect(bounds, args.ClipBounds), CombineMode.Intersect);
            bool selected = (args.State & DataGridViewElementStates.Selected) != 0;
            TextRenderer.DrawText(graphics, endpoint, font, new Rectangle(left, bounds.Top, endpointWidth, bounds.Height),
                selected ? style.SelectionForeColor : style.ForeColor, flags | TextFormatFlags.PreserveGraphicsClipping);

            var (background, foreground) = network switch
            {
                "Internet" => (InternetTag, Lavender),
                "Gateway" => (GatewayTag, GatewayText),
                _ => (NetworkTag, NetworkText)
            };
            int height = Math.Min(bounds.Height - 4, font.Height + 4);
            var badge = new Rectangle(left + endpointWidth + gap, bounds.Top + (bounds.Height - height) / 2, badgeWidth, height);
            using var brush = new SolidBrush(background);
            graphics.FillRectangle(brush, badge);
            badge.Inflate(-inset, 0);
            TextRenderer.DrawText(graphics, network, font, badge, foreground, flags | TextFormatFlags.PreserveGraphicsClipping);
        }
        finally { graphics.Restore(clip); }
        args.Handled = true;

        int Measure(string value) => TextRenderer.MeasureText(graphics, value, font, Size.Empty,
            TextFormatFlags.SingleLine | TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix).Width;
    }

    private void OpenSettings()
    {
        using var dialog = new SettingsForm(_settings);
        if (dialog.ShowDialog(this) == DialogResult.OK) Application.Restart();
    }

    private void OpenHelp()
    {
        using var dialog = new HelpForm(Icon);
        dialog.ShowDialog(this);
    }

    private void AddColumn(string label, string binding, int width, bool fill = false) =>
        _table.Columns.Add(new DataGridViewTextBoxColumn
        {
            HeaderText = label, DataPropertyName = binding, Width = width, MinimumWidth = width,
            AutoSizeMode = fill ? DataGridViewAutoSizeColumnMode.Fill : DataGridViewAutoSizeColumnMode.None,
            SortMode = DataGridViewColumnSortMode.NotSortable
        });

    private async void Tick()
    {
        if (_readingLog || IsDisposed) return;
        _readingLog = true;
        try
        {
            string? path = _settings.SyslogFile ?? (_settings.UsesManagedCollector ? _settings.ManagedLogPath : null);
            if (File.Exists(path))
            {
                var records = await Task.Run(() => _syslog.Read(path));
                if (IsDisposed) return;
                var modified = File.GetLastWriteTime(path);
                _syslogStatus = $"Syslog last received {modified:HH:mm:ss}";
                Append(records);
            }
            else if (_settings.UsesManagedCollector && _collector.Status != "Collector not started")
                _syslogStatus = _collector.Status + " | waiting for syslog";
        }
        catch (Exception ex) { _syslogStatus = "Syslog: " + ex.Message; }
        finally { _readingLog = false; if (!IsDisposed) UpdateStatus(); }
        if (!IsDisposed && !_readingFlows && _flows is not null && DateTimeOffset.UtcNow >= _nextFlow)
            _ = PollFlows();
    }

    private async Task PollFlows()
    {
        if (_flows is null) return;
        _readingFlows = true;
        try
        {
            var (records, limited) = await _flows.ReadAsync(_stop.Token);
            if (IsDisposed) return;
            _flowStatus = limited ? "Flows page limit reached" : $"Flows updated {DateTime.Now:HH:mm:ss}";
            Append(records);
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidDataException or UnauthorizedAccessException or InvalidOperationException or OperationCanceledException or System.Text.Json.JsonException)
        {
            _flowStatus = "Flows: " + ex.Message;
        }
        finally
        {
            _readingFlows = false;
            _nextFlow = DateTimeOffset.UtcNow.AddSeconds(15);
            if (!IsDisposed) UpdateStatus();
        }
    }

    private void Append(List<FirewallEvent> entries)
    {
        if (entries.Count == 0) return;
        _events.AddRange(entries);
        _events.Sort((left, right) => left.Time.CompareTo(right.Time));
        if (_events.Count > 10_000) _events.RemoveRange(0, _events.Count - 10_000);
        if (!_paused) RefreshView();
    }

    private void RefreshView()
    {
        if (_traffic.SelectedIndex < 0 || _period.SelectedIndex < 0 || _scope.SelectedIndex < 0 || _feed.SelectedIndex < 0) return;
        string scope = _scope.Text, feed = _feed.Text, query = _search.Text.Trim();
        var now = DateTimeOffset.UtcNow;
        var since = _period.SelectedIndex switch
        {
            1 => now.AddDays(-1), 2 => now.AddHours(-1), 3 => now.AddMinutes(-15), _ => DateTimeOffset.MinValue
        };
        var previous = _table.CurrentRow?.DataBoundItem as FirewallEvent;
        _visible = _events.AsEnumerable().Reverse().Where(entry => entry.Time >= since &&
            (_scope.SelectedIndex == 0 || entry.Category == scope) &&
            (_traffic.SelectedIndex == 0 || entry.Action == _traffic.Text) &&
            (_feed.SelectedIndex == 0 || entry.Feed == feed) &&
            (query.Length == 0 || $"{entry.Source} {entry.Destination} {entry.SourceNetwork} {entry.DestinationNetwork} {entry.Rule} {entry.RuleId} {entry.Protocol}"
                .Contains(query, StringComparison.OrdinalIgnoreCase))).ToArray();
        _table.DataSource = new BindingList<FirewallEvent>(_visible.Take(1500).ToList());
        int row = Array.IndexOf(_visible, previous);
        if (row >= 0 && row < _table.Rows.Count && !ReferenceEquals(_table.CurrentRow?.DataBoundItem, previous))
            _table.CurrentCell = _table.Rows[row].Cells[0];
        _wan.Text = _visible.Count(entry => entry.Category == "WAN inbound").ToString("N0");
        _vlan.Text = _visible.Count(entry => entry.Category == "Inter-VLAN").ToString("N0");
        _outbound.Text = _visible.Count(entry => entry.Category == "LAN to Internet").ToString("N0");
        _other.Text = _visible.Count(entry => entry.Category is "Gateway" or "Other").ToString("N0");
        _count.Text = _visible.Length > 1500 ? $"{_visible.Length:N0} | 1,500 shown" : $"{_visible.Length:N0} records";
        _chart.Invalidate();
        ShowDetail();
        UpdateStatus();
    }

    private void ShowDetail()
    {
        _detail.Text = _table.CurrentRow?.DataBoundItem is FirewallEvent entry
            ? $"{entry.Time.ToLocalTime():yyyy-MM-dd HH:mm:ss zzz}  |  {entry.Rule}  |  {entry.Feed}\n" +
              $"{entry.Source}  {entry.SourceNetwork}  →  {entry.Destination}  {entry.DestinationNetwork}\n{entry.RuleId}"
            : "No firewall records match the current filters.";
    }

    private void UpdateStatus() =>
        _status.Text = $"{(_paused ? "Paused | " : "")}{_syslogStatus}  •  {_flowStatus}";

    private void PaintChart(object? sender, PaintEventArgs e)
    {
        e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
        using var muted = new SolidBrush(Muted);
        using var ink = new SolidBrush(Ink);
        using var axis = new Pen(Line);
        using var title = new Font(Font, FontStyle.Bold);
        e.Graphics.DrawString("Firewall activity · last 60 minutes", title, ink, 15, 8);
        var buckets = new int[24, ChartSeries.Length];
        var totals = new int[24];
        var now = DateTimeOffset.UtcNow;
        foreach (var entry in _visible)
        {
            int age = (int)Math.Floor((now - entry.Time).TotalMinutes / 2.5);
            if (age is < 0 or >= 24) continue;
            int series = entry.Category switch { "WAN inbound" => 0, "LAN to Internet" => 1, "Inter-VLAN" => 2, _ => 3 };
            buckets[23 - age, series]++;
            totals[23 - age]++;
        }
        int top = Math.Max(1, totals.Max());
        float bottom = _chart.Height - 23;
        float step = (_chart.Width - 32f) / 24;
        e.Graphics.DrawLine(axis, 15, bottom, _chart.Width - 15, bottom);
        float legendRight = _chart.Width - 15;
        for (int series = ChartSeries.Length - 1; series >= 0; series--)
        {
            var (name, color) = ChartSeries[series];
            using var brush = new SolidBrush(color);
            legendRight -= e.Graphics.MeasureString(name, Font).Width;
            e.Graphics.DrawString(name, Font, brush, legendRight, 8);
            legendRight -= 15;
        }
        for (int i = 0; i < totals.Length; i++)
        {
            float y = bottom;
            for (int series = 0; series < ChartSeries.Length; series++)
            {
                if (buckets[i, series] == 0) continue;
                float height = (bottom - 32) * buckets[i, series] / top;
                y -= height;
                using var brush = new SolidBrush(ChartSeries[series].Color);
                e.Graphics.FillRectangle(brush, 16 + i * step, y, step - 4, height);
            }
        }
        e.Graphics.DrawString("60 min ago", Font, muted, 15, bottom + 1);
        e.Graphics.DrawString("Now", Font, muted, _chart.Width - 49, bottom + 1);
    }

    private void Export()
    {
        using var dialog = new SaveFileDialog { Filter = "CSV file (*.csv)|*.csv", FileName = "uniwall-firewall.csv" };
        if (dialog.ShowDialog(this) != DialogResult.OK) return;
        static string Csv(string? value)
        {
            value ??= "";
            string trimmed = value.TrimStart();
            if (trimmed.Length > 0 && "=+-@".Contains(trimmed[0])) value = "'" + value;
            return "\"" + value.Replace("\"", "\"\"") + "\"";
        }
        try
        {
            using var writer = new StreamWriter(dialog.FileName, false, new System.Text.UTF8Encoding(true));
            writer.WriteLine("Time,Action,Traffic,Source IP,Source Port,Source Network,Destination IP,Destination Port,Destination Network,Protocol,Rule,Rule ID,Feed");
            foreach (var entry in _visible)
                writer.WriteLine(string.Join(',', new[] { entry.Time.ToString("O"), entry.Action, entry.Category, entry.SourceIp,
                    entry.SourcePort?.ToString(), entry.SourceNetwork, entry.DestinationIp, entry.DestinationPort?.ToString(),
                    entry.DestinationNetwork, entry.Protocol, entry.Rule, entry.RuleId, entry.Feed }.Select(Csv)));
        }
        catch (IOException ex) { MessageBox.Show(this, ex.Message, "Export failed"); }
        catch (UnauthorizedAccessException ex) { MessageBox.Show(this, ex.Message, "Export failed"); }
    }

    private void ConfigureFilter(ComboBox control, int width, string[] options)
    {
        control.Width = width;
        control.Margin = new Padding(0, 3, 10, 0);
        control.DropDownStyle = ComboBoxStyle.DropDownList;
        control.BackColor = PanelColor;
        control.ForeColor = Ink;
        control.FlatStyle = FlatStyle.Flat;
        control.Items.AddRange(options);
        control.SelectedIndex = 0;
        control.SelectedIndexChanged += (_, _) => RefreshView();
    }

    private static Panel Card(string title, Label value, Color accent)
    {
        var card = new Panel { Dock = DockStyle.Fill, BackColor = PanelColor, Margin = new Padding(0, 0, 8, 0) };
        var caption = MakeLabel(title, 10, Muted);
        caption.Location = new Point(13, 9);
        value.Font = new Font("Segoe UI", 23, FontStyle.Bold);
        value.AutoSize = true;
        value.ForeColor = accent;
        value.Location = new Point(11, 24);
        card.Controls.AddRange([caption, value]);
        return card;
    }

    private static Label MakeLabel(string text, int size, Color color, FontStyle style = FontStyle.Regular) =>
        new() { Text = text, AutoSize = true, Font = new Font("Segoe UI", size, style), ForeColor = color };

    private static Button MakeButton(string text)
    {
        var button = new Button();
        ConfigureButton(button, text);
        return button;
    }

    private static void ConfigureButton(Button button, string text)
    {
        button.Text = text;
        button.Size = new Size(99, 32);
        button.BackColor = PanelColor;
        button.ForeColor = Ink;
        button.FlatStyle = FlatStyle.Flat;
        button.FlatAppearance.BorderColor = Line;
        button.Cursor = Cursors.Hand;
    }
}
