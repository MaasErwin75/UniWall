using System.Diagnostics;

namespace Uniwall;

internal sealed class HelpForm : Form
{
    internal HelpForm(Icon? icon)
    {
        Text = "Uniwall | Help and credits";
        Icon = icon;
        StartPosition = FormStartPosition.CenterParent;
        Size = new Size(720, 600);
        MinimumSize = new Size(520, 390);
        Font = new Font("Segoe UI", 10);
        AutoScaleMode = AutoScaleMode.Font;
        BackColor = DialogStyle.Background;
        ForeColor = DialogStyle.Text;

        var tabs = new TabControl
        {
            Dock = DockStyle.Fill, DrawMode = TabDrawMode.OwnerDrawFixed,
            Padding = new Point(14, 8), Margin = Padding.Empty
        };
        tabs.DrawItem += (_, args) =>
        {
            bool selected = (args.State & DrawItemState.Selected) != 0;
            using var background = new SolidBrush(selected ? DialogStyle.Surface : DialogStyle.Background);
            args.Graphics.FillRectangle(background, args.Bounds);
            TextRenderer.DrawText(args.Graphics, tabs.TabPages[args.Index].Text, tabs.Font, args.Bounds,
                selected ? DialogStyle.Text : DialogStyle.MutedText,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine);
            if (selected)
            {
                using var accent = new Pen(DialogStyle.Link, 2);
                args.Graphics.DrawLine(accent, args.Bounds.Left + 2, args.Bounds.Bottom - 2, args.Bounds.Right - 2, args.Bounds.Bottom - 2);
            }
            if ((args.State & DrawItemState.Focus) != 0) args.DrawFocusRectangle();
        };
        tabs.TabPages.Add(Page("Getting started", """
            Open Settings and choose a feed.

            Bundled Vector
            Enter this computer's LAN IPv4 address, a UDP port, and the UniFi gateway's sender IP. In UniFi Network, set System Logging / SIEM to that address and port, enable raw logs, and send a test event. Vector runs while Uniwall is open.

            Existing collector
            Enter the path to its Vector JSONL file. Uniwall reads that file as new entries arrive.

            UniFi Flows
            Enter the gateway HTTPS address and site. Create a Network API key in UniFi Network under Integrations, paste it into Settings, and select Test sources. For a self-signed certificate, select Get TLS fingerprint and compare the full value with a trusted copy before accepting it. Settings then shows only the final five characters.

            Configure VLAN CIDRs and names to label endpoints and spot traffic crossing VLANs. Set WAN interface names to help classify syslog events.
            """));
        tabs.TabPages.Add(Page("Troubleshooting", """
            No syslog entries
            Check the listener address, UDP port, allowed sender, and Windows firewall. Enable logging on the relevant UniFi rules. A SIEM test event can verify delivery, but the dashboard only lists firewall records.

            No passed traffic
            Select All traffic or Passed and check which feed is enabled. UniFi must report the passes for Uniwall to display them. UniFi Flow Logging can report passed traffic.

            Duplicate records
            A connection can appear in both Syslog and Flows. Select one feed when comparing counts or exporting records.

            Reporting a problem
            Include the Uniwall version, Windows version, feed, and steps to reproduce it. Remove API keys, public IPs, internal hostnames, and other identifying details before sharing logs, exports, or screenshots.
            """));
        var credits = Page("Credits", $"""
            Uniwall {typeof(HelpForm).Assembly.GetName().Version!.ToString(3)}
            Concept by Erwin Maas, Emcom Consulting BV. Programming in coop with OpenAI Codex (ChatGPT).
            Uniwall is available under the MIT license. See Uniwall-LICENSE.txt in the installed Notices folder.

            Vector
            The bundled syslog collector is developed by the Vector project and its contributors. Its license and source link are in the installed Vector folder.

            .NET and Windows Forms
            The application uses Microsoft's .NET runtime and Windows Forms. Redistribution notices are in the installed Notices folder.

            WiX Toolset
            The Windows installer is built with WiX Toolset and its standard UI extension.

            Uniwall is an independent project. UniFi and Ubiquiti are trademarks of their respective owner.
            """);
        var company = new LinkLabel
        {
            Text = "Visit Emcom Consulting BV",
            Dock = DockStyle.Bottom,
            Height = Font.Height + 12,
            Padding = new Padding(16, 0, 0, 0),
            LinkColor = DialogStyle.Link, ActiveLinkColor = DialogStyle.Text, VisitedLinkColor = DialogStyle.Link,
            TextAlign = ContentAlignment.MiddleLeft
        };
        company.LinkClicked += (_, _) => Launch("https://www.emcom.be");
        credits.Controls.Add(company);
        tabs.TabPages.Add(credits);
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2, Padding = new Padding(12) };
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.Controls.Add(tabs, 0, 0);

        var buttons = new FlowLayoutPanel
        {
            AutoSize = true, Dock = DockStyle.Fill, FlowDirection = FlowDirection.RightToLeft,
            Margin = Padding.Empty, Padding = new Padding(0, 8, 0, 0)
        };
        var close = DialogStyle.Button("Close", primary: true);
        close.DialogResult = DialogResult.Cancel;
        buttons.Controls.Add(close);
        var guidePath = Path.Combine(AppContext.BaseDirectory, "README.md");
        if (File.Exists(guidePath))
        {
            var guide = DialogStyle.Button("Deployment guide");
            guide.Click += (_, _) => Launch("notepad.exe", guidePath);
            buttons.Controls.Add(guide);
        }
        layout.Controls.Add(buttons, 0, 1);
        Controls.Add(layout);
        CancelButton = close;
    }

    private void Launch(string target, string? argument = null)
    {
        var process = new ProcessStartInfo(target) { UseShellExecute = argument is null };
        if (argument is not null) process.ArgumentList.Add(argument);
        try { Process.Start(process)?.Dispose(); }
        catch (System.ComponentModel.Win32Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Uniwall Help", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private static TabPage Page(string title, string text)
    {
        var page = new TabPage(title) { BackColor = DialogStyle.Surface, ForeColor = DialogStyle.Text };
        var body = new Panel { Dock = DockStyle.Fill, Padding = new Padding(16, 14, 14, 14) };
        body.Controls.Add(new RichTextBox
        {
            Dock = DockStyle.Fill, ReadOnly = true, ScrollBars = RichTextBoxScrollBars.Vertical,
            BorderStyle = BorderStyle.None, BackColor = DialogStyle.Surface,
            ForeColor = DialogStyle.Text, DetectUrls = false,
            AccessibleName = title, Text = text
        });
        page.Controls.Add(body);
        return page;
    }
}
