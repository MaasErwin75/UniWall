namespace Uniwall;

internal static class DialogStyle
{
    private static bool HighContrast => SystemInformation.HighContrast;
    internal static Color Background => HighContrast ? SystemColors.Window : Color.FromArgb(23, 34, 52);
    internal static Color Surface => HighContrast ? SystemColors.Window : Color.FromArgb(16, 23, 36);
    internal static Color Text => HighContrast ? SystemColors.WindowText : Color.FromArgb(229, 238, 250);
    internal static Color MutedText => HighContrast ? SystemColors.WindowText : Color.FromArgb(177, 196, 218);
    internal static Color Border => HighContrast ? SystemColors.WindowText : Color.FromArgb(69, 92, 119);
    internal static Color Link => HighContrast ? SystemColors.HotTrack : Color.FromArgb(139, 188, 255);

    internal static Button Button(string text, bool primary = false)
    {
        var button = new Button
        {
            Text = text,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            MinimumSize = new Size(78, 34),
            Padding = new Padding(12, 4, 12, 4),
            Margin = new Padding(6, 4, 0, 0),
            FlatStyle = FlatStyle.Flat,
            UseVisualStyleBackColor = false,
            BackColor = HighContrast ? SystemColors.Control : primary ? Color.FromArgb(48, 83, 106) : Surface,
            ForeColor = HighContrast ? SystemColors.ControlText : Text
        };
        button.FlatAppearance.BorderColor = Border;
        if (!HighContrast)
        {
            button.FlatAppearance.MouseOverBackColor = Color.FromArgb(43, 61, 83);
            button.FlatAppearance.MouseDownBackColor = Color.FromArgb(54, 80, 105);
        }
        return button;
    }
}
