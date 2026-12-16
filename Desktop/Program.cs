namespace Uniwall;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        ApplicationConfiguration.Initialize();
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.ThrowException);
        bool smoke = args.Contains("--smoke", StringComparer.Ordinal);
        try
        {
            var settings = MonitorSettings.Load();
            using var window = new MonitorForm(settings, smoke);
            if (smoke)
            {
                var timer = new System.Windows.Forms.Timer { Interval = 2400 };
                timer.Tick += (_, _) => { timer.Dispose(); window.Close(); };
                window.Shown += (_, _) => timer.Start();
            }
            Application.Run(window);
            return 0;
        }
        catch (Exception ex)
        {
            if (!smoke) MessageBox.Show(ex.Message, "Uniwall", MessageBoxButtons.OK, MessageBoxIcon.Error);
            else File.WriteAllText(Path.Combine(Path.GetTempPath(), "uniwall-smoke-error.txt"), ex.ToString());
            return 1;
        }
    }
}
