# Uniwall

Uniwall is a free Windows x64 app for monitoring UniFi firewall events. View passed and blocked connections, filter WAN and inter-VLAN traffic, and export the records you need as CSV.

Concept by Erwin Maas, Emcom Consulting BV. Programming in coop with OpenAI Codex (ChatGPT). [Credits](CREDITS.md)

Select **Releases** on the repository page and download the Windows x64 MSI. It includes the required .NET runtime and the Vector syslog collector. Open Uniwall from the Start menu and follow the [setup guide](SETUP.md), or open **Help** in the app.

Uniwall reads events from a configured syslog source or UniFi Flows. It displays the firewall events that those feeds report. Logs and exports can contain IP addresses, network names, and other identifying details. Remove those details before attaching files to an issue.

## Build from source

On Windows, install the .NET 8 SDK and WiX 5 CLI. Run `.\Desktop\Build-Msi.ps1` from the repository root to build the x64 MSI. The build downloads and verifies Vector and emits the installer in `MSI-Install`.

The C# app, installer source, and icon are in [Desktop](Desktop). The PowerShell prototype and example JSON settings are in [PowerShell](PowerShell).

## License

Uniwall is available under the [MIT license](LICENSE). Vector and the other components retain their own licenses as described in [Credits](CREDITS.md). Uniwall is an independent project.
