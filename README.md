# Uniwall

Uniwall is a free Windows x64 app for monitoring UniFi firewall events. View passed and blocked connections, filter WAN and inter-VLAN traffic, and export the records you need as CSV.

## Download

**[Download Uniwall 1.0.2 for Windows x64 (.msi)](https://github.com/MaasErwin75/UniWall/releases/download/v1.0.2/Uniwall-1.0.2-x64.msi)** · [Latest release](https://github.com/MaasErwin75/UniWall/releases/latest) · [All releases](https://github.com/MaasErwin75/UniWall/releases)

The MSI includes the .NET runtime and Vector syslog collector. Open Uniwall from the Start menu and follow the [setup guide](SETUP.md), or open **Help** in the app.

## Screenshots

The screenshots use fictional firewall events, network names, and IP addresses.

![Uniwall dashboard showing passed and blocked events and a chart of WAN, inter-VLAN, and gateway traffic](docs/screenshots/dashboard.png)

<details>
<summary>Settings and in-app Help</summary>

![Uniwall Settings showing collector options, API key and TLS fields, and example VLANs](docs/screenshots/settings.png)

![Uniwall Help showing the built-in guide for configuring syslog and UniFi Flows](docs/screenshots/help.png)

</details>

## Silent installation

Open PowerShell as administrator and run this from the folder containing the downloaded MSI.

```powershell
msiexec.exe /i ".\Uniwall-1.0.2-x64.msi" /qn /norestart
```

For a silent install that preconfigures the bundled syslog collector, replace the example IP addresses with the Windows collector address and the UniFi gateway address.

```powershell
msiexec.exe /i ".\Uniwall-1.0.2-x64.msi" /qn /norestart UNIWALL_LISTEN_IP=192.0.2.20 UNIWALL_LISTEN_PORT=5514 UNIWALL_SENDERS=192.0.2.1
```

The [setup guide](SETUP.md) lists all deployment properties, including UniFi Flows, VLAN names, and WAN interfaces.

Uniwall reads events from a configured syslog source or UniFi Flows. It displays the firewall events that those feeds report. Logs and exports can contain IP addresses, network names, and other identifying details. Remove those details before attaching files to an issue.

## Build from source

On Windows, install the .NET 8 SDK and WiX 5 CLI. Run `.\Desktop\Build-Msi.ps1` from the repository root to build the x64 MSI. The build downloads and verifies Vector and emits the installer in `MSI-Install`.

The C# app, installer source, and icon are in [Desktop](Desktop). The PowerShell prototype and example JSON settings are in [PowerShell](PowerShell).

## License

Concept by Erwin Maas, Emcom Consulting BV. Programming in coop with OpenAI Codex (ChatGPT).

Uniwall is available under the [MIT license](LICENSE). Vector and the other components retain their own licenses as described in [Credits](CREDITS.md). Uniwall is an independent project.
