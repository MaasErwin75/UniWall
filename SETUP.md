# Uniwall 1.0.2 for Windows

The x64 MSI installs the Uniwall desktop application, its .NET runtime, and Vector 0.64.0. Interactive setup identifies Vector. Open **Uniwall** from the Start menu. You can run the MSI over a previous Uniwall installation. Uniwall continues to use your saved profile.

## Silent installation

Run Windows Installer as administrator.

```powershell
msiexec.exe /i ".\Uniwall-1.0.2-x64.msi" /qn /norestart
```

Add any applicable deployment properties. This example uses documentation-only addresses and must be adapted before deployment.

```powershell
msiexec.exe /i ".\Uniwall-1.0.2-x64.msi" /qn /norestart UNIWALL_GATEWAY="https://192.0.2.1" UNIWALL_SITE="default" UNIWALL_LISTEN_IP="192.0.2.20" UNIWALL_LISTEN_PORT=5514 UNIWALL_SENDERS="192.0.2.1" UNIWALL_WAN_INTERFACES="eth1,eth2" 'UNIWALL_VLANS="198.51.100.0/24 Office;203.0.113.0/24 Guest"'
```

| Property | Value |
|---|---|
| `UNIWALL_GATEWAY` | Gateway HTTPS origin for UniFi Flows |
| `UNIWALL_SITE` | UniFi site identifier, defaults to `default` |
| `UNIWALL_SYSLOG_FILE` | Absolute local path to an existing Vector JSONL feed available to the signed-in user |
| `UNIWALL_LISTEN_IP` | Specific IPv4 address on the Windows computer for bundled Vector |
| `UNIWALL_LISTEN_PORT` | Vector UDP port, defaults to `5514` |
| `UNIWALL_SENDERS` | Comma-separated gateway sender IP addresses required with the listen IP |
| `UNIWALL_WAN_INTERFACES` | Comma-separated WAN interface names for classification |
| `UNIWALL_TLS_SHA256` | Verified 64-character gateway certificate fingerprint |
| `UNIWALL_VLANS` | Semicolon-separated entries with a CIDR, a space, and the VLAN name |

These machine defaults apply to Windows accounts without a saved Uniwall profile. The desktop and PowerShell editions use the same local profile at `%LOCALAPPDATA%\Uniwall\settings.json`. If you already configured Uniwall under that Windows account, the desktop app opens with those saved settings. Enter the API key in Settings for each account. Windows encrypts the saved key for that account.

## Configure feeds

- For the included Vector collector, set the Windows LAN IP, UDP port, and allowed gateway addresses in Settings. Set UniFi Network System Logging / SIEM to that address and port, enable raw logs for firewall rule events, and send a test event. Allow the chosen UDP port from the gateway on the Windows firewall if required by the local policy.
- For an existing collector, enter its Vector JSONL path in Settings. This feed takes priority over the included collector.
- For UniFi Flows, enter the gateway HTTPS URL and site. Create the key in **UniFi Network → Integrations → Create New API Key** and paste it into Settings. For a self-signed certificate, use **Get TLS fingerprint** and compare the full value with a trusted copy of the gateway certificate before accepting it. Settings then shows only the final five characters. Use **Test sources** and save.
- Set WAN interface names and VLAN CIDRs to label the source and destination columns and classify traffic. The settings dialog imports and exports VLAN, WAN interface, and feed JSON separately.

Uniwall displays firewall events supplied by the enabled feeds. UniFi rules need logging enabled for their syslog hits to appear. Bundled Vector runs while Uniwall is open. An existing collector can run independently.

Open **Help** or press **F1** for setup, troubleshooting, and credits. Before sharing a screenshot or log, remove API keys, IP addresses, network names, and other identifying details.
