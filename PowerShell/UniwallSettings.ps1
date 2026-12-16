function New-UniwallSettings {
    [pscustomobject]@{
        SyslogFile = ''; GatewayUrl = ''; ApiKeyProtected = ''; ApiKeyFile = ''; CertificateSha256 = ''
        Site = 'default'; WanInterfaces = @(); Vlans = @()
    }
}

function Read-UniwallSettings {
    param([string] $Path)

    $settings = New-UniwallSettings
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $settings }
    $saved = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if ($saved -isnot [pscustomobject]) { throw 'The settings file must contain one JSON object.' }
    foreach ($property in $saved.PSObject.Properties) {
        Add-Member -InputObject $settings -NotePropertyName $property.Name -NotePropertyValue $property.Value -Force
    }
    $settings
}

function Save-UniwallSettings {
    param([string] $Path, $Settings)

    $target = [IO.Path]::GetFullPath($Path)
    $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target))
    $temporary = "$target.$([guid]::NewGuid().ToString('N')).tmp"
    try {
        [IO.File]::WriteAllText($temporary, (ConvertTo-Json -InputObject $Settings -Depth 20), [Text.UTF8Encoding]::new($false))
        if ([IO.File]::Exists($target)) { [IO.File]::Replace($temporary, $target, [System.Management.Automation.Language.NullString]::Value) }
        else { [IO.File]::Move($temporary, $target) }
    } finally { [IO.File]::Delete($temporary) }
}

function ConvertTo-UniwallVlans {
    param([string[]] $Lines)

    foreach ($raw in $Lines) {
        $line = $raw.Trim()
        if (-not $line) { continue }
        if ($line -notmatch '^(?<ip>[^/\s]+)/(?<prefix>[0-9]{1,3})\s+(?<name>\S.*)$') {
            throw "Use one CIDR and network name per line. Invalid line: $line"
        }
        $ip = $null
        $length = [int]$Matches.prefix
        if (-not [Net.IPAddress]::TryParse($Matches.ip, [ref]$ip) -or $length -gt $ip.GetAddressBytes().Length * 8) {
            throw "Invalid VLAN CIDR: $line"
        }
        [pscustomobject]@{ Cidr=('{0}/{1}' -f $ip, $length); Name=$Matches.name }
    }
}

function Read-UniwallParts {
    param([string[]] $Paths)

    $parts = @{}
    foreach ($path in $Paths) {
        $part = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
        if ($part -isnot [pscustomobject] -or $part.kind -notin @('vlans', 'wan-interfaces', 'feeds')) {
            throw "Unknown Uniwall settings part: $([IO.Path]::GetFileName($path))"
        }
        if ($parts.ContainsKey($part.kind)) { throw "Select only one $($part.kind) file at a time." }
        switch ($part.kind) {
            'vlans' {
                if ($part.vlans -isnot [array]) { throw 'The VLAN part must contain a vlans array.' }
                $parts.vlans = @(ConvertTo-UniwallVlans @($part.vlans | ForEach-Object { "$($_.cidr) $($_.name)" }))
            }
            'wan-interfaces' {
                if ($part.wanInterfaces -isnot [array] -or @($part.wanInterfaces | Where-Object { $_ -isnot [string] -or $_ -notmatch '^[\w.:\-]+$' }).Count) {
                    throw 'The WAN part must contain an array of interface names.'
                }
                $parts['wan-interfaces'] = $part.wanInterfaces
            }
            'feeds' {
                foreach ($name in @('syslogFile', 'gatewayUrl', 'site')) {
                    if ($part.$name -isnot [string]) { throw "The feeds part must contain a $name string." }
                }
                $parts.feeds = $part
            }
        }
    }
    $parts
}

function Write-UniwallParts {
    param([string] $Folder, [hashtable] $Fields)

    $parts = [ordered]@{
        'vlans.json' = [ordered]@{
            kind='vlans'
            vlans=@(ConvertTo-UniwallVlans $Fields.Vlans.Lines | ForEach-Object { @{ cidr=$_.Cidr; name=$_.Name } })
        }
        'wan-interfaces.json' = [ordered]@{
            kind='wan-interfaces'
            wanInterfaces=@($Fields.WanInterfaces.Text -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        }
        'feeds.json' = [ordered]@{
            kind='feeds'
            syslogFile=$Fields.SyslogFile.Text.Trim()
            gatewayUrl=$Fields.GatewayUrl.Text.Trim()
            site=$Fields.Site.Text.Trim()
        }
    }
    foreach ($name in $parts.Keys) { Save-UniwallSettings -Path (Join-Path $Folder $name) -Settings $parts[$name] }
}

function Get-UniwallGatewayUri {
    param([string] $Address)

    $uri = $null
    if (-not [uri]::TryCreate($Address.Trim(), [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -ne 'https' -or
        $uri.UserInfo -or $uri.Query -or $uri.Fragment -or $uri.AbsolutePath -ne '/') {
        throw 'Enter the gateway HTTPS address without a path or credentials, for example https://192.168.1.1.'
    }
    $uri
}

function Get-UniwallGatewayFingerprint {
    param([string] $Address)

    $uri = Get-UniwallGatewayUri $Address
    $endpoint = $uri.GetLeftPart([UriPartial]::Authority)
    # Inspect the public certificate without credentials. The operator confirms its identity before saving.
    $certificates = curl.exe -q --proto '=https' --noproxy '*' --insecure --silent --show-error --connect-timeout 4 --max-time 10 --output NUL --write-out '%{certs}' $endpoint
    if ($LASTEXITCODE -ne 0) { throw 'Unable to retrieve the gateway certificate. Check the HTTPS address and network connection.' }
    $match = [regex]::Match(($certificates -join [Environment]::NewLine), '-----BEGIN CERTIFICATE-----(?<data>[\s\S]+?)-----END CERTIFICATE-----')
    if (-not $match.Success) { throw 'The gateway certificate was not returned.' }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Convert]::FromBase64String($match.Groups['data'].Value)
        [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '')
    } finally { $sha.Dispose() }
}

function ConvertTo-UniwallSettings {
    param($Existing, [hashtable] $Fields)

    $new = New-UniwallSettings
    foreach ($property in $Existing.PSObject.Properties) {
        Add-Member -InputObject $new -NotePropertyName $property.Name -NotePropertyValue $property.Value -Force
    }
    $syslog = $Fields.SyslogFile.Text.Trim()
    $gateway = $Fields.GatewayUrl.Text.Trim()
    $key = $Fields.ApiKey.Text.Trim()
    $protectedKey = ''
    $site = $Fields.Site.Text.Trim()
    $fingerprint = $Fields.CertificateSha256.Text -replace '[:\s]', ''
    if (-not $syslog -and -not $gateway) { throw 'Choose a Vector JSONL file or configure a UniFi gateway.' }
    if ($syslog) { $syslog = [IO.Path]::GetFullPath($syslog) }
    if ($gateway -or $key) {
        $uri = Get-UniwallGatewayUri $gateway
        if ($site -notmatch '\A[A-Za-z0-9_-]+\z') { throw 'Enter the UniFi site ID, usually default.' }
        if ($fingerprint -and $fingerprint -notmatch '\A[A-Fa-f0-9]{64}\z') {
            throw 'Enter a 64-digit SHA-256 certificate fingerprint or leave the field blank for a trusted certificate.'
        }
        $gateway = $uri.GetLeftPart([UriPartial]::Authority)
        if (-not $key -and $gateway -eq ([string]$Existing.GatewayUrl).TrimEnd('/') -and $site -eq $Existing.Site) {
            $protectedKey = $Existing.ApiKeyProtected
            if (-not $protectedKey -and $Existing.ApiKeyFile) {
                try { $key = [IO.File]::ReadAllText($Existing.ApiKeyFile).Trim() }
                catch { throw 'The previous API key file is unavailable. Paste the key from the UniFi console.' }
            }
        }
        if ($key) {
            if ($key -notmatch '\A[A-Za-z0-9._~+/\-]+=*\z') { throw 'Paste only the Network API key from the UniFi console.' }
            $secret = ConvertTo-SecureString -String $key -AsPlainText -Force
            try { $protectedKey = ConvertFrom-SecureString -SecureString $secret }
            finally { $secret.Dispose() }
        }
        if (-not $protectedKey) { throw 'Paste the Network API key from the UniFi console.' }
    }
    $vlans = @(ConvertTo-UniwallVlans $Fields.Vlans.Lines)
    $new.SyslogFile = $syslog
    $new.GatewayUrl = $gateway
    $new.ApiKeyProtected = $protectedKey
    $new.ApiKeyFile = ''
    $new.Site = $site
    $new.CertificateSha256 = $fingerprint.ToUpperInvariant()
    $new.WanInterfaces = @($Fields.WanInterfaces.Text -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
    $new.Vlans = $vlans
    $new
}

function New-UniwallSettingsDialog {
    param($Existing, [string] $SettingsPath, [string] $FeedScript, [hashtable] $Theme)

    $settingsScript = Join-Path $PSScriptRoot 'UniwallSettings.ps1'
    . $FeedScript
    $dialog = New-Object Windows.Forms.Form
    $dialog.Text = 'Uniwall | Settings'
    $dialog.StartPosition = 'CenterParent'
    $dialog.Size = [Drawing.Size]::new(790, 745)
    $dialog.MinimumSize = [Drawing.Size]::new(680, 615)
    $dialog.BackColor = $Theme.Background
    $dialog.ForeColor = $Theme.Text
    $dialog.Font = [Drawing.Font]::new('Segoe UI', 10)
    $dialog.AutoScaleMode = 'Dpi'

    $layout = New-Object Windows.Forms.TableLayoutPanel
    $layout.Dock = 'Fill'
    $layout.ColumnCount = 1
    $layout.RowCount = 2
    $layout.Padding = [Windows.Forms.Padding]::new(20, 14, 20, 12)
    $null = $layout.RowStyles.Add([Windows.Forms.RowStyle]::new('Percent', 100))
    $null = $layout.RowStyles.Add([Windows.Forms.RowStyle]::new('Absolute', 49))
    $dialog.Controls.Add($layout)

    $body = New-Object Windows.Forms.TableLayoutPanel
    $body.Dock = 'Fill'
    $body.ColumnCount = 3
    $body.RowCount = 13
    $body.AutoScroll = $true
    $null = $body.ColumnStyles.Add([Windows.Forms.ColumnStyle]::new('Absolute', 169))
    $null = $body.ColumnStyles.Add([Windows.Forms.ColumnStyle]::new('Percent', 100))
    $null = $body.ColumnStyles.Add([Windows.Forms.ColumnStyle]::new('Absolute', 94))
    foreach ($height in @(30, 34, 39, 36, 36, 35, 44, 39, 25, 39, 142, 41, 32)) {
        $null = $body.RowStyles.Add([Windows.Forms.RowStyle]::new('Absolute', $height))
    }
    $layout.Controls.Add($body, 0, 0)

    $fields = @{}
    $formState = @{ Saved=$null; Tester=$null; Pending=$null; Operation=''; FetchAddress='' }
    $dialog.Tag = $formState

    function Add-Section([int] $Row, [string] $Text, [switch] $Heading) {
        $label = New-Object Windows.Forms.Label
        $label.Text = $Text
        $label.Dock = 'Fill'
        $label.ForeColor = if ($Heading) { $Theme.Mint } else { $Theme.Muted }
        if ($Heading) { $label.Font = [Drawing.Font]::new('Segoe UI', 13, [Drawing.FontStyle]::Bold) }
        $body.Controls.Add($label, 0, $Row)
        $body.SetColumnSpan($label, 3)
    }

    function Add-SettingField([int] $Row, [string] $Title, [string] $Key, [string] $Value, [string] $FileFilter, [switch] $Multiline) {
        $label = New-Object Windows.Forms.Label
        $label.Text = $Title
        $label.Dock = 'Top'
        $label.Margin = [Windows.Forms.Padding]::new(0, 6, 6, 0)
        $body.Controls.Add($label, 0, $Row)
        $input = New-Object Windows.Forms.TextBox
        $input.Name = $Key
        $input.Text = $Value
        $input.Dock = 'Top'
        $input.BackColor = $Theme.Surface
        $input.ForeColor = $Theme.Text
        $input.BorderStyle = 'FixedSingle'
        $input.Margin = [Windows.Forms.Padding]::new(0, 3, 10, 0)
        if ($Multiline) {
            $input.Multiline = $true
            $input.ScrollBars = 'Vertical'
            $input.Height = 126
        }
        $body.Controls.Add($input, 1, $Row)
        $fields[$Key] = $input
        if (-not $FileFilter) { $body.SetColumnSpan($input, 2); return }
        $browse = New-Object Windows.Forms.Button
        $browse.Text = 'Browse'
        $browse.Width = 87
        $browse.FlatStyle = 'Flat'
        $browse.BackColor = $Theme.Surface
        $browse.Tag = @{ Field=$input; Filter=$FileFilter; Owner=$dialog }
        $browse.Add_Click({
            param($sender, $eventArgs)
            $file = New-Object Windows.Forms.OpenFileDialog
            $file.Filter = $sender.Tag.Filter
            $file.CheckFileExists = $true
            try {
                if ($file.ShowDialog($sender.Tag.Owner) -eq 'OK') { $sender.Tag.Field.Text = $file.FileName }
            } finally { $file.Dispose() }
        })
        $body.Controls.Add($browse, 2, $Row)
    }

    Add-Section 0 'Data sources' -Heading
    Add-Section 1 'Use an existing Vector JSONL file, UniFi Flows, or both.'
    Add-SettingField 2 'Vector JSONL file' 'SyslogFile' $Existing.SyslogFile 'Vector JSONL (*.jsonl)|*.jsonl|All files (*.*)|*.*'
    Add-SettingField 3 'Gateway HTTPS URL' 'GatewayUrl' $Existing.GatewayUrl
    Add-SettingField 4 'UniFi site ID' 'Site' $Existing.Site
    Add-SettingField 5 'Network API key' 'ApiKey' ''
    $fields.ApiKey.UseSystemPasswordChar = $true
    $fields.ApiKey.AccessibleDescription = 'Paste a Network API key. Leave blank to use the saved key for this gateway.'
    $body.SetColumnSpan($fields.ApiKey, 1)
    $keyPreview = New-Object Windows.Forms.Label
    $keyPreview.Name = 'ApiKeyLastFive'
    $keyPreview.AccessibleName = 'Last five API key characters'
    $keyPreview.Margin = [Windows.Forms.Padding]::new(0, 6, 0, 0)
    $keyPreview.ForeColor = $Theme.Muted
    $body.Controls.Add($keyPreview, 2, 5)
    $savedSuffix = ''
    try {
        $savedKey = Get-UniwallApiKey -Settings $Existing
        if ($savedKey -and $savedKey.Length -gt 5) { $savedSuffix = $savedKey.Substring($savedKey.Length - 5) }
    } catch {
        # A profile with an unavailable key can still open so the operator can paste a replacement.
    } finally { $savedKey = $null }
    $keyPreview.Text = $savedSuffix
    Add-Section 6 ('In UniFi Network, open Integrations and click Create New API Key. Paste the key above.' +
        [Environment]::NewLine + 'Some versions place Integrations under Control Plane.')
    Add-SettingField 7 'TLS certificate SHA-256' 'CertificateSha256' $Existing.CertificateSha256
    $body.SetColumnSpan($fields.CertificateSha256, 1)
    $fetch = New-Object Windows.Forms.Button
    $fetch.Name = 'FetchCertificate'
    $fetch.Text = 'Fetch'
    $fetch.Width = 87
    $fetch.FlatStyle = 'Flat'
    $fetch.BackColor = $Theme.Surface
    $body.Controls.Add($fetch, 2, 7)
    Add-Section 8 'For a self-signed certificate, fetch its fingerprint and verify it before saving.'
    Add-SettingField 9 'WAN interfaces' 'WanInterfaces' ($Existing.WanInterfaces -join ', ')
    $vlanText = @($Existing.Vlans | ForEach-Object { "$($_.Cidr) $($_.Name)" }) -join [Environment]::NewLine
    Add-SettingField 10 'VLAN CIDRs and names' 'Vlans' $vlanText -Multiline
    Add-Section 11 'Enter one CIDR and name per line, for example 192.168.20.0/24 Guest. Separate WAN interface names with commas.'

    $resultLabel = New-Object Windows.Forms.Label
    $resultLabel.Name = 'SourceTestStatus'
    $resultLabel.Dock = 'Fill'
    $resultLabel.AutoEllipsis = $true
    $resultLabel.ForeColor = $Theme.Muted
    $body.Controls.Add($resultLabel, 0, 12)
    $body.SetColumnSpan($resultLabel, 3)

    $buttons = New-Object Windows.Forms.FlowLayoutPanel
    $buttons.Dock = 'Fill'
    $buttons.FlowDirection = 'RightToLeft'
    $buttons.WrapContents = $false
    $layout.Controls.Add($buttons, 0, 1)
    foreach ($definition in @(@('Save', 'Save settings'), @('Cancel', 'Cancel'), @('Test', 'Test sources'), @('Export', 'Export parts'), @('Import', 'Import JSON'))) {
        $button = New-Object Windows.Forms.Button
        $button.Name = $definition[0]
        $button.Text = $definition[1]
        $button.Size = [Drawing.Size]::new(119, 34)
        $button.FlatStyle = 'Flat'
        $button.BackColor = $Theme.Surface
        $buttons.Controls.Add($button)
    }
    $save = $buttons.Controls['Save']
    $cancel = $buttons.Controls['Cancel']
    $test = $buttons.Controls['Test']
    $cancel.DialogResult = 'Cancel'
    $dialog.AcceptButton = $save
    $dialog.CancelButton = $cancel
    $updateKeyPreview = {
        $value = $fields.ApiKey.Text.Trim()
        $keyPreview.Text = if ($value.Length -gt 5) {
            $value.Substring($value.Length - 5)
        } elseif (-not $value -and $fields.GatewayUrl.Text.Trim().TrimEnd('/') -eq ([string]$Existing.GatewayUrl).TrimEnd('/') -and
                  $fields.Site.Text.Trim() -eq $Existing.Site) {
            $savedSuffix
        } else { '' }
    }.GetNewClosure()
    $fields.ApiKey.Add_TextChanged($updateKeyPreview)
    foreach ($target in @($fields.GatewayUrl, $fields.Site)) {
        $target.Add_TextChanged({
            $fields.ApiKey.Clear()
            $fields.CertificateSha256.Clear()
            & $updateKeyPreview
        }.GetNewClosure())
    }

    $buttons.Controls['Import'].Add_Click({
        $file = New-Object Windows.Forms.OpenFileDialog
        $file.Filter = 'Uniwall settings parts (*.json)|*.json'
        $file.Multiselect = $true
        try {
            if ($file.ShowDialog($dialog) -ne 'OK') { return }
            $parts = Read-UniwallParts -Paths $file.FileNames
            if ($parts.ContainsKey('vlans')) { $fields.Vlans.Lines = @($parts.vlans | ForEach-Object { "$($_.Cidr) $($_.Name)" }) }
            if ($parts.ContainsKey('wan-interfaces')) { $fields.WanInterfaces.Text = $parts['wan-interfaces'] -join ', ' }
            if ($parts.ContainsKey('feeds')) {
                $fields.SyslogFile.Text = $parts.feeds.syslogFile
                $fields.GatewayUrl.Text = $parts.feeds.gatewayUrl
                $fields.Site.Text = $parts.feeds.site
            }
            $resultLabel.Text = 'Parts imported. Save settings to apply them.'
        } catch { $resultLabel.Text = $_.Exception.Message }
        finally { $file.Dispose() }
    }.GetNewClosure())

    $buttons.Controls['Export'].Add_Click({
        $folder = New-Object Windows.Forms.FolderBrowserDialog
        $folder.Description = 'Export the VLAN, WAN interface, and feed settings parts'
        try {
            if ($folder.ShowDialog($dialog) -ne 'OK') { return }
            $exists = @('vlans.json','wan-interfaces.json','feeds.json') | Where-Object {
                Test-Path -LiteralPath (Join-Path $folder.SelectedPath $_)
            }
            if ($exists -and [Windows.Forms.MessageBox]::Show($dialog, "Replace these files? $($exists -join ', ')",
                'Export settings parts', 'YesNo', 'Question') -ne 'Yes') { return }
            Write-UniwallParts -Folder $folder.SelectedPath -Fields $fields
            $resultLabel.Text = 'VLAN, WAN interface, and feed parts exported.'
        } catch { $resultLabel.Text = $_.Exception.Message }
        finally { $folder.Dispose() }
    }.GetNewClosure())

    $timer = New-Object Windows.Forms.Timer
    $timer.Interval = 250
    $save.Add_Click({
        try {
            $updated = ConvertTo-UniwallSettings -Existing $Existing -Fields $fields
            Save-UniwallSettings -Path $SettingsPath -Settings $updated
            $formState.Saved = $updated
            $dialog.DialogResult = 'OK'
        } catch { $resultLabel.Text = $_.Exception.Message }
    }.GetNewClosure())

    $test.Add_Click({
        try {
            $updated = ConvertTo-UniwallSettings -Existing $Existing -Fields $fields
            $test.Enabled = $false
            $fetch.Enabled = $false
            $formState.Operation = 'Test'
            $resultLabel.Text = 'Checking the selected sources...'
            $formState.Tester = [PowerShell]::Create()
            $null = $formState.Tester.AddScript({
                param($FeedScript, $Settings)
                . $FeedScript
                $messages = @()
                if ($Settings.SyslogFile) {
                    if (Test-Path -LiteralPath $Settings.SyslogFile -PathType Leaf) {
                        $stream = [IO.File]::Open($Settings.SyslogFile, 'Open', 'Read', ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
                        $stream.Dispose()
                        $messages += 'Vector file readable'
                    } else { $messages += 'Vector file does not exist yet' }
                }
                if ($Settings.GatewayUrl) {
                    $flows = Read-UniwallFlows -Settings $Settings -Since ([DateTimeOffset]::UtcNow.AddSeconds(-30))
                    $messages += "UniFi Flows connected ($($flows.Records.Count) recent records)"
                }
                $messages -join ' | '
            }).AddArgument($FeedScript).AddArgument($updated)
            $formState.Pending = $formState.Tester.BeginInvoke()
            $timer.Start()
        } catch {
            if ($formState.Tester) { $formState.Tester.Dispose() }
            $formState.Tester = $formState.Pending = $null
            $test.Enabled = $true
            $fetch.Enabled = $true
            $resultLabel.Text = $_.Exception.Message
        }
    }.GetNewClosure())

    $fetch.Add_Click({
        try {
            $address = $fields.GatewayUrl.Text.Trim()
            $null = Get-UniwallGatewayUri $address
            $fetch.Enabled = $false
            $test.Enabled = $false
            $formState.Operation = 'Fetch'
            $formState.FetchAddress = $address
            $resultLabel.Text = 'Reading the public gateway certificate...'
            $formState.Tester = [PowerShell]::Create()
            $null = $formState.Tester.AddScript({
                param($SettingsScript, $Address)
                $ErrorActionPreference = 'Stop'
                . $SettingsScript
                Get-UniwallGatewayFingerprint $Address
            }).AddArgument($settingsScript).AddArgument($address)
            $formState.Pending = $formState.Tester.BeginInvoke()
            $timer.Start()
        } catch {
            if ($formState.Tester) { $formState.Tester.Dispose() }
            $formState.Tester = $formState.Pending = $null
            $fetch.Enabled = $true
            $test.Enabled = $true
            $resultLabel.Text = $_.Exception.Message
        }
    }.GetNewClosure())
    $timer.Add_Tick({
        if (-not $formState.Pending.IsCompleted) { return }
        $timer.Stop()
        try {
            $messages = $formState.Tester.EndInvoke($formState.Pending)
            if ($formState.Tester.HadErrors) { throw $formState.Tester.Streams.Error[0].Exception }
            if ($formState.Operation -eq 'Fetch') {
                if ($fields.GatewayUrl.Text.Trim() -ne $formState.FetchAddress) {
                    $resultLabel.Text = 'The gateway address changed. Fetch the fingerprint again.'
                    return
                }
                $fingerprint = $messages -join ''
                if ($fingerprint -notmatch '\A[A-F0-9]{64}\z') { throw 'The gateway did not return a usable fingerprint.' }
                $prompt = "Gateway $($formState.FetchAddress)$([Environment]::NewLine)$([Environment]::NewLine)$fingerprint$([Environment]::NewLine)$([Environment]::NewLine)Have you verified this SHA-256 fingerprint with a trusted source?"
                if ([Windows.Forms.MessageBox]::Show($dialog, $prompt, 'Confirm gateway certificate', 'YesNo', 'Question', 'Button2') -eq 'Yes') {
                    $fields.CertificateSha256.Text = $fingerprint
                    $resultLabel.Text = 'Fingerprint ready. Test sources or save settings.'
                } else { $resultLabel.Text = 'The existing fingerprint was kept.' }
            } else {
                $resultLabel.Text = $messages -join ' | '
            }
        } catch { $resultLabel.Text = $_.Exception.Message }
        finally {
            $formState.Tester.Dispose()
            $formState.Tester = $formState.Pending = $null
            $test.Enabled = $true
            $fetch.Enabled = $true
        }
    }.GetNewClosure())
    $dialog.Add_FormClosed({
        $timer.Stop()
        $timer.Dispose()
        if ($formState.Tester) { $formState.Tester.Dispose() }
    }.GetNewClosure())
    $dialog
}
