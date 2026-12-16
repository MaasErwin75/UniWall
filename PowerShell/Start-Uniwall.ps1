#requires -Version 5.1
[CmdletBinding()]
param(
    [string] $LogPath,
    [string] $SettingsPath = (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Uniwall/settings.json'),
    [switch] $SmokeTest
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms, System.Drawing, System.Data
$feedScript = Join-Path $PSScriptRoot 'UniwallFeeds.ps1'
. $feedScript
. (Join-Path $PSScriptRoot 'UniwallSettings.ps1')
[Windows.Forms.Application]::EnableVisualStyles()
[Windows.Forms.Application]::SetUnhandledExceptionMode([Windows.Forms.UnhandledExceptionMode]::ThrowException)

$profileExists = Test-Path -LiteralPath $SettingsPath -PathType Leaf
$profileError = ''
try {
    $settings = Read-UniwallSettings -Path $SettingsPath
} catch {
    $settings = New-UniwallSettings
    $profileError = $_.Exception.Message
}
$logOverride = if ($LogPath) { [IO.Path]::GetFullPath($LogPath) } else { '' }
if ($settings.Vlans) { $settings.Vlans = @($settings.Vlans | Sort-Object { [int](($_.Cidr -split '/')[-1]) } -Descending) }

$theme = @{
    Background=[Drawing.Color]::FromArgb(16, 23, 36); Surface=[Drawing.Color]::FromArgb(24, 35, 54)
    Text=[Drawing.Color]::FromArgb(229, 238, 250); Muted=[Drawing.Color]::FromArgb(154, 174, 198)
    Border=[Drawing.Color]::FromArgb(44, 64, 87); Mint=[Drawing.Color]::FromArgb(90, 225, 184)
    Blue=[Drawing.Color]::FromArgb(114, 166, 255); Red=[Drawing.Color]::FromArgb(255, 108, 120)
    Lavender=[Drawing.Color]::FromArgb(188, 156, 255)
    NetworkTag=[Drawing.Color]::FromArgb(36, 57, 78); NetworkText=[Drawing.Color]::FromArgb(189, 215, 241)
    InternetTag=[Drawing.Color]::FromArgb(48, 47, 74)
}
$state = @{
    Events=[Collections.Generic.List[object]]::new(); Seen=@{}; Reader=@{ Offset=0 }
    FlowStart=[DateTimeOffset]::UtcNow.AddHours(-1); NextFlows=[DateTimeOffset]::MinValue
    Worker=$null; Pending=$null; SyslogStatus='Waiting for Vector log'; FlowStatus='Flows off'
    Paused=$false; Visible=@(); Displayed=@(); Dirty=$true; SmokeCounts=@{}
    EmptyViewText='No firewall records match the current view.'
    Settings=$settings; LogPath=$(if ($logOverride) { $logOverride } else { $settings.SyslogFile })
}
if ($settings.GatewayUrl -and ($settings.ApiKeyProtected -or $settings.ApiKeyFile)) { $state.FlowStatus = 'Waiting for Flows' }
if (-not $state.LogPath) { $state.SyslogStatus = 'Syslog off' }

function New-DashboardLabel([string] $Text, [int] $Size, [Drawing.Color] $Color, [switch] $Bold) {
    $label = New-Object Windows.Forms.Label
    $label.Text = $Text
    $label.AutoSize = $true
    $label.ForeColor = $Color
    $style = if ($Bold) { [Drawing.FontStyle]::Bold } else { [Drawing.FontStyle]::Regular }
    $label.Font = [Drawing.Font]::new('Segoe UI', $Size, $style)
    $label
}

function New-DashboardButton([string] $Text) {
    $button = New-Object Windows.Forms.Button
    $button.Text = $Text
    $button.Size = [Drawing.Size]::new(109, 34)
    $button.FlatStyle = 'Flat'
    $button.FlatAppearance.BorderColor = $theme.Border
    $button.BackColor = $theme.Surface
    $button.ForeColor = $theme.Text
    $button.Cursor = [Windows.Forms.Cursors]::Hand
    $button
}

function New-DashboardFilter([string[]] $Options, [int] $Width) {
    $control = New-Object Windows.Forms.ComboBox
    $control.Width = $Width
    $control.DropDownStyle = 'DropDownList'
    $control.FlatStyle = 'Flat'
    $control.BackColor = $theme.Surface
    $control.ForeColor = $theme.Text
    $control.Margin = [Windows.Forms.Padding]::new(0, 5, 12, 0)
    $control.Items.AddRange($Options)
    $control.SelectedIndex = 0
    $control
}

$window = New-Object Windows.Forms.Form
$window.Text = 'Uniwall | PowerShell firewall monitor'
$window.StartPosition = 'CenterScreen'
$window.Size = [Drawing.Size]::new(1320, 800)
$window.MinimumSize = [Drawing.Size]::new(960, 620)
$window.BackColor = $theme.Background
$window.ForeColor = $theme.Text
$window.Font = [Drawing.Font]::new('Segoe UI', 10)
$window.AutoScaleMode = 'Dpi'
$layout = New-Object Windows.Forms.TableLayoutPanel
$layout.Dock = 'Fill'
$layout.ColumnCount = 1
$layout.RowCount = 7
$layout.Padding = [Windows.Forms.Padding]::new(22, 14, 22, 14)
foreach ($height in @(83, 78, 111, 51)) { $null = $layout.RowStyles.Add([Windows.Forms.RowStyle]::new('Absolute', $height)) }
$null = $layout.RowStyles.Add([Windows.Forms.RowStyle]::new('Percent', 100))
foreach ($height in @(68, 29)) { $null = $layout.RowStyles.Add([Windows.Forms.RowStyle]::new('Absolute', $height)) }
$window.Controls.Add($layout)

$header = New-Object Windows.Forms.Panel
$header.Dock = 'Fill'
$title = New-DashboardLabel 'Uniwall' 27 $theme.Text -Bold
$caption = New-DashboardLabel 'UniFi firewall monitor' 10 $theme.Muted
$title.Margin = [Windows.Forms.Padding]::Empty
$caption.Margin = [Windows.Forms.Padding]::new(3, 0, 0, 0)
$branding = New-Object Windows.Forms.FlowLayoutPanel
$branding.Dock = 'Left'
$branding.Width = 340
$branding.FlowDirection = 'TopDown'
$branding.WrapContents = $false
$branding.Controls.AddRange(@($title, $caption))
$buttons = New-Object Windows.Forms.FlowLayoutPanel
$buttons.Dock = 'Right'
$buttons.Width = 348
$buttons.WrapContents = $false
$buttons.FlowDirection = 'RightToLeft'
$buttons.Padding = [Windows.Forms.Padding]::new(0, 10, 0, 0)
$settingsButton = New-DashboardButton 'Settings'
$exportButton = New-DashboardButton 'Export CSV'
$pauseButton = New-DashboardButton 'Pause'
$buttons.Controls.AddRange(@($settingsButton, $exportButton, $pauseButton))
$header.Controls.AddRange(@($branding, $buttons))
$layout.Controls.Add($header, 0, 0)

function Resize-UniwallHeader {
    $titleHeight = $title.GetPreferredSize([Drawing.Size]::Empty).Height + $title.Margin.Vertical
    $captionHeight = $caption.GetPreferredSize([Drawing.Size]::Empty).Height + $caption.Margin.Vertical
    $needed = $titleHeight + $captionHeight + $branding.Padding.Vertical + $header.Margin.Vertical + 10
    $layout.RowStyles[0].Height = [Math]::Max(83, $needed)
    $layout.PerformLayout()
}
$window.Add_DpiChanged({ Resize-UniwallHeader })

$cards = New-Object Windows.Forms.TableLayoutPanel
$cards.Dock = 'Fill'
$cards.ColumnCount = 4
$cards.RowCount = 1
$cards.Margin = [Windows.Forms.Padding]::Empty
$metrics = @{}
$cardLabels = @('WAN inbound', 'LAN to Internet', 'Inter-VLAN', 'Gateway and other')
$cardColors = @($theme.Mint, $theme.Lavender, $theme.Blue, $theme.Text)
for ($column = 0; $column -lt $cardLabels.Count; $column++) {
    $null = $cards.ColumnStyles.Add([Windows.Forms.ColumnStyle]::new('Percent', [single](100 / $cardLabels.Count)))
    $card = New-Object Windows.Forms.Panel
    $card.BackColor = $theme.Surface
    $card.Dock = 'Fill'
    $card.Margin = [Windows.Forms.Padding]::new(0, 0, $(if($column -eq $cardLabels.Count - 1){0}else{10}), 8)
    $heading = New-DashboardLabel $cardLabels[$column] 10 $theme.Muted
    $heading.Location = [Drawing.Point]::new(12, 7)
    $metric = New-DashboardLabel '0' 23 $cardColors[$column] -Bold
    $metric.Location = [Drawing.Point]::new(10, 23)
    $metrics[$cardLabels[$column]] = $metric
    $card.Controls.AddRange(@($heading, $metric))
    $cards.Controls.Add($card, $column, 0)
}
$layout.Controls.Add($cards, 0, 1)

$chart = New-Object Windows.Forms.Panel
$chart.BackColor = $theme.Surface
$chart.Dock = 'Fill'
$chart.Margin = [Windows.Forms.Padding]::new(0, 0, 0, 8)
$chart.Add_Resize({ $chart.Invalidate() })
$chart.Add_Paint({
    param($source, $paint)
    $labels = [Drawing.SolidBrush]::new($theme.Muted)
    $wanBrush = [Drawing.SolidBrush]::new($theme.Mint)
    $outboundBrush = [Drawing.SolidBrush]::new($theme.Lavender)
    $vlanBrush = [Drawing.SolidBrush]::new($theme.Blue)
    $axis = [Drawing.Pen]::new($theme.Border)
    try {
        $graphics = $paint.Graphics
        $graphics.DrawString("$($outcome.Text) | last 60 minutes", $window.Font, $labels, 12, 7)
        $graphics.DrawString('WAN inbound', $window.Font, $wanBrush, ($chart.Width - 335), 7)
        $graphics.DrawString('LAN to Internet', $window.Font, $outboundBrush, ($chart.Width - 221), 7)
        $graphics.DrawString('Inter-VLAN', $window.Font, $vlanBrush, ($chart.Width - 105), 7)
        $wan = New-Object int[] 24
        $outbound = New-Object int[] 24
        $vlan = New-Object int[] 24
        $now = [DateTimeOffset]::UtcNow
        $maximum = 1
        foreach ($entry in $state.Visible) {
            $bucket = 23 - [int][Math]::Floor(($now - $entry.Time).TotalMinutes / 2.5)
            if ($bucket -lt 0 -or $bucket -gt 23) { continue }
            if ($entry.Category -eq 'WAN inbound') { $wan[$bucket]++ }
            if ($entry.Category -eq 'LAN to Internet') { $outbound[$bucket]++ }
            if ($entry.Category -eq 'Inter-VLAN') { $vlan[$bucket]++ }
            $maximum = [Math]::Max($maximum, $wan[$bucket] + $outbound[$bucket] + $vlan[$bucket])
        }
        $bottom = $chart.Height - 21
        $step = ($chart.Width - 24) / 24.0
        $graphics.DrawLine($axis, 12, $bottom, ($chart.Width - 12), $bottom)
        for ($i = 0; $i -lt 24; $i++) {
            $x = 12 + $i * $step
            $h1 = [single](($bottom - 26) * $wan[$i] / $maximum)
            $h2 = [single](($bottom - 26) * $outbound[$i] / $maximum)
            $h3 = [single](($bottom - 26) * $vlan[$i] / $maximum)
            if ($h1 -gt 0) { $graphics.FillRectangle($wanBrush, [single]$x, [single]($bottom - $h1), [single]($step - 4), $h1) }
            if ($h2 -gt 0) { $graphics.FillRectangle($outboundBrush, [single]$x, [single]($bottom - $h1 - $h2), [single]($step - 4), $h2) }
            if ($h3 -gt 0) { $graphics.FillRectangle($vlanBrush, [single]$x, [single]($bottom - $h1 - $h2 - $h3), [single]($step - 4), $h3) }
        }
        $graphics.DrawString('60 min ago', $window.Font, $labels, 12, ($bottom + 1))
        $graphics.DrawString('Now', $window.Font, $labels, ($chart.Width - 44), ($bottom + 1))
    } finally { foreach ($resource in @($labels, $wanBrush, $outboundBrush, $vlanBrush, $axis)) { $resource.Dispose() } }
})
$layout.Controls.Add($chart, 0, 2)

$filters = New-Object Windows.Forms.FlowLayoutPanel
$filters.WrapContents = $false
$filters.Dock = 'Fill'
$direction = New-DashboardFilter @('All directions','WAN inbound','LAN to Internet','Inter-VLAN','Gateway','Other') 150
$outcome = New-DashboardFilter @('All traffic','Blocked','Passed') 120
$feed = New-DashboardFilter @('Both feeds','Syslog','Flows') 118
$period = New-DashboardFilter @('Last 24 hours','Last hour','Last 15 min','All loaded') 130
$period.SelectedItem = 'All loaded'
$search = New-Object Windows.Forms.TextBox
$search.Width = 225
$search.BackColor = $theme.Surface
$search.ForeColor = $theme.Text
$search.BorderStyle = 'FixedSingle'
$search.Margin = [Windows.Forms.Padding]::new(0, 6, 8, 0)
$hint = New-DashboardLabel 'IP, port or rule' 9 $theme.Muted
$hint.Margin = [Windows.Forms.Padding]::new(0, 7, 0, 0)
$filters.Controls.AddRange(@($outcome, $direction, $feed, $period, $search, $hint))
$layout.Controls.Add($filters, 0, 3)

$grid = New-Object Windows.Forms.DataGridView
$grid.Dock = 'Fill'
$grid.Margin = [Windows.Forms.Padding]::Empty
$grid.BackgroundColor = $theme.Surface
$grid.GridColor = $theme.Border
$grid.BorderStyle = 'None'
$grid.CellBorderStyle = 'SingleHorizontal'
$grid.SelectionMode = 'FullRowSelect'
$grid.MultiSelect = $false
$grid.AllowUserToAddRows = $false
$grid.AllowUserToDeleteRows = $false
$grid.ReadOnly = $true
$grid.RowHeadersVisible = $false
$grid.EnableHeadersVisualStyles = $false
$grid.ColumnHeadersDefaultCellStyle.BackColor = $theme.Surface
$grid.ColumnHeadersDefaultCellStyle.ForeColor = $theme.Muted
$grid.DefaultCellStyle.BackColor = $theme.Background
$grid.DefaultCellStyle.ForeColor = $theme.Text
$grid.DefaultCellStyle.SelectionBackColor = [Drawing.Color]::FromArgb(39, 67, 91)
$grid.DefaultCellStyle.SelectionForeColor = $theme.Text
$grid.DefaultCellStyle.Padding = [Windows.Forms.Padding]::new(5, 0, 2, 0)
$grid.AlternatingRowsDefaultCellStyle.BackColor = $theme.Surface
$grid.RowTemplate.Height = 30
$grid.VirtualMode = $true
$columns = @('Action','Time','Traffic','Source','Destination','Protocol','Dst port','Firewall rule','Feed')
$widths = @(87,75,100,209,209,68,72,170,61)
for ($i = 0; $i -lt $columns.Count; $i++) {
    $null = $grid.Columns.Add("Column$i", $columns[$i])
    $grid.Columns[$i].Width = $widths[$i]
    $grid.Columns[$i].SortMode = 'NotSortable'
}
$grid.Columns[0].DefaultCellStyle.Padding = [Windows.Forms.Padding]::new(22, 0, 2, 0)
$grid.Columns[3].MinimumWidth = 140
$grid.Columns[4].MinimumWidth = 140
$grid.Columns[6].ToolTipText = 'Destination port reached or targeted by the connection'
$grid.Columns[7].AutoSizeMode = 'Fill'
$layout.Controls.Add($grid, 0, 4)

$detail = New-Object Windows.Forms.Label
$detail.Dock = 'Fill'
$detail.BackColor = $theme.Surface
$detail.ForeColor = $theme.Text
$detail.Padding = [Windows.Forms.Padding]::new(12, 8, 8, 0)
$detail.Margin = [Windows.Forms.Padding]::new(0, 7, 0, 0)
$detail.AutoEllipsis = $true
$detail.Text = 'Waiting for firewall records.'
$layout.Controls.Add($detail, 0, 5)
$status = New-Object Windows.Forms.Label
$status.Dock = 'Fill'
$status.ForeColor = $theme.Muted
$status.AutoEllipsis = $true
$status.TextAlign = 'MiddleLeft'
$layout.Controls.Add($status, 0, 6)

function Format-UniwallEndpoint([string] $Address, [string] $Port) {
    if (-not $Port) { return $Address }
    if ($Address.Contains(':')) { return "[$Address]:$Port" }
    '{0}:{1}' -f $Address, $Port
}

function Get-UniwallEndpointCell($Entry, [int] $Column) {
    if ($Column -eq 3) {
        return @{ Endpoint=(Format-UniwallEndpoint $Entry.SourceIP $Entry.SourcePort); Tag=$Entry.SourceNetwork }
    }
    @{ Endpoint=(Format-UniwallEndpoint $Entry.DestinationIP $Entry.DestinationPort); Tag=$Entry.DestinationNetwork }
}

$endpointTextFlags = [Windows.Forms.TextFormatFlags]::SingleLine -bor [Windows.Forms.TextFormatFlags]::VerticalCenter -bor
    [Windows.Forms.TextFormatFlags]::NoPadding -bor [Windows.Forms.TextFormatFlags]::EndEllipsis -bor [Windows.Forms.TextFormatFlags]::NoPrefix
$endpointTagWidthLimit = [Drawing.Size]::new(32767, 25)

$grid.Add_CellValueNeeded({
    param($source, $cell)
    if ($cell.RowIndex -lt 0 -or $cell.RowIndex -ge $state.Displayed.Count) { return }
    $entry = $state.Displayed[$cell.RowIndex]
    $cell.Value = switch ($cell.ColumnIndex) {
        0 { $entry.Action }
        1 { $entry.Time.ToLocalTime().ToString('HH:mm:ss') }
        2 { $entry.Category }
        { $_ -in 3, 4 } {
            $endpoint = Get-UniwallEndpointCell $entry $cell.ColumnIndex
            if ($endpoint.Tag) { '{0} [{1}]' -f $endpoint.Endpoint, $endpoint.Tag }
            else { $endpoint.Endpoint }
        }
        5 { $entry.Protocol }
        6 { if ($entry.DestinationPort) { $entry.DestinationPort } else { '-' } }
        7 { $entry.Rule }
        8 { $entry.Feed }
    }
})
$grid.Add_CellPainting({
    param($source, $cell)
    if ($cell.RowIndex -lt 0 -or $cell.RowIndex -ge $state.Displayed.Count) { return }
    if ($cell.ColumnIndex -in 3, 4) {
        $entry = Get-UniwallEndpointCell $state.Displayed[$cell.RowIndex] $cell.ColumnIndex
        if (-not $entry.Tag) { return }
        $bounds = $cell.CellBounds
        $font = $cell.CellStyle.Font
        $width = $bounds.Width - 12
        if ($width -lt 58) { return }
        $measuredEndpoint = [Windows.Forms.TextRenderer]::MeasureText($cell.Graphics, $entry.Endpoint, $font, $endpointTagWidthLimit, $endpointTextFlags).Width
        $measuredTag = [Windows.Forms.TextRenderer]::MeasureText($cell.Graphics, $entry.Tag, $font, $endpointTagWidthLimit, $endpointTextFlags).Width
        $tagWidth = [int][Math]::Min($measuredTag + 14, [Math]::Floor($width * 0.46))
        $endpointWidth = [Math]::Min($measuredEndpoint + 1, $width - $tagWidth - 6)
        $left = $bounds.Left + 6
        $tagX = $left + $endpointWidth + 6
        $tagHeight = [Math]::Min($bounds.Height - 4, $font.Height + 4)
        $tagY = $bounds.Top + [int](($bounds.Height - $tagHeight) / 2)
        $textColor = if ($cell.State -band [Windows.Forms.DataGridViewElementStates]::Selected) {
            $cell.CellStyle.SelectionForeColor
        } else { $cell.CellStyle.ForeColor }
        $tagColor = if ($entry.Tag -eq 'Internet') { $theme.InternetTag } else { $theme.NetworkTag }
        $tagText = if ($entry.Tag -eq 'Internet') { $theme.Lavender } else { $theme.NetworkText }
        $paintParts = [Windows.Forms.DataGridViewPaintParts]::All -bxor [Windows.Forms.DataGridViewPaintParts]::ContentForeground
        $cell.Paint($cell.ClipBounds, $paintParts)
        [Windows.Forms.TextRenderer]::DrawText($cell.Graphics, $entry.Endpoint, $font,
            [Drawing.Rectangle]::new($left, $bounds.Top, $endpointWidth, $bounds.Height), $textColor, $endpointTextFlags)
        $brush = [Drawing.SolidBrush]::new($tagColor)
        try {
            $cell.Graphics.FillRectangle($brush, [Drawing.Rectangle]::new($tagX, $tagY, $tagWidth, $tagHeight))
        } finally { $brush.Dispose() }
        [Windows.Forms.TextRenderer]::DrawText($cell.Graphics, $entry.Tag, $font,
            [Drawing.Rectangle]::new($tagX + 6, $tagY, $tagWidth - 12, $tagHeight), $tagText, $endpointTextFlags)
        $cell.Handled = $true
        return
    }
    if ($cell.ColumnIndex -ne 0) { return }
    $cell.Paint($cell.ClipBounds, [Windows.Forms.DataGridViewPaintParts]::All)
    $color = if ($state.Displayed[$cell.RowIndex].Action -eq 'Passed') { $theme.Mint } else { $theme.Red }
    $dot = [Drawing.SolidBrush]::new($color)
    try {
        $left = $cell.CellBounds.Left + 8
        $top = $cell.CellBounds.Top + [int](($cell.CellBounds.Height - 8) / 2)
        $cell.Graphics.FillEllipse($dot, [int]$left, [int]$top, 8, 8)
    } finally { $dot.Dispose() }
    $cell.Handled = $true
})
$grid.Add_CellToolTipTextNeeded({
    param($source, $cell)
    if ($cell.ColumnIndex -notin 3, 4 -or $cell.RowIndex -lt 0 -or $cell.RowIndex -ge $state.Displayed.Count) { return }
    $endpoint = Get-UniwallEndpointCell $state.Displayed[$cell.RowIndex] $cell.ColumnIndex
    if ($endpoint.Tag) { $cell.ToolTipText = '{0} [{1}]' -f $endpoint.Endpoint, $endpoint.Tag }
    else { $cell.ToolTipText = $endpoint.Endpoint }
})

function Show-UniwallDetail {
    if ($null -eq $grid.CurrentRow -or $grid.CurrentRow.Index -ge $state.Displayed.Count) {
        $detail.Text = $state.EmptyViewText
        return
    }
    $entry = $state.Displayed[$grid.CurrentRow.Index]
    $detail.Text = (@(
        "$($entry.Time.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss zzz'))  |  $($entry.Action)  |  $($entry.Rule)  |  $($entry.Feed)"
        "$(Format-UniwallEndpoint $entry.SourceIP $entry.SourcePort)  $($entry.SourceNetwork)  to  $(Format-UniwallEndpoint $entry.DestinationIP $entry.DestinationPort)  $($entry.DestinationNetwork)"
        $entry.RuleId
    ) -join [Environment]::NewLine)
}
$grid.Add_SelectionChanged({ Show-UniwallDetail })
$grid.Add_CellDoubleClick({
    param($source, $cell)
    if ($cell.RowIndex -lt 0 -or $cell.RowIndex -ge $state.Displayed.Count) { return }
    $popup = New-Object Windows.Forms.Form
    $popup.Text = 'Uniwall | Original event'
    $popup.Size = [Drawing.Size]::new(850, 330)
    $popup.StartPosition = 'CenterParent'
    $raw = New-Object Windows.Forms.TextBox
    $raw.Multiline = $true
    $raw.ReadOnly = $true
    $raw.ScrollBars = 'Vertical'
    $raw.Dock = 'Fill'
    $raw.Text = $state.Displayed[$cell.RowIndex].Detail
    $popup.Controls.Add($raw)
    try { $null = $popup.ShowDialog($window) } finally { $popup.Dispose() }
})

function Update-UniwallStatus {
    $prefix = if ($state.Paused) { 'Paused | ' } else { '' }
    $status.Text = "$prefix$($state.SyslogStatus)  |  $($state.FlowStatus)  |  $($state.Displayed.Count) of $($state.Visible.Count) records shown"
}

function Update-UniwallView {
    $now = [DateTimeOffset]::UtcNow
    $since = switch ($period.SelectedIndex) {
        1 { $now.AddHours(-1) }
        2 { $now.AddMinutes(-15) }
        3 { [DateTimeOffset]::MinValue }
        default { $now.AddDays(-1) }
    }
    $term = $search.Text.Trim()
    $matchingScope = @($state.Events | Where-Object {
        $_.Time -ge $since -and ($direction.SelectedIndex -eq 0 -or $_.Category -eq $direction.Text) -and
        ($feed.SelectedIndex -eq 0 -or $_.Feed -eq $feed.Text) -and
        (-not $term -or "$($_.SourceIP) $($_.SourcePort) $($_.DestinationIP) $($_.DestinationPort) $($_.Rule) $($_.RuleId) $($_.SourceNetwork) $($_.DestinationNetwork) $($_.Protocol)".IndexOf($term, [StringComparison]::OrdinalIgnoreCase) -ge 0)
    })
    $state.Visible = @($matchingScope | Where-Object { $outcome.SelectedIndex -eq 0 -or $_.Action -eq $outcome.Text } | Sort-Object Time -Descending)
    $state.EmptyViewText = if ($outcome.Text -eq 'Blocked' -and ($matchingScope | Where-Object Action -eq 'Passed' | Select-Object -First 1)) {
        'No blocks match. Select Passed or All traffic to see the allowed records in this view.'
    } elseif ($feed.Text -eq 'Syslog') {
        'No syslog events match. Select Both feeds or Flows to include UniFi flow records.'
    } else {
        'No firewall records match the current view.'
    }
    $state.Displayed = @($state.Visible | Select-Object -First 1500)
    $grid.RowCount = $state.Displayed.Count
    $grid.Invalidate()
    $counts = @{ 'WAN inbound' = 0; 'LAN to Internet' = 0; 'Inter-VLAN' = 0; 'Gateway and other' = 0 }
    foreach ($entry in $state.Visible) {
        if ($entry.Category -in @('Gateway','Other')) { $counts['Gateway and other']++ }
        else { $counts[$entry.Category]++ }
    }
    foreach ($name in $counts.Keys) { $metrics[$name].Text = $counts[$name].ToString('N0') }
    $chart.Invalidate()
    Show-UniwallDetail
    Update-UniwallStatus
    $state.Dirty = $false
}
foreach ($control in @($outcome, $direction, $feed, $period)) { $control.Add_SelectedIndexChanged({ Update-UniwallView }) }
$search.Add_TextChanged({ Update-UniwallView })
$pauseButton.Add_Click({
    $state.Paused = -not $state.Paused
    if ($state.Paused) { $pauseButton.Text = 'Resume'; Update-UniwallStatus }
    else { $pauseButton.Text = 'Pause'; Update-UniwallView }
})
function Show-UniwallSettings {
    $timer.Stop()
    $dialog = New-UniwallSettingsDialog -Existing $state.Settings -SettingsPath $SettingsPath -FeedScript $feedScript -Theme $theme
    try {
        if ($dialog.ShowDialog($window) -ne 'OK') { return }
        if ($state.Worker) { $state.Worker.Dispose() }
        $state.Worker = $state.Pending = $null
        $state.Settings = $dialog.Tag.Saved
        $state.Settings.Vlans = @($state.Settings.Vlans | Sort-Object { [int](($_.Cidr -split '/')[-1]) } -Descending)
        $state.LogPath = if ($logOverride) { $logOverride } else { $state.Settings.SyslogFile }
        $state.Reader = @{ Offset=0 }
        $state.Seen.Clear()
        $state.Events.Clear()
        $state.FlowStart = [DateTimeOffset]::UtcNow.AddHours(-1)
        $state.NextFlows = [DateTimeOffset]::MinValue
        $state.SyslogStatus = if ($state.LogPath) { 'Waiting for Vector log' } else { 'Syslog off' }
        $state.FlowStatus = if ($state.Settings.GatewayUrl) { 'Waiting for Flows' } else { 'Flows off' }
        Update-UniwallView
    } finally {
        $dialog.Dispose()
        $timer.Start()
    }
}
$settingsButton.Add_Click({ Show-UniwallSettings })
$exportButton.Add_Click({
    $dialog = New-Object Windows.Forms.SaveFileDialog
    $dialog.Filter = 'CSV file (*.csv)|*.csv'
    $dialog.FileName = 'uniwall-traffic.csv'
    try {
        if ($dialog.ShowDialog($window) -ne 'OK') { return }
        $state.Visible | Select-Object Time,Action,Category,SourceIP,SourcePort,SourceNetwork,DestinationIP,DestinationPort,DestinationNetwork,
            Protocol,@{Name='Rule';Expression={ if ($_.Rule -match '^\s*[=+@-]') { "'" + $_.Rule } else { $_.Rule } }},
            RuleId,Feed | Export-Csv -LiteralPath $dialog.FileName -NoTypeInformation -Encoding UTF8
    } catch { [void][Windows.Forms.MessageBox]::Show($_.Exception.Message, 'Export failed') }
    finally { $dialog.Dispose() }
})

function Add-UniwallRecord($Entry) {
    if ($Entry.Feed -eq 'Flows') {
        if ($state.Seen.ContainsKey($Entry.Id)) { return }
        $state.Seen[$Entry.Id] = $Entry.Time
    }
    $state.Events.Add($Entry)
    $state.Dirty = $true
}

function Update-UniwallFeeds {
    try {
        if ($state.LogPath -and (Test-Path -LiteralPath $state.LogPath -PathType Leaf)) {
            foreach ($entry in @(Read-UniwallSyslog $state.LogPath $state.Reader $state.Settings)) { Add-UniwallRecord $entry }
            $state.SyslogStatus = "Syslog last received $((Get-Item -LiteralPath $state.LogPath).LastWriteTime.ToString('HH:mm:ss'))"
        } elseif ($state.LogPath) { $state.SyslogStatus = "Waiting for log $($state.LogPath)" }
        else { $state.SyslogStatus = 'Syslog off' }
    } catch { $state.SyslogStatus = 'Syslog: ' + $_.Exception.Message }

    $now = [DateTimeOffset]::UtcNow
    if ($null -ne $state.Pending -and $state.Pending.IsCompleted) {
        try {
            $results = $state.Worker.EndInvoke($state.Pending)
            if ($state.Worker.HadErrors) { throw $state.Worker.Streams.Error[0].Exception }
            $result = $results | Select-Object -Last 1
            foreach ($entry in $result.Records) { Add-UniwallRecord $entry }
            $state.FlowStart = $result.Time.AddSeconds(-90)
            $state.FlowStatus = if ($result.More) { 'Flows page limit reached' } else { "Flows updated $([DateTime]::Now.ToString('HH:mm:ss'))" }
        } catch { $state.FlowStatus = 'Flows: ' + $_.Exception.Message }
        finally {
            $state.Worker.Dispose()
            $state.Worker = $state.Pending = $null
            $state.NextFlows = $now.AddSeconds(15)
        }
        foreach ($id in @($state.Seen.Keys)) {
            if ($state.Seen[$id] -lt $now.AddHours(-2)) { $state.Seen.Remove($id) }
        }
    }
    if ($state.Settings.GatewayUrl -and ($state.Settings.ApiKeyProtected -or $state.Settings.ApiKeyFile) -and
        $null -eq $state.Pending -and $now -ge $state.NextFlows) {
        $state.Worker = [PowerShell]::Create()
        $start = if ($state.FlowStart -lt $now.AddHours(-2)) { $now.AddHours(-2) } else { $state.FlowStart }
        $null = $state.Worker.AddScript({
            param($Path, $Settings, $Since)
            . $Path
            Read-UniwallFlows -Settings $Settings -Since $Since
        }).AddArgument($feedScript).AddArgument($state.Settings).AddArgument($start)
        $state.Pending = $state.Worker.BeginInvoke()
    }
    if ($state.Events.Count -gt 10000) {
        $recent = @($state.Events | Group-Object Action | ForEach-Object {
            $_.Group | Sort-Object Time -Descending | Select-Object -First 5000
        })
        $state.Events.Clear()
        foreach ($entry in $recent) { $state.Events.Add($entry) }
    }
    if ($state.Dirty -and -not $state.Paused) { Update-UniwallView }
    else { Update-UniwallStatus }
}

$timer = New-Object Windows.Forms.Timer
$timer.Interval = 2000
$timer.Add_Tick({ Update-UniwallFeeds })
$smokeTimer = New-Object Windows.Forms.Timer
$smokeTimer.Interval = 18000
$smokeTimer.Add_Tick({
    $smokeTimer.Stop()
    $state.SmokeCounts['InitialOutcome'] = $outcome.Text
    $state.SmokeCounts['InitialDirection'] = $direction.Text
    $state.SmokeCounts['InitialFeed'] = $feed.Text
    $state.SmokeCounts['InitialPeriod'] = $period.Text
    $state.SmokeCounts['SubtitleFits'] = $caption.Bottom -le $branding.ClientSize.Height
    $state.SmokeCounts['SubtitleHeight'] = '{0}/{1}' -f $caption.Bottom, $branding.ClientSize.Height
    $direction.SelectedIndex = 0
    for ($i = 0; $i -lt $outcome.Items.Count; $i++) {
        $outcome.SelectedIndex = $i
        $state.SmokeCounts[$outcome.Text] = $state.Visible.Count
    }
    $outcome.SelectedIndex = 0
    $direction.SelectedItem = 'LAN to Internet'
    $state.SmokeCounts['LAN to Internet'] = $state.Visible.Count
    $window.Close()
})
$window.Add_Shown({
    Resize-UniwallHeader
    $timer.Start()
    if ($SmokeTest) { $smokeTimer.Start() }
    if (-not $SmokeTest -and ($profileError -or (-not $profileExists -and -not $logOverride))) {
        if ($profileError) { [void][Windows.Forms.MessageBox]::Show($window, $profileError, 'Uniwall settings could not be loaded') }
        Show-UniwallSettings
    }
    Update-UniwallFeeds
})
$window.Add_FormClosed({
    $timer.Stop()
    $smokeTimer.Stop()
    if ($state.Worker) { $state.Worker.Dispose() }
})
try { $null = $window.ShowDialog() }
finally { $timer.Dispose(); $smokeTimer.Dispose(); $window.Dispose() }
if ($SmokeTest) {
    [pscustomobject]@{
        Records=$state.Events.Count
        InitialOutcome=$state.SmokeCounts['InitialOutcome']
        InitialDirection=$state.SmokeCounts['InitialDirection']
        InitialFeed=$state.SmokeCounts['InitialFeed']
        InitialPeriod=$state.SmokeCounts['InitialPeriod']
        SubtitleFits=$state.SmokeCounts['SubtitleFits']
        SubtitleHeight=$state.SmokeCounts['SubtitleHeight']
        Blocked=@($state.Events | Where-Object Action -eq 'Blocked').Count
        Passed=@($state.Events | Where-Object Action -eq 'Passed').Count
        AllShown=$state.SmokeCounts['All traffic']
        BlockedShown=$state.SmokeCounts['Blocked']
        PassedShown=$state.SmokeCounts['Passed']
        Wan=@($state.Events | Where-Object Category -eq 'WAN inbound').Count
        LanToInternet=@($state.Events | Where-Object Category -eq 'LAN to Internet').Count
        LanToInternetShown=$state.SmokeCounts['LAN to Internet']
        InterVlan=@($state.Events | Where-Object Category -eq 'Inter-VLAN').Count
        InternetTagged=@($state.Events | Where-Object { $_.SourceNetwork -eq 'Internet' -or $_.DestinationNetwork -eq 'Internet' }).Count
        Flows=@($state.Events | Where-Object Feed -eq 'Flows').Count
        Syslog=$state.SyslogStatus
        FlowStatus=$state.FlowStatus
    }
}
