[CmdletBinding()]
param([Parameter(Mandatory)][uri] $GatewayUrl)

$ErrorActionPreference = 'Stop'
if (!$GatewayUrl.IsAbsoluteUri -or $GatewayUrl.Scheme -ne 'https' -or $GatewayUrl.UserInfo) {
    throw 'Supply the gateway HTTPS URL without credentials.'
}
. (Join-Path $PSScriptRoot '../PowerShell/UniwallSettings.ps1')
Get-UniwallGatewayFingerprint ($GatewayUrl.GetLeftPart([UriPartial]::Authority))
