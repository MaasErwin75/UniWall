[CmdletBinding()]
param(
    [string] $Dotnet = 'dotnet',
    [string] $Wix = 'wix',
    [string] $VectorVersion = '0.64.0',
    [string] $VectorSha256,
    [string] $VectorArchive,
    [switch] $SkipBuild
)

$ErrorActionPreference = 'Stop'
if (-not $SkipBuild) {
    & "$PSScriptRoot/Build.ps1" -Dotnet $Dotnet -VectorVersion $VectorVersion -VectorSha256 $VectorSha256 -VectorArchive $VectorArchive
}
$release = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../Release/win-x64'))
foreach ($path in @('Uniwall.exe','Vector/bin/vector.exe','Vector/LICENSE.txt','Vector/VERSION.txt','Vector/SOURCE.txt','Notices/CREDITS.md','Notices/Uniwall-LICENSE.txt')) {
    if (-not (Test-Path -LiteralPath (Join-Path $release $path) -PathType Leaf)) { throw "Missing release file: $path" }
}
if ((Get-Content -LiteralPath (Join-Path $release 'Vector/VERSION.txt') -Raw).Trim() -ne $VectorVersion) {
    throw 'The bundled Vector version differs from the requested installer version.'
}
$project = [xml](Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Uniwall.csproj') -Raw)
$version = [string]$project.Project.PropertyGroup.Version
$output = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot "../MSI-Install/Uniwall-$version-x64.msi"))
$null = New-Item -ItemType Directory -Force -Path (Split-Path $output)

$cache = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../.dependencies'))
$null = New-Item -ItemType Directory -Force -Path $cache
$uiPackage = Join-Path $cache 'wix-ui-5.0.2.nupkg'
$uiHash = '5EF2C707614B9F70B6BBADD2D4ABCB4124EFEE215E9B16BFBC80113079A604C7'
if (-not (Test-Path -LiteralPath $uiPackage) -or (Get-FileHash -LiteralPath $uiPackage).Hash -ne $uiHash) {
    Invoke-WebRequest -UseBasicParsing -Uri 'https://api.nuget.org/v3-flatcontainer/wixtoolset.ui.wixext/5.0.2/wixtoolset.ui.wixext.5.0.2.nupkg' -OutFile $uiPackage
    if ((Get-FileHash -LiteralPath $uiPackage).Hash -ne $uiHash) { throw 'WiX UI package SHA-256 verification failed.' }
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
$uiExtension = Join-Path $cache 'WixToolset.UI.wixext.dll'
$archive = [IO.Compression.ZipFile]::OpenRead($uiPackage)
try {
    [IO.Compression.ZipFileExtensions]::ExtractToFile($archive.GetEntry('wixext5/WixToolset.UI.wixext.dll'), $uiExtension, $true)
}
finally { $archive.Dispose() }

& $Wix build "$PSScriptRoot/Installer/Product.wxs" -arch x64 -ext $uiExtension -d "PayloadDir=$release" -d "ProductVersion=$version" -d "ProductIcon=$PSScriptRoot/Assets/Uniwall.ico" -d "SetupNotice=$PSScriptRoot/Installer/SetupNotice.rtf" -pdbtype none -out $output
if ($LASTEXITCODE -ne 0) { throw "Uniwall MSI build failed ($LASTEXITCODE)." }
Get-Item -LiteralPath $output
