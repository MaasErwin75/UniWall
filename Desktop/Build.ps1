[CmdletBinding()]
param(
    [string] $Dotnet = 'dotnet',
    [string] $VectorVersion = '0.64.0',
    [string] $VectorSha256,
    [string] $VectorArchive
)

$ErrorActionPreference = 'Stop'
$getVector = @{ Version = $VectorVersion }
if ($VectorSha256) { $getVector.Sha256 = $VectorSha256 }
if ($VectorArchive) { $getVector.Archive = $VectorArchive }
$vector = & "$PSScriptRoot/Get-Vector.ps1" @getVector
$release = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../Release/win-x64'))
$publish = @('publish', "$PSScriptRoot/Uniwall.csproj", '-c', 'Release', '-r', 'win-x64', '--self-contained', 'true',
    '-p:PublishSingleFile=true', '-p:IncludeNativeLibrariesForSelfExtract=true', '-p:EnableCompressionInSingleFile=true',
    '-p:DebugType=none', '--source', 'https://api.nuget.org/v3/index.json', '-o', $release)
& $Dotnet @publish
if ($LASTEXITCODE -ne 0) { throw 'Uniwall publish failed.' }

$vectorRelease = Join-Path $release 'Vector'
$null = New-Item -ItemType Directory -Force -Path $vectorRelease
foreach ($name in @('bin','licenses','LICENSE.txt','LICENSE-3rdparty.csv')) {
    Copy-Item -LiteralPath (Join-Path $vector $name) -Destination $vectorRelease -Recurse -Force
}
Set-Content -LiteralPath (Join-Path $vectorRelease 'VERSION.txt') -Value $VectorVersion -Encoding ASCII
@(
    "Vector $VectorVersion is distributed under the Mozilla Public License 2.0. See LICENSE.txt in this folder."
    "The corresponding source and upstream release files are available at https://github.com/vectordotdev/vector/releases/tag/v$VectorVersion"
) | Set-Content -LiteralPath (Join-Path $vectorRelease 'SOURCE.txt') -Encoding ASCII

$assets = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'obj/project.assets.json') -Raw | ConvertFrom-Json
$framework = $assets.project.frameworks.PSObject.Properties | Select-Object -First 1
$notices = Join-Path $release 'Notices'
$null = New-Item -ItemType Directory -Force -Path $notices
foreach ($packageName in @('Microsoft.NETCore.App.Runtime.win-x64', 'Microsoft.WindowsDesktop.App.Runtime.win-x64')) {
    $runtime = $framework.Value.downloadDependencies | Where-Object name -EQ $packageName | Select-Object -First 1
    if (-not $runtime) { throw "Could not locate $packageName in the restore manifest." }
    $version = $runtime.version.TrimStart('[').Split(',')[0].TrimEnd(']').Trim()
    $packageFolder = $assets.packageFolders.PSObject.Properties.Name | ForEach-Object {
        Join-Path $_ ($packageName.ToLowerInvariant() + '/' + $version)
    } | Where-Object { Test-Path -LiteralPath $_ -PathType Container } | Select-Object -First 1
    if (-not $packageFolder) { throw "Could not locate notices for $packageName $version." }
    $licenseFiles = @(Get-ChildItem -LiteralPath $packageFolder -File | Where-Object Name -Match '^(LICENSE|THIRD-PARTY-NOTICES)(\.TXT)?$')
    if ($licenseFiles.Count -eq 0) { throw "No license notices found for $packageName $version." }
    foreach ($notice in $licenseFiles) {
        Copy-Item -LiteralPath $notice.FullName -Destination (Join-Path $notices "$packageName-$($notice.Name)") -Force
    }
}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot '../CREDITS.md') -Destination (Join-Path $notices 'CREDITS.md') -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot '../LICENSE') -Destination (Join-Path $notices 'Uniwall-LICENSE.txt') -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'UserGuide.md') -Destination (Join-Path $release 'README.md') -Force
Get-Item -LiteralPath (Join-Path $release 'Uniwall.exe')
