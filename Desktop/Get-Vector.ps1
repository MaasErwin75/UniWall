[CmdletBinding()]
param(
    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string] $Version = '0.64.0',
    [ValidatePattern('^[0-9a-fA-F]{64}$')]
    [string] $Sha256,
    [string] $Archive
)

$ErrorActionPreference = 'Stop'
if (-not $Sha256) {
    if ($Version -ne '0.64.0') { throw 'Supply the SHA-256 from the official Vector release for the new version.' }
    $Sha256 = '2f15d4b588d7e829bcfca3c3a249ad99051dea35e334f7a60e3b11f2c1905639'
}

$cache = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../.dependencies'))
$name = "vector-$Version-x86_64-pc-windows-msvc.zip"
$cacheArchive = Join-Path $cache $name
$null = New-Item -ItemType Directory -Force -Path $cache
if (-not $Archive) {
    $Archive = $cacheArchive
    if (-not (Test-Path -LiteralPath $Archive)) {
        $download = "$Archive.download"
        try {
            $url = "https://install.datadoghq.com/vector/$Version/$name"
            curl.exe --fail --silent --show-error --location --output $download $url
            if ($LASTEXITCODE -ne 0) { throw 'Downloading the Vector archive failed.' }
            if ((Get-FileHash -LiteralPath $download -Algorithm SHA256).Hash -ne $Sha256) { throw 'Vector SHA-256 mismatch.' }
            Move-Item -LiteralPath $download -Destination $Archive -Force
        } finally {
            if (Test-Path -LiteralPath $download) { Remove-Item -LiteralPath $download }
        }
    }
}
$Archive = (Resolve-Path -LiteralPath $Archive).Path
if ((Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash -ne $Sha256) { throw 'Vector SHA-256 mismatch.' }

$folder = Join-Path $cache "vector-$Version"
Expand-Archive -LiteralPath $Archive -DestinationPath $folder -Force
if (Test-Path -LiteralPath (Join-Path $folder 'bin/vector.exe') -PathType Leaf) { return $folder }
$package = Get-ChildItem -LiteralPath $folder -Directory | Where-Object {
    Test-Path -LiteralPath (Join-Path $_.FullName 'bin/vector.exe')
} | Select-Object -First 1
if (-not $package) { throw 'The verified archive did not contain the expected Vector executable.' }
$package.FullName
