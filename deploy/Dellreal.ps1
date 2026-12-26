[CmdletBinding()]
param(
    [ValidateSet('Both','Installer','Portable')]
    [string]$Variant = 'Both',
    [Alias('ClassicPortable')][switch]$Classic,
    [string]$Settings = (Join-Path $env:LOCALAPPDATA 'Dellreal\AmneziaVPN\build.json')
)

if (!$IsWindows -or $PSVersionTable.PSVersion.Major -lt 7) { throw 'Use PowerShell 7 on Windows' }
$root = Split-Path $PSScriptRoot
$Settings = (Resolve-Path -LiteralPath $Settings -ErrorAction Stop).Path
. "$PSScriptRoot/Gateway.ps1"
$initialEnvironment = [System.Collections.Hashtable]::new([Environment]::GetEnvironmentVariables('Process'), [StringComparer]::OrdinalIgnoreCase)

function Invoke-BuildStep([string]$Log, [string]$Program, [string[]]$Params) {
    Write-Host "$(Get-Date -Format T) $Program -> $Log"
    & $Program @Params *> $Log
    if ($LASTEXITCODE -ne 0) { throw "$Program failed ($LASTEXITCODE). See $Log" }
}

function Initialize-Variant([string]$Variant) {
    $out = Join-Path $build $Variant
    $portable = if ($Variant -eq 'portable') { 'ON' } else { 'OFF' }
    $tests = if ($Variant -eq 'ifw') { 'ON' } else { 'OFF' }
    $env:AMNEZIA_BUILD_TESTS = $tests
    Invoke-BuildStep "$build\$Variant-config.txt" cmake @(
        '-S', $root, '-B', $out, '-G', 'Visual Studio 17 2022', '-A', 'x64',
        "-DAMNEZIAVPN_VERSION=$version", '-DCMAKE_BUILD_TYPE=Release', '-DCMAKE_CONFIGURATION_TYPES=Release',
        '-DCONAN_INSTALL_BUILD_CONFIGURATIONS=Release', "-DCMAKE_PREFIX_PATH=$($local.Qt)",
        '-DCMAKE_VS_GLOBALS=UseMultiToolTask=true;EnforceProcessCountAcrossBuilds=true',
        "-DAMNEZIA_ROUTER_DIR:PATH=$routerDir", "-DAMNEZIA_BUILD_TESTS=$tests", "-DAMNEZIA_PORTABLE=$portable", '-DCLIENT_ENABLE_APP_UPDATES=0'
    )
}

function Build-Variant([string]$Variant) {
    $targets = @('AmneziaVPN', 'AmneziaVPN-service')
    if ($Variant -eq 'ifw') {
        $targets += 'WinTunReadyTest','WinExclusionRoutesTest','ServerLatencyTest','test_servers_model_sync','test_ui_servers_model_and_controller','test_ui_ip_model_and_controller'
    }
    $env:AMNEZIA_BUILD_TESTS = if ($Variant -eq 'ifw') { 'ON' } else { 'OFF' }
    Invoke-BuildStep "$build\$Variant-build.txt" cmake (@('--build', "$build\$Variant", '--config', 'Release', '--target') + $targets + @('--', '/m:3', '/nr:false'))
}

function Get-DellrealCertificate {
    $id = $local.Thumbprint
    if ($id -notmatch '^[0-9a-f]{40}$') { throw 'Invalid signing thumbprint' }
    $cert = Get-Item -LiteralPath "Cert:\CurrentUser\My\$id"
    if (!$cert.HasPrivateKey -or $cert.Subject -ne 'CN=Dellreal' -or $cert.NotAfter -le (Get-Date) -or $cert.NotBefore -gt (Get-Date)) {
        throw 'No usable Dellreal certificate in CurrentUser\My'
    }
    return $cert
}

function Confirm-Signature([string]$File) {
    $signature = Get-AuthenticodeSignature -LiteralPath $File
    if ($signature.SignerCertificate.Thumbprint -ne $cert.Thumbprint -or $signature.Status -notin 'Valid','UnknownError','NotTrusted') {
        throw "Unexpected signature: $File ($($signature.Status))"
    }
    $bytes = [IO.File]::ReadAllBytes($File)
    $opt = [BitConverter]::ToInt32($bytes,60) + 24
    $directory = $opt + $(if ([BitConverter]::ToUInt16($bytes,$opt) -eq 523) { 144 } else { 128 })
    $offset = [BitConverter]::ToInt32($bytes,$directory)
    $length = [BitConverter]::ToInt32($bytes,$offset)
    if ($offset -le $directory + 8 -or $length -lt 9 -or $offset + $length -gt $bytes.Length -or
        $offset + [BitConverter]::ToInt32($bytes,$directory + 4) -ne $bytes.Length) { throw "Bad PE signature: $File" }
    $cms = [Security.Cryptography.Pkcs.SignedCms]::new()
    $cms.Decode([byte[]]$bytes[($offset+8)..($offset+$length-1)])
    $cms.CheckSignature($true)
    if ($cms.SignerInfos.Count -ne 1 -or $cms.SignerInfos[0].Certificate.Thumbprint -ne $cert.Thumbprint) {
        throw "Wrong signer: $File"
    }
    $digest = [Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
    try {
        $digest.AppendData($bytes,0,($opt+64))
        $digest.AppendData($bytes,($opt+68),($directory-$opt-68))
        $digest.AppendData($bytes,($directory+8),($offset-$directory-8))
        $content = $cms.ContentInfo.Content
        $expected = [byte[]]$content[($content.Length-32)..($content.Length-1)]
        if (![Linq.Enumerable]::SequenceEqual[byte]($expected,$digest.GetHashAndReset())) { throw "Digest mismatch: $File" }
    } finally { $digest.Dispose() }
    Write-Host "Verified Dellreal SHA256: $([IO.Path]::GetFileName($File)) (Windows: $($signature.Status))"
}

function Set-DellrealSignature([string]$File) {
    $signature = Get-AuthenticodeSignature -LiteralPath $File
    if ($signature.Status -eq 'NotSigned') {
        & "$($local.SdkBin)\signtool.exe" sign /q /s My /sha1 $cert.Thumbprint /fd SHA256 $File
        if ($LASTEXITCODE) { throw "SignTool failed: $File" }
    }
    Confirm-Signature $File
}

$driverFiles = @('mullvad-split-tunnel.sys','mullvad-split-tunnel.inf','mullvad-split-tunnel.cat',
                 'tap\devcon.exe','tap\OemVista.inf','tap\tap0901.cat','tap\tap0901.sys')

function Assert-NetworkPayload([string]$Folder) {
    foreach ($name in $driverFiles + @('tunnel.dll','wintun.dll','openvpn.exe','tun2socks.exe')) {
        if (!(Test-Path -LiteralPath "$Folder\$name" -PathType Leaf)) { throw "Missing network component $name" }
    }
    if ($Classic) { return }
    foreach ($name in 'tunnel.dll','internal-router.enabled','secure-dns.enabled') {
        if ((Get-FileHash -LiteralPath "$Folder\$name").Hash -ne (Get-FileHash -LiteralPath "$routerDir\$name").Hash) {
            throw "Unexpected AWG component $name"
        }
    }
}

function Package-Portable {
    $out = "$build\portable"
    $folder = Join-Path $release 'AmneziaPortable'
    Invoke-BuildStep "$build\portable-stage.txt" cmake @('--install', $out, '--config', 'Release', '--component', 'AmneziaVPN', '--prefix', $folder)
    Assert-DellrealGateway "$folder/AmneziaPortable.exe" $local.Gateway
    Assert-NetworkPayload $folder
    foreach ($file in 'AmneziaPortable.exe','AmneziaPortable-helper.exe') {
        Set-DellrealSignature "$folder\$file"
    }
    foreach ($file in 'agw.dll','amnezia_xray.dll','wintun.dll','tunnel.dll','tun2socks.exe','qt.conf','plugins\platforms\qwindows.dll','qml\QtQuick\qtquick2plugin.dll','vcruntime140.dll','msvcp140.dll') {
        if (!(Test-Path -LiteralPath "$folder\$file" -PathType Leaf)) { throw "Missing portable file $file" }
    }
    $unexpected = Get-ChildItem -LiteralPath $folder -File -Recurse | Where-Object {
        $_.Extension -in '.cmd','.msi','.pfx','.key','.backup' -or
        ($_.Extension -in '.sys','.inf','.cat' -and [IO.Path]::GetRelativePath($folder,$_.FullName) -notin $driverFiles) -or
        ($_.Name -eq 'devcon.exe' -and $_.DirectoryName -ne "$folder\tap") -or
        ($_.Extension -eq '.exe' -and $_.Name -notin 'AmneziaPortable.exe','AmneziaPortable-helper.exe','openvpn.exe','tun2socks.exe','devcon.exe')
    }
    if ($unexpected) { throw "Unexpected portable file $($unexpected[0].Name)" }
    $zip = "$release\$assetPrefix-Portable-x64.zip"
    [IO.Compression.ZipFile]::CreateFromDirectory($folder, $zip, [IO.Compression.CompressionLevel]::Optimal, $true)
}

function Package-Installer {
    $out = "$build\ifw"
    $client = "$out\client\Release\AmneziaVPN.exe"
    $service = "$out\service\server\Release\AmneziaVPN-service.exe"
    Assert-DellrealGateway $client $local.Gateway
    Set-DellrealSignature $client
    Set-DellrealSignature $service
    $name = "AmneziaVPN_$($version)_windows_x64"
    Push-Location -LiteralPath $out
    try {
        Invoke-BuildStep "$build\ifw-package.txt" cpack @('-G', 'IFW', '-C', 'Release', '-D', "QTIFWDIR=$($local.Ifw)")
    } finally { Pop-Location }
    $payload = "$out\_CPack_Packages\win64\IFW\$name\packages\AmneziaVPN\data"
    Assert-NetworkPayload $payload
    foreach ($file in $client,$service) {
        $packed = Join-Path $payload (Split-Path -Leaf $file)
        if ((Get-FileHash -LiteralPath $packed).Hash -ne (Get-FileHash -LiteralPath $file).Hash) { throw "Unexpected IFW payload: $packed" }
    }
    Set-DellrealSignature "$out\$name.exe"
    Copy-Item -LiteralPath "$out\$name.exe" -Destination "$release\$assetPrefix-Setup-x64.exe"
}

Push-Location -LiteralPath $root
try {
    $ErrorActionPreference = 'Stop'
    $local = Get-Content -LiteralPath $Settings -Raw | ConvertFrom-Json
    $env:CONAN_HOME = $local.ConanHome
    $env:PATH = "$($local.SdkBin);$($local.ConanBin);$env:PATH"
    $env:QT_ROOT_PATH = Split-Path $local.Qt
    $env:QIF_ROOT_PATH = $local.Ifw
    $env:CMAKE_GENERATOR = 'Visual Studio 17 2022'
    $env:CL_MPCount = '5'
    $env:MultiProcMaxCount = '5'
    $env:MSBUILDDISABLENODEREUSE = '1'
    $env:SIGNTOOL_SUBJECT_NAME = $null
    Import-DellrealGateway $local.Gateway
    $build = Join-Path $root 'build\x64'
    [IO.Directory]::CreateDirectory($build) | Out-Null
    $version = [regex]::Match([IO.File]::ReadAllText("$root\CMakeLists.txt"),'set\(AMNEZIAVPN_VERSION ([0-9.]+) ').Groups[1].Value
    if (!$version) { throw 'Failed to determine version' }
    $revision = 2
    $tag = "$version-dellreal.$revision"
    $assetPrefix = "AmneziaVPN-$version-by-dellreal"
    Write-Host "AmneziaVPN $version by dellreal — Revision $revision ($tag)"
    $cert = Get-DellrealCertificate
    $routerDir = ''
    if (!$Classic) {
        $routerDir = Join-Path $build 'awg-runtime'
        [IO.Directory]::CreateDirectory($routerDir) | Out-Null
        & "$root/recipes/awg-windows/router/build-router.ps1" -Destination $routerDir
    }
    $variants = switch ($Variant) {
        'Portable' { 'portable' }
        'Installer' { 'ifw' }
        'Both' { 'portable'; 'ifw' }
    }
    foreach ($name in $variants) {
        Initialize-Variant $name
        Build-Variant $name
    }
    if ('ifw' -in $variants) {
        & "$($local.ConanBin)\python.exe" -I -B "$PSScriptRoot\verify_windows.py" "$build\ifw\client\tests"
        if ($LASTEXITCODE) { throw 'Offline Windows tests failed' }
    }
    $release = Join-Path $root "build\releases\$tag-$(Get-Date -Format yyyyMMdd-HHmmss)"
    New-Item -ItemType Directory -Path $release -ErrorAction Stop | Out-Null
    if ('portable' -in $variants) { Package-Portable }
    if ('ifw' -in $variants) { Package-Installer }
    Get-ChildItem -LiteralPath $release -File | Get-FileHash | ForEach-Object {
        "$($_.Hash)  $(Split-Path -Leaf $_.Path)"
    } | Set-Content -LiteralPath "$release\SHA256.txt" -Encoding ascii
    . "$PSScriptRoot/ReleaseRetention.ps1"
    Remove-PreviousDellrealReleases $release
    Write-Host "Local files: $release"
} finally {
    foreach ($item in @('PATH','QT_ROOT_PATH','QIF_ROOT_PATH','CONAN_HOME','CMAKE_GENERATOR','CL_MPCount','MultiProcMaxCount','MSBUILDDISABLENODEREUSE','AMNEZIA_BUILD_TESTS','SIGNTOOL_SUBJECT_NAME') + $gatewayFields) {
        [Environment]::SetEnvironmentVariable($item,$initialEnvironment[$item],'Process')
    }
    Pop-Location
}
