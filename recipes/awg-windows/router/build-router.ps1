param([Parameter(Mandatory)][string]$Destination)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot/../../..").Path
$lab = (Resolve-Path "$root/build/awg-lab").Path
$archive = Join-Path $lab 'awg.zip'
$version = '3.1.20260814'
$expected = 'd941861e3c0fada70b6b66b08aad4c77098d612aa11dd41b8ad70dd8afa6c61b'
if ((Get-FileHash -LiteralPath $archive).Hash -ne $expected) { throw 'Unexpected AWG source archive' }
$work = Join-Path $lab ([guid]::NewGuid().ToString('N'))
$source = Join-Path $work "amneziawg-windows-$version"
$original = [System.Collections.Hashtable]::new([Environment]::GetEnvironmentVariables('Process'), [StringComparer]::OrdinalIgnoreCase)
New-Item -ItemType Directory -Path $work | Out-Null
try {
    foreach ($key in $gatewayFields) { [Environment]::SetEnvironmentVariable($key, $null, 'Process') }
    $env:PATH = "$lab\mingw64\bin;$env:PATH"
    if (!(Get-Command go.exe -ErrorAction SilentlyContinue)) {
        $go = Get-Item "$HOME/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.3.windows-amd64/bin/go.exe"
        $env:PATH = "$($go.DirectoryName);$env:PATH"
    }
    $env:CC = 'gcc'
    $env:CGO_ENABLED = '1'
    $env:GOMODCACHE = "$lab\mod"
    $env:GOCACHE = "$lab\cache"
    $env:GOWORK = 'off'
    $env:GOTOOLCHAIN = 'local'
    tar.exe -xf $archive -C $work
    if ($LASTEXITCODE) { throw 'AWG extraction failed' }
    $file = "$source/service.go"
    $code = Get-Content -LiteralPath $file -Raw
    $start = @"
router, err := newServiceRouter(nativeTun, config.Interface.DNS)
    if err != nil {
        serviceError = services.ErrorSetNetConfig
        wintun.Close()
        return
    }
    dev = device.NewDevice(router, bind, &device.Logger{Verbosef: log.Printf, Errorf: log.Printf})
"@
    $code = $code.Replace('dev = device.NewDevice(wintun, bind, &device.Logger{log.Printf, log.Printf})', $start)
    $code = $code.Replace('go dev.IpcHandle(conn)', 'go router.serve(conn, dev.IpcHandle)')
    if (!$code.Contains($start) -or !$code.Contains('go router.serve(conn,')) { throw 'Unsupported AWG source' }
    Set-Content -LiteralPath $file -Value $code -NoNewline -Encoding utf8NoBOM
    Copy-Item "$PSScriptRoot/*.go","$PSScriptRoot/go.mod","$PSScriptRoot/go.sum" -Destination $source
    Push-Location -LiteralPath $source
    try {
        go test -mod=readonly -timeout 60s .
        if ($LASTEXITCODE) { throw 'Router tests failed' }
        go mod verify
        if ($LASTEXITCODE) { throw 'Module verification failed' }
        go build -mod=readonly -trimpath -buildmode=c-shared -ldflags '-w -s' -o "$work/tunnel.dll" .
        if ($LASTEXITCODE) { throw 'Tunnel build failed' }
        $modules = go list -mod=readonly -deps -f '{{with .Module}}{{.Path}}|{{.Dir}}{{end}}' . | Sort-Object -Unique
        if ($LASTEXITCODE) { throw 'Module list failed' }
    } finally { Pop-Location }
    $binary = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes("$work/tunnel.dll"))
    foreach ($symbol in 'WireGuardTunnelService','internalRouter','secure-dns.enabled','dns.google/dns-query') {
        if (!$binary.Contains($symbol)) { throw "Missing $symbol in tunnel.dll" }
    }
    $licenses = New-Item "$Destination/licenses" -ItemType Directory -Force
    foreach ($line in $modules) {
        if (!$line) { continue }
        $module, $path = $line.Split('|')
        if ($path -and (Test-Path -LiteralPath "$path/LICENSE")) {
            $name = $module.Replace('/', '-')
            Copy-Item -LiteralPath "$path/LICENSE" -Destination "$licenses/$name.txt" -Force
        }
    }
    Copy-Item -LiteralPath "$work/tunnel.dll" -Destination "$Destination/tunnel.dll" -Force
    Set-Content "$Destination/internal-router.enabled" 'Close the client and disable secure DNS before disabling internal routing.'
    Set-Content "$Destination/secure-dns.enabled" 'Close the client and rename this file to secure-dns.disabled for legacy DNS.'
} finally {
    foreach ($key in @('PATH','CC','CGO_ENABLED','GOMODCACHE','GOCACHE','GOWORK','GOTOOLCHAIN') + $gatewayFields) {
        [Environment]::SetEnvironmentVariable($key, $original[$key], 'Process')
    }
    $resolved = (Resolve-Path -LiteralPath $work).Path
    if ($resolved -eq $work -and (Split-Path $resolved) -eq $lab -and (Split-Path $resolved -Leaf) -match '^[a-f0-9]{32}$' -and !(Get-Item -LiteralPath $resolved).LinkType) {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
