function Assert-DellrealRelease([IO.DirectoryInfo]$Directory) {
    $path = $Directory.FullName
    if ($Directory.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked release' }
    $items = @(Get-ChildItem -LiteralPath $path -Recurse -Force)
    if ($items.Where({ $_.Attributes -band [IO.FileAttributes]::ReparsePoint })) { throw 'Linked content' }
    $packages = @(Get-ChildItem -LiteralPath $path -File -Force | Where-Object Name -ne 'SHA256.txt')
    $manifest = @(Get-Content -LiteralPath "$path\SHA256.txt")
    if (!$packages.Count -or $manifest.Count -ne $packages.Count) { throw 'Incomplete manifest' }
    $expected = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($file in $packages) {
        if ($Directory.Name -cmatch '^(\d+\.\d+\.\d+\.\d+)-dellreal\.\d+-') {
            $prefix = "AmneziaVPN-$($Matches[1])-by-dellreal"
            if ($file.Name -cnotin "$prefix-Portable-x64.zip", "$prefix-Setup-x64.exe") { throw 'Unexpected package' }
        } elseif ($file.Name -notmatch '^(AmneziaPortable-[\w.-]+-x64\.zip|AmneziaVPN-Dellreal-[\d.]+-x64-Setup\.exe)$') {
            throw 'Unexpected package'
        }
        $hash = (Get-FileHash -LiteralPath $file.FullName).Hash
        if ("$hash  $($file.Name)" -notin $manifest) { throw 'Checksum mismatch' }
        if ($file.Extension -ne '.zip') { continue }
        $archive = [IO.Compression.ZipFile]::OpenRead($file.FullName)
        try {
            foreach ($entry in $archive.Entries) {
                if (!$entry.Name) { continue }
                if (!$expected.Add($entry.FullName)) { throw 'Duplicate archive entry' }
            }
            if (!$expected.Contains('AmneziaPortable/AmneziaPortable.exe')) { throw 'Missing portable executable' }
            foreach ($item in $items) {
                if ($item.PSIsContainer -or $item.DirectoryName -eq $path) { continue }
                $name = [IO.Path]::GetRelativePath($path, $item.FullName).Replace('\','/')
                if (!$expected.Remove($name)) { throw 'Extra file' }
                $stream = $archive.GetEntry($name).Open()
                try { $digest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)) }
                finally { $stream.Dispose() }
                if ($digest -ne (Get-FileHash -LiteralPath $item.FullName).Hash) { throw 'Changed portable file' }
            }
        } finally { $archive.Dispose() }
        if ($expected.Count) { throw 'Incomplete portable directory' }
    }
    if (!($packages.Extension -contains '.zip') -and $items.PSIsContainer -contains $true) { throw 'Unexpected directory' }
}

function Remove-PreviousDellrealReleases([string]$Release) {
    $rootPath = [IO.Path]::GetFullPath("$PSScriptRoot\..\build\releases")
    foreach ($dir in (Split-Path $rootPath), $rootPath) {
        if ((Get-Item -LiteralPath $dir).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked build path' }
    }
    $current = Get-Item -LiteralPath $Release
    $pattern = '^\d+\.\d+\.\d+\.\d+(?:-dellreal\.\d+|-router-agw(?:-doh-dot)?)?-(\d{8}-\d{6})$'
    if ($current.Parent.FullName -ne $rootPath -or $current.Name -notmatch $pattern) { throw 'Invalid release path' }
    $stamp = $Matches[1]
    Assert-DellrealRelease $current
    $running = @(Get-Process | ForEach-Object { $_.Path } | Where-Object { $_ })
    foreach ($old in Get-ChildItem -LiteralPath $rootPath -Directory) {
        if ($old.Parent.FullName -ne $rootPath -or $old.Name -notmatch $pattern -or $Matches[1] -ge $stamp) { continue }
        try {
            if ($running.Where({ $_.StartsWith("$($old.FullName)\", [StringComparison]::OrdinalIgnoreCase) })) { throw 'In use' }
            Assert-DellrealRelease $old
            Remove-Item -LiteralPath $old.FullName -Recurse -Force -ErrorAction Stop
            Write-Host "Removed old release $($old.Name)"
        } catch { Write-Warning "Kept $($old.Name) - $($_.Exception.Message)" }
    }
}
