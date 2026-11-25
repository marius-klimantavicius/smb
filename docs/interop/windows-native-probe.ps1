param(
    [string]$Endpoint,
    [string]$User,
    [string]$Password,
    [string]$Tag,
    [int]$SeedIsZero
)
$ErrorActionPreference = 'Stop'
$version = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$config = Get-SmbClientConfiguration
"build=$($version.CurrentBuild).$($version.UBR) installation=$($version.InstallationType) explorer=$(Test-Path "$env:windir\explorer.exe")"
"require_signing=$($config.RequireSecuritySignature) enable_signing=$($config.EnableSecuritySignature) insecure_guest=$($config.EnableInsecureGuestLogons) require_encryption=$($config.RequireEncryption)"
$share = "\\$Endpoint\share"
$file = "$share\probe-$Tag.bin"
$written = $false
& net.exe use $share $Password "/user:$User" /persistent:no
$mapExit = $LASTEXITCODE
"map_exit=$mapExit"
if ($mapExit -ne 0) { exit $mapExit }
$ok = $false
try {
    $connection = Get-SmbConnection -ServerName $Endpoint | Where-Object ShareName -eq 'share'
    if (!$connection) { throw 'Mapped share missing from Get-SmbConnection' }
    $connection | Select-Object ServerName, ShareName, UserName, Dialect, Signed, Encrypted | Format-List
    $seed = [byte[]](0..255 | ForEach-Object { if ($SeedIsZero) { 0 } else { $_ } })
    $readSeed = [IO.File]::ReadAllBytes("$share\seed.bin")
    if ([Convert]::ToBase64String($seed) -cne [Convert]::ToBase64String($readSeed)) {
        throw 'Seed differs'
    }
    "seed_verified=$($readSeed.Length)"
    $data = [byte[]](0..4095 | ForEach-Object { ($_ * 71 + 29) % 256 })
    $stream = [IO.FileStream]::new($file, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None, 4096, [IO.FileOptions]::WriteThrough)
    $written = $true
    try {
        $stream.Write($data, 0, $data.Length)
        $stream.Flush($true)
    } finally {
        $stream.Dispose()
    }
    $readback = [IO.File]::ReadAllBytes($file)
    if ([Convert]::ToBase64String($data) -cne [Convert]::ToBase64String($readback)) {
        throw 'Readback differs'
    }
    $hash = [Security.Cryptography.SHA256]::Create()
    try {
        $digest = [BitConverter]::ToString($hash.ComputeHash($readback)).Replace('-', '').ToLowerInvariant()
    } finally {
        $hash.Dispose()
    }
    "file_verified=$($readback.Length) sha256=$digest"
    $ok = $true
} finally {
    if ($written) {
        [IO.File]::Delete($file)
        if (Test-Path -LiteralPath $file) { throw 'Cleanup file still exists' }
        'file_removed=True'
    }
    & net.exe use $share /delete /y
    "unmap_exit=$LASTEXITCODE"
    if ($LASTEXITCODE -ne 0) { $ok = $false }
}
if (!$ok) { exit 1 }
'workflow=PASS'
