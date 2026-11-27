param(
    [ValidateSet('Availability', 'Local', 'Smb', 'SmbOnly')]
    [string] $Mode = 'Availability',
    [string] $Share,
    [string] $User = 'WORKGROUP\alice',
    [string] $Password = 'secret',
    [Guid] $RunId = [Guid]::NewGuid()
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class BindLinkProbe
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    public static extern IntPtr LoadLibraryExW(string path, IntPtr file, uint flags);

    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, ExactSpelling = true)]
    public static extern IntPtr GetProcAddress(IntPtr module, string name);

    [DllImport("kernel32.dll")]
    public static extern bool FreeLibrary(IntPtr module);

    // The Windows SDK import metadata maps these public exports to BINDFLTAPI.dll.
    [DllImport("bindfltapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true, PreserveSig = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern int CreateBindLink(string virtualPath, string backingPath, uint flags,
                                           uint exceptionCount, IntPtr exceptionPaths);

    [DllImport("bindfltapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true, PreserveSig = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern int RemoveBindLink(string virtualPath);
}
'@

function Assert-BindResult([string] $Operation, [int] $Result) {
    $hex = '0x{0:x8}' -f $Result
    "$Operation=$hex"
    if ($Result -lt 0) { throw "$Operation failed with HRESULT $hex" }
}

function Assert-FileBytes([string] $Check, [string] $Path, [byte[]] $Expected) {
    $actual = [IO.File]::ReadAllBytes($Path)
    if ([Convert]::ToBase64String($actual) -cne [Convert]::ToBase64String($Expected)) {
        throw "$Check bytes differ at $Path"
    }
    $hash = [Security.Cryptography.SHA256]::Create()
    try { $digest = [BitConverter]::ToString($hash.ComputeHash($actual)).Replace('-', '').ToLowerInvariant() }
    finally { $hash.Dispose() }
    "$Check bytes=$($actual.Length) sha256=$digest"
}

function Write-Fixture([string] $Path, [byte[]] $Data) {
    $stream = [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Write,
        [IO.FileShare]::None, 4096, [IO.FileOptions]::WriteThrough)
    try {
        $stream.Write($Data, 0, $Data.Length)
        $stream.Flush($true)
    } finally { $stream.Dispose() }
}

function Confirm-HostBytes([string] $Direction) {
    [Console]::WriteLine("VERIFY_BACKING $Direction")
    $ack = Join-Path $dir "$Direction.ack"
    $deadline = [DateTime]::UtcNow.AddSeconds(25)
    while (![IO.File]::Exists($ack) -and [DateTime]::UtcNow -lt $deadline) {
        Start-Sleep -Milliseconds 100
    }
    if (![IO.File]::Exists($ack) -or [IO.File]::ReadAllText($ack) -cne 'PASS') {
        throw "Host comparison failed for $Direction"
    }
}

$version = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$system = [Environment]::SystemDirectory
$module = [BindLinkProbe]::LoadLibraryExW((Join-Path $system 'bindfltapi.dll'), [IntPtr]::Zero, 0)
$loadError = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
$create = $remove = $false
if ($module -ne [IntPtr]::Zero) {
    $loadError = 0
    try {
        $create = [BindLinkProbe]::GetProcAddress($module, 'CreateBindLink') -ne [IntPtr]::Zero
        $remove = [BindLinkProbe]::GetProcAddress($module, 'RemoveBindLink') -ne [IntPtr]::Zero
    } finally { [void] [BindLinkProbe]::FreeLibrary($module) }
}
"build=$($version.CurrentBuild).$($version.UBR) edition=$($version.ProductName) installation=$($version.InstallationType)"
"bindflt_present=$(Test-Path (Join-Path $system 'drivers\bindflt.sys')) bindfltapi_dll_present=$(Test-Path (Join-Path $system 'bindfltapi.dll')) load_error=$loadError create_export=$create remove_export=$remove"
if ($Mode -eq 'Availability') { exit 0 }

$seed = [byte[]](0..4095 | ForEach-Object { ($_ * 17 + 3) % 256 })
$viaVirtual = [byte[]](0..4095 | ForEach-Object { ($_ * 71 + 29) % 256 })
$viaBacking = [byte[]](0..4095 | ForEach-Object { ($_ * 97 + 43) % 256 })
$original = [Text.Encoding]::ASCII.GetBytes('Original local shadow fixture')
$dir = Join-Path ([IO.Path]::GetTempPath()) ('smb-bindlink-' + $RunId.ToString('N'))
$virtual = Join-Path $dir 'virtual.bin'
$bound = $mapped = $created = $false
$stage = 'fixture'
$rc = 1
try {
    New-Item -ItemType Directory -Path $dir | Out-Null
    $created = $true
    if ($Mode -ne 'SmbOnly') {
        [IO.File]::WriteAllBytes($virtual, $original)
        $attributes = [IO.File]::GetAttributes($virtual)
        if (($attributes -band ([IO.FileAttributes]::Directory -bor [IO.FileAttributes]::ReparsePoint)) -ne 0) {
            throw 'Expected a regular local file'
        }
        $lastWrite = [IO.File]::GetLastWriteTimeUtc($virtual)
        Assert-FileBytes 'original_local' $virtual $original
    }
    if ($Mode -eq 'Local') {
        $backing = Join-Path $dir 'backing.bin'
        [IO.File]::WriteAllBytes($backing, $seed)
    } else {
        $stage = 'map'
        if ($Share -notmatch '^\\\\([^\\]+)\\([^\\]+)$') { throw 'Pass a disposable UNC share root' }
        $serverName = $Matches[1]
        $shareName = $Matches[2]
        if (@(Get-SmbMapping | Where-Object RemotePath -eq $Share).Count -ne 0 -or
            @(Get-SmbConnection | Where-Object { $_.ServerName -eq $serverName -and $_.ShareName -eq $shareName }).Count -ne 0) {
            throw 'The probe needs a fresh share connection'
        }
        & net.exe use $Share $Password "/user:$User" /persistent:no
        if ($LASTEXITCODE -ne 0) { throw "net use failed ($LASTEXITCODE)" }
        $mapped = $true
        $backing = "$Share\backing.bin"
    }
    $stage = 'backing_preflight'
    Assert-FileBytes 'seed_backing' $backing $seed
    if ($Mode -ne 'Local') {
        $connection = @(Get-SmbConnection -ServerName $serverName | Where-Object ShareName -eq $shareName)
        if ($connection.Count -ne 1 -or $connection[0].Signed -ne $true -or $connection[0].Credential -ne $User) {
            throw 'Expected a signed connection authenticated with the probe credential'
        }
        "dialect=$($connection[0].Dialect) signed=$($connection[0].Signed) encrypted=$($connection[0].Encrypted) credential=$($connection[0].Credential)"
    }

    if ($Mode -eq 'SmbOnly') {
        $stage = 'write_unc'
        Write-Fixture $backing $viaBacking
        Assert-FileBytes 'unc_write_reopen_unc' $backing $viaBacking
        Confirm-HostBytes 'unc_write'
    } else {
        $stage = 'bindlink_api'
        if (!$create -or !$remove) { throw 'The public Bindlink API is unavailable' }
        $stage = 'create_bind'
        $result = [BindLinkProbe]::CreateBindLink($virtual, $backing, 0, 0, [IntPtr]::Zero)
        $bound = $result -ge 0
        Assert-BindResult 'CreateBindLink' $result
        $stage = 'read_bound_seed'
        Assert-FileBytes 'seed_virtual' $virtual $seed
        $stage = 'write_virtual'
        Write-Fixture $virtual $viaVirtual
        Assert-FileBytes 'virtual_write_reopen_backing' $backing $viaVirtual
        Assert-FileBytes 'virtual_write_reopen_virtual' $virtual $viaVirtual
        if ($Mode -eq 'Smb') { Confirm-HostBytes 'virtual_write' }

        $stage = 'write_backing'
        Write-Fixture $backing $viaBacking
        Assert-FileBytes 'backing_write_reopen_virtual' $virtual $viaBacking
        Assert-FileBytes 'backing_write_reopen_backing' $backing $viaBacking
        if ($Mode -eq 'Smb') { Confirm-HostBytes 'backing_write' }

        $stage = 'remove_bind'
        $result = [BindLinkProbe]::RemoveBindLink($virtual)
        $bound = $result -lt 0
        Assert-BindResult 'RemoveBindLink' $result
        $stage = 'restoration'
        Assert-FileBytes 'restored_local' $virtual $original
        if ([IO.File]::GetAttributes($virtual) -ne $attributes -or [IO.File]::GetLastWriteTimeUtc($virtual) -ne $lastWrite) {
            throw 'Original local file attributes or last-write time changed'
        }
        Assert-FileBytes 'backing_after_removal' $backing $viaBacking
    }
    $rc = 0
} catch {
    "FAIL stage=$stage $($_.Exception.Message)"
} finally {
    if ($bound) {
        try {
            Assert-BindResult 'CleanupRemoveBindLink' ([BindLinkProbe]::RemoveBindLink($virtual))
            $bound = $false
        } catch { "FAIL stage=cleanup_remove_bind $($_.Exception.Message)"; $rc = 1 }
    }
    if ($created -and !$bound) {
        try {
            Remove-Item -LiteralPath $dir -Recurse -Force
            if (Test-Path -LiteralPath $dir) { throw 'Local fixtures remain' }
            'local_fixtures_removed=True'
        } catch { "FAIL stage=cleanup_local $($_.Exception.Message)"; $rc = 1 }
    }
    if ($mapped) {
        try {
            & net.exe use $Share /delete /y
            if ($LASTEXITCODE -ne 0 -or @(Get-SmbMapping | Where-Object RemotePath -eq $Share).Count -ne 0) {
                throw 'Temporary mapping remains'
            }
            'mapping_removed=True'
        } catch { "FAIL stage=cleanup_mapping $($_.Exception.Message)"; $rc = 1 }
    }
}
if ($rc -eq 0) { "workflow=$Mode PASS" }
exit $rc
