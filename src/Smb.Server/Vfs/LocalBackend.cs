using System.Buffers;
using System.ComponentModel;
using System.Diagnostics.CodeAnalysis;
using System.IO.Enumeration;
using System.Runtime.CompilerServices;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Unicode;
using Microsoft.Win32.SafeHandles;
using Smb.Wire;

namespace Smb.Server.Vfs;

/// <summary>A local share backed by ordinary files and directories.</summary>
/// <remarks>Keep the share tree under trusted local administration. Existing files and directories
/// can be opened through a relative symbolic link to an ordinary target within the share.
/// A local process with write access can change paths independently of share synchronization.</remarks>
public sealed partial class LocalBackend : IBackend, IRemover, ICopier
{
    internal delegate int FileRead(SafeFileHandle file, Span<byte> buffer, long offset);

    // Go's Windows file and directory handles share reads and writes only.
    private const FileShare HandleSharing = FileShare.ReadWrite;
    private const UnixFileMode FilePermissions = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
    private const UnixFileMode DirectoryPermissions = FilePermissions | UnixFileMode.UserExecute | UnixFileMode.GroupExecute | UnixFileMode.OtherExecute;

    private const int LinuxAtSymlinkNoFollow = 0x100;
    private const uint LinuxStatxBasicStats = 0x7ff;
    private readonly object _paths = new object();
    private readonly Dictionary<object, OpenFile> _openFiles = [];
    private readonly FileRead _readFile;
    private volatile string _root;

    /// <summary>The absolute share root for subsequent backend operations.</summary>
    /// <remarks>Assignments follow the constructor's path policy. Open handles retain their original share paths.</remarks>
    public string Root
    {
        get => _root;
        set => _root = NormalizeRoot(value);
    }

    public LocalBackend(string root) : this(root, RandomAccess.Read) { }

    internal LocalBackend(string root, FileRead readFile)
    {
        _root = NormalizeRoot(root);
        _readFile = readFile;
    }

    public IHandle Open(OpenOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        lock (_paths)
        {
            var root = Root;
            var originalPath = SharePath(root, options.Path);
            var (entryPath, path, followedLink) = ResolveSharePath(root, originalPath, checkUnixOpenParents: !OperatingSystem.IsWindows());
            var disposition = (CreateDisposition)options.Disposition;
            var attributes = GetAttributes(path);
            if (followedLink && (attributes is null || options.Append || disposition is not (CreateDisposition.Open or CreateDisposition.OpenIf)))
                throw new UnauthorizedAccessException("Symbolic link paths support opening existing files and directories.");

            if (disposition == CreateDisposition.Create && attributes.HasValue)
                throw new ObjectNameCollisionException(options.Path);

            if (options.CreateDir && attributes is null)
            {
                // A Windows rename probes its destination with FILE_OPEN | FILE_DIRECTORY_FILE.
                if (options.ShareAccess.HasValue && disposition == CreateDisposition.Open)
                    throw new DirectoryNotFoundException(path);

                var parent = Path.GetDirectoryName(path);
                if (parent is not null && !Directory.Exists(parent))
                    throw new DirectoryNotFoundException(parent);

                if (disposition == CreateDisposition.Create)
                    CreateDirectoryExclusive(path, options.Path);
                else
                    CreateDirectory(path);

                attributes = FileAttributes.Directory;
            }

            var truncating = disposition is CreateDisposition.Supersede or CreateDisposition.Overwrite or CreateDisposition.OverwriteIf;

            var name = Path.GetFileName(entryPath);
            if (name.Length == 0)
                name = entryPath;

            var linkPath = entryPath == path ? null : entryPath;
            var sharing = HandleSharing | (options.ShareAccess.GetValueOrDefault() & FileShare.Delete);
            const uint deleteAccess = 0x10000;
            const uint genericAll = 0x10000000;

            var renameByHandle = OperatingSystem.IsWindows() && (options.DesiredAccess & (deleteAccess | genericAll)) != 0 && linkPath is null;
            if (attributes.HasValue && attributes.Value.HasFlag(FileAttributes.Directory))
            {
                if (truncating || options.Append)
                    throw new IOException("Cannot open a directory with truncation or append flags.");

                return new LocalHandle(this, root, originalPath, path, name, file: null, append: false, OpenDirectory(path, sharing, renameByHandle), linkPath,
                    shareRelativeRename: options.ShareAccess.HasValue, renameByHandle: renameByHandle);
            }

            var append = options.Append && !truncating && disposition != CreateDisposition.Create;
            var mode = disposition switch
            {
                CreateDisposition.Create => FileMode.CreateNew,
                CreateDisposition.Supersede or CreateDisposition.Overwrite or CreateDisposition.OverwriteIf => FileMode.Create,
                _ when append => FileMode.OpenOrCreate,
                _ => FileMode.Open,
            };
            var readOnly = options.CreateDir || (!options.WriteDataRequested && disposition is CreateDisposition.Create or CreateDisposition.Supersede);

            // Without an SMB request for write access, keep the local disposition's Go behavior.
            var readOnlyHandle = readOnly && (mode == FileMode.Open || !OperatingSystem.IsWindows());
            var streamOptions = new FileStreamOptions { Mode = mode, Access = readOnly && mode == FileMode.Open ? FileAccess.Read : FileAccess.ReadWrite, Share = sharing, BufferSize = 0 };
            if (!OperatingSystem.IsWindows() && mode != FileMode.Open)
                streamOptions.UnixCreateMode = FilePermissions;

            // Keep the original descriptor. Creation can succeed even when the umask excludes subsequent reads.
            var stream = renameByHandle ? OpenWindowsRenameFile(path, streamOptions, options.DesiredAccess) : new FileStream(path, streamOptions);
            var handle = new LocalHandle(this, root, originalPath, path, name, stream, append, linkPath: linkPath, readOnlyHandle: readOnlyHandle,
                shareRelativeRename: options.ShareAccess.HasValue, renameByHandle: renameByHandle);
            if (truncating)
                _openFiles[((IFileIdentity)handle).FileIdentity].Reservation = 0;

            return handle;
        }
    }

    public void Remove(string path, CancellationToken cancellationToken = default)
    {
        lock (_paths)
        {
            var root = Root;
            var fullPath = SharePath(root, path);
            if (fullPath == root)
                throw new UnauthorizedAccessException("The share root cannot be removed.");

            var (_, parent, _) = ResolveSharePath(root, Path.GetDirectoryName(fullPath)!);
            var entry = Path.Combine(parent, Path.GetFileName(fullPath));
            var attributes = GetAttributes(entry);
            if (attributes is FileAttributes link && link.HasFlag(FileAttributes.ReparsePoint))
            {
                if (ResolveRelativeSymbolicLink(root, entry) is null)
                    throw DeniedLink();

                if (OperatingSystem.IsWindows() && link.HasFlag(FileAttributes.Directory))
                    Directory.Delete(entry, recursive: false);
                else
                    File.Delete(entry);
            }
            else if (attributes.HasValue && attributes.Value.HasFlag(FileAttributes.Directory))
            {
                Directory.Delete(entry, recursive: true);
            }
            else if (attributes.HasValue)
            {
                File.Delete(entry);
            }
            else if (!OperatingSystem.IsWindows())
            {
                CheckDirectoryAncestors(parent);
            }
        }
    }

    public void CopyChunk(string sourcePath, long sourceOffset, long destinationOffset, long length, CancellationToken cancellationToken = default)
    {
        lock (_paths)
        {
            var root = Root;
            var originalPath = SharePath(root, sourcePath);
            var path = ResolveSharePath(root, originalPath, checkUnixOpenParents: !OperatingSystem.IsWindows()).TargetPath;
            using var source = File.OpenHandle(path, FileMode.Open, FileAccess.Read, HandleSharing);
            using var destination = File.OpenHandle(path, FileMode.Open, FileAccess.Write, HandleSharing);
            if (length <= 0)
                return;

            var buffer = ArrayPool<byte>.Shared.Rent(65536);
            try
            {
                while (length > 0)
                {
                    var requested = (int)Math.Min(length, 65536);
                    ArgumentOutOfRangeException.ThrowIfNegative(sourceOffset);

                    var (count, readError) = ReadAt(_readFile, source, buffer.AsSpan(0, requested), sourceOffset);

                    // A write of the available prefix takes precedence over the source error.
                    if (count > 0)
                    {
                        ArgumentOutOfRangeException.ThrowIfNegative(destinationOffset);
                        WriteAt(destination, buffer.AsSpan(0, count), destinationOffset, originalPath);
                    }

                    if (readError is not null)
                        ExceptionDispatchInfo.Throw(readError);
                    if (count < requested)
                        throw new EndOfStreamException();

                    sourceOffset += count;
                    destinationOffset += count;
                    length -= count;
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }
    }

    private static string NormalizeRoot(string root)
    {
        ArgumentNullException.ThrowIfNull(root);

        var fullPath = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root.Length == 0 ? "." : root));
        CheckPath(fullPath);
        return fullPath;
    }

    private static void CheckDirectoryAncestors(string path)
    {
        FileAttributes? attributes;
        while ((attributes = GetAttributes(path)) is null)
        {
            var parent = Path.GetDirectoryName(path);
            if (parent is null)
                throw new DirectoryNotFoundException(path);

            path = parent;
        }

        // File.GetAttributes can report a missing path for children of a regular file.
        ThrowIfNotDirectory(path, attributes);
    }

    private static void ThrowIfNotDirectory(string path, FileAttributes? attributes)
    {
        if (!attributes.HasValue || attributes.Value.HasFlag(FileAttributes.Directory))
            return;

        ThrowNotDirectory(path);

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowNotDirectory(string path)
        {
            var message = $"'{path}' is not a directory.";
            if (OperatingSystem.IsWindows())
                throw new DirectoryNotFoundException(message); // Go maps ENOTDIR to ERROR_PATH_NOT_FOUND.

            throw new IOException(message, 20); // Unix ENOTDIR
        }
    }

    private static string SharePath(string root, string path)
    {
        // Go cleans share paths against a virtual slash root, clamping parent traversal there.
        var parts = new List<string>();
        char[] separators = OperatingSystem.IsWindows() ? ['/', '\\'] : ['/'];
        foreach (var part in path.Split(separators, StringSplitOptions.RemoveEmptyEntries))
        {
            if (part == ".")
                continue;

            if (part == "..")
            {
                if (parts.Count != 0)
                    parts.RemoveAt(parts.Count - 1);

                continue;
            }

            ValidatePart(part);
            parts.Add(part);
        }

        var fullPath = root;
        foreach (var part in parts)
            fullPath = Path.Combine(fullPath, part);

        return fullPath;
    }

    private static (string EntryPath, string TargetPath, bool FollowedLink) ResolveSharePath(string root, string fullPath, bool checkUnixOpenParents = false)
    {
        var attributes = CheckPath(root);
        var entry = root;
        var target = root;
        var followedLink = false;
        foreach (var part in fullPath[root.Length..].Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
        {
            // Unix open and mkdir distinguish a missing ancestor from traversal through a file.
            if (checkUnixOpenParents)
                ThrowIfNotDirectory(target, attributes);

            entry = Path.Combine(target, part);
            target = entry;
            attributes = GetAttributes(entry);
            if (attributes.HasValue && attributes.Value.HasFlag(FileAttributes.ReparsePoint))
            {
                if (followedLink)
                    throw DeniedLink();

                target = ResolveRelativeSymbolicLink(root, entry) ?? throw DeniedLink();
                if (checkUnixOpenParents)
                    attributes = GetAttributes(target);

                followedLink = true;
            }
        }

        return (entry, target, followedLink);
    }

    private static System.IO.FileInfo[] PrepareListingPath(string originalPath)
    {
        var current = Path.GetPathRoot(originalPath)!;
        var parts = originalPath[current.Length..].Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries);
        var components = new System.IO.FileInfo[parts.Length];
        for (var i = 0; i < parts.Length; i++)
        {
            current = Path.Combine(current, parts[i]);
            components[i] = new System.IO.FileInfo(current);
        }

        return components;
    }

    private static string RecheckListingPath(string root, string originalPath, System.IO.FileInfo[] components)
    {
        // Reuse the path objects while reading attributes from the filesystem again at each match.
        foreach (var component in components)
        {
            component.Refresh();

            var attributes = component.Attributes;

            // Missing components report -1, which also has the reparse bit set.
            if (attributes == (FileAttributes)(-1) || (attributes & FileAttributes.ReparsePoint) == 0)
                continue;

            if (component.FullName.Length <= root.Length)
                throw DeniedReparsePoint();

            return ResolveSharePath(root, originalPath).TargetPath;
        }

        return originalPath;
    }

    private static string? ResolveRelativeSymbolicLink(string root, string entry)
    {
        if (OperatingSystem.IsWindows() && !IsWindowsSymbolicLink(entry))
            return null;

        var link = new System.IO.FileInfo(entry).LinkTarget;
        return ResolveRelativeLinkTarget(root, Path.GetDirectoryName(entry)!, link);
    }

    private static string? ResolveRelativeLinkTarget(string root, string parentDirectory, string? link)
    {
        if (string.IsNullOrEmpty(link) || Path.IsPathRooted(link))
            return null;

        char[] separators = OperatingSystem.IsWindows() ? ['/', '\\'] : ['/'];

        var target = parentDirectory;
        foreach (var part in link.Split(separators, StringSplitOptions.RemoveEmptyEntries))
        {
            if (GetAttributes(target) is not FileAttributes parent || !parent.HasFlag(FileAttributes.Directory))
                return null;

            if (part == ".")
                continue;

            if (part == "..")
            {
                if (target == root)
                    return null;

                target = Path.GetDirectoryName(target)!;
                continue;
            }

            try
            {
                ValidatePart(part);
            }
            catch (UnauthorizedAccessException)
            {
                return null;
            }

            target = Path.Combine(target, part);
            if (GetAttributes(target) is not FileAttributes attributes || attributes.HasFlag(FileAttributes.ReparsePoint))
                return null;
        }

        if (Path.EndsInDirectorySeparator(link) && GetAttributes(target)?.HasFlag(FileAttributes.Directory) != true)
            return null;

        return target == root ? null : target;
    }

    private static UnauthorizedAccessException DeniedLink() => new UnauthorizedAccessException("The symbolic link does not have an unambiguous in-share target.");

    private static void ValidatePart(string name)
    {
        if (name.AsSpan().IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
            ThrowInvalidComponent();

        if (OperatingSystem.IsWindows())
        {
            var dot = name.IndexOf('.');
            var device = (dot < 0 ? name.AsSpan() : name.AsSpan(0, dot)).TrimEnd(' ');
            var reserved = device.Equals("CON", StringComparison.OrdinalIgnoreCase) || device.Equals("PRN", StringComparison.OrdinalIgnoreCase) || device.Equals("AUX", StringComparison.OrdinalIgnoreCase) ||
                device.Equals("NUL", StringComparison.OrdinalIgnoreCase) ||
                (device.Length == 4 && (device[..3].Equals("COM", StringComparison.OrdinalIgnoreCase) || device[..3].Equals("LPT", StringComparison.OrdinalIgnoreCase)) && "0123456789¹²³".Contains(device[3])) ||
                device.Equals("CONIN$", StringComparison.OrdinalIgnoreCase) ||
                device.Equals("CONOUT$", StringComparison.OrdinalIgnoreCase);
            if (reserved || name.EndsWith('.') || name.EndsWith(' '))
                ThrowInvalidComponent();
        }

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowInvalidComponent() => throw new UnauthorizedAccessException("Invalid share path component.");
    }

    private static FileAttributes? CheckPath(string path, bool requireDirectoryAncestors = false)
    {
        // Walk from the filesystem root so the configured root and its parents are also checked.
        var volume = Path.GetPathRoot(path)!;
        var current = volume;
        FileAttributes? attributes = FileAttributes.Directory;
        foreach (var part in path[volume.Length..].Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
        {
            if (requireDirectoryAncestors)
                ThrowIfNotDirectory(current, attributes);

            current = Path.Combine(current, part);
            attributes = GetAttributes(current);
            if (attributes.HasValue && attributes.Value.HasFlag(FileAttributes.ReparsePoint))
                throw DeniedReparsePoint();
        }

        return attributes;
    }

    private static UnauthorizedAccessException DeniedReparsePoint() => new UnauthorizedAccessException("Share paths cannot open links or reparse points.");

    private static FileAttributes? GetAttributes(string path)
    {
        try
        {
            return File.GetAttributes(path);
        }
        catch (FileNotFoundException)
        {
            return null;
        }
        catch (DirectoryNotFoundException)
        {
            return null;
        }
    }

    private static void CreateDirectory(string path)
    {
        if (OperatingSystem.IsWindows())
            Directory.CreateDirectory(path);
        else
            Directory.CreateDirectory(path, DirectoryPermissions);
    }

    private static void CreateDirectoryExclusive(string path, string sharePath)
    {
        var windows = OperatingSystem.IsWindows();
        var created = windows ? CreateDirectoryWindows(ExtendedWindowsPath(path, 248), IntPtr.Zero) : MkdirUnix(path, (uint)DirectoryPermissions) == 0;
        if (created)
            return;

        var error = Marshal.GetLastPInvokeError();
        if (windows ? error is 80 or 183 : error == 17)
            throw new ObjectNameCollisionException(sharePath);

        var cause = new Win32Exception(error);
        if (windows ? error is 2 or 3 : error == 2)
            throw new DirectoryNotFoundException(path, cause);
        if (windows ? error == 5 : error is 1 or 13)
            throw new UnauthorizedAccessException(path, cause);

        throw new IOException($"Cannot create directory '{path}'.", cause);
    }

    private static void WriteAt(SafeFileHandle file, ReadOnlySpan<byte> buffer, long offset, string path)
    {
        try
        {
            RandomAccess.Write(file, buffer, offset);
        }
        catch (ArgumentOutOfRangeException error) when (OperatingSystem.IsLinux() && error.ParamName == "value")
        {
            throw FileTooLarge("write", path);
        }
    }

    // On Linux the runtime translates EFBIG to a file-length argument exception.
    private static IOException FileTooLarge(string operation, string path) => new IOException($"{operation} {path}: file too large", 27);

    private static (int Count, Exception? Error) ReadAt(FileRead readFile, SafeFileHandle file, Span<byte> buffer, long offset)
    {
        var read = 0;
        while (!buffer.IsEmpty)
        {
            int count;
            try
            {
                count = readFile(file, buffer, offset + read);
            }
            catch (Exception error) when (read > 0 && error is (IOException or UnauthorizedAccessException or ObjectDisposedException or ArgumentOutOfRangeException))
            {
                return (read, error);
            }

            if (count == 0)
                break;

            read += count;
            buffer = buffer[count..];
        }

        return (read, null);
    }

    private static SafeFileHandle OpenDirectory(string path, FileShare sharing = HandleSharing, bool deleteAccess = false)
    {
        if (OperatingSystem.IsWindows())
        {
            const uint genericRead = 0x80000000;
            const uint openExisting = 3;
            const uint backupSemantics = 0x02000000;

            var directory = CreateFile(ExtendedWindowsPath(path), genericRead | (deleteAccess ? 0x10000u : 0), sharing, IntPtr.Zero, openExisting, backupSemantics, IntPtr.Zero);
            if (!directory.IsInvalid)
                return directory;

            var error = new Win32Exception(Marshal.GetLastPInvokeError());
            directory.Dispose();
            throw new IOException(error.Message, error);
        }

        // File.OpenHandle rejects directory descriptors on Unix.
        var closeOnExec = OperatingSystem.IsLinux() ? 0x80000 : OperatingSystem.IsMacOS() ? 0x1000000 : 0;
        var descriptor = OpenUnix(path, closeOnExec);
        if (descriptor < 0)
        {
            var error = new Win32Exception(Marshal.GetLastPInvokeError());
            throw new IOException(error.Message, error);
        }

        return new SafeFileHandle(descriptor, ownsHandle: true);
    }

    private static object? GetFileIdentity(SafeFileHandle handle)
    {
        if (OperatingSystem.IsWindows())
        {
            const int fileIdInfo = 18;
            return GetWindowsFileId(handle, fileIdInfo, out var identity, 24) && (identity.Low != 0 || identity.High != 0) ? identity : null;
        }

        return ReadUnixEntry(handle, "")?.Identity is { Inode: not 0 } unixIdentity ? unixIdentity : null;
    }

    // The BCL does not expose Unix device/inode identity or the size of a directory
    // by path. Use no-follow stat relative to the listing directory for fresh metadata.
    private static UnixEntry? ReadUnixEntry(SafeFileHandle? directory, string path)
    {
        var linux = OperatingSystem.IsLinux();
        var descriptor = directory is null ? (linux ? -100 : -2) : (int)directory.DangerousGetHandle();
        if (linux)
        {
            const int emptyPath = 0x1000;
            try
            {
                if (Statx(descriptor, path, LinuxAtSymlinkNoFollow | emptyPath, LinuxStatxBasicStats, out var stat) == 0)
                    return stat.ToEntry();
            }
            catch (EntryPointNotFoundException)
            {
            } // Older libc versions may lack statx.
        }
        else if (OperatingSystem.IsMacOS())
        {
            const int noFollow = 0x20;

            var x64 = RuntimeInformation.ProcessArchitecture == Architecture.X64;
            DarwinStat stat;
            int result;
            if (path.Length == 0)
                result = x64 ? FStatDarwinX64(descriptor, out stat) : FStatDarwinArm64(descriptor, out stat);
            else
                result = x64 ? FStatAtDarwinX64(descriptor, path, out stat, noFollow) : FStatAtDarwinArm64(descriptor, path, out stat, noFollow);

            if (result == 0)
                return new UnixEntry(new UnixIdentity(stat.Device, 0, stat.Inode), stat.Mode, stat.Size, stat.ModifiedSeconds, stat.ModifiedNanoseconds);
        }

        return null;
    }

    private static UnixEntry? ReadLinuxEntry(SafeFileHandle directory, byte[] name) => Statx(directory, name, LinuxAtSymlinkNoFollow, LinuxStatxBasicStats, out var stat) == 0 ? stat.ToEntry() : null;

    private static bool IsWindowsSymbolicLink(string path)
    {
        const uint openExisting = 3;
        const uint openReparsePoint = 0x00200000;
        const uint backupSemantics = 0x02000000;
        const int fileAttributeTagInfo = 9;
        const uint symbolicLinkTag = 0xa000000c;

        using var handle = CreateFile(path, 0, FileShare.ReadWrite | FileShare.Delete, IntPtr.Zero, openExisting, openReparsePoint | backupSemantics, IntPtr.Zero);
        return !handle.IsInvalid && GetFileInformationByHandleEx(handle, fileAttributeTagInfo, out var tagInfo, 8) && tagInfo.Tag == symbolicLinkTag;
    }

    private static void RenameSameWindowsPath(string path)
    {
        // Directory.Move rejects identical paths before NTFS can check delete sharing.
        path = ExtendedWindowsPath(path);
        const uint moveFileReplaceExisting = 1;
        if (!MoveFileEx(path, path, moveFileReplaceExisting))
            Marshal.ThrowExceptionForHR(Marshal.GetHRForLastWin32Error(), new IntPtr(-1));
    }

    private static string ExtendedWindowsPath(string path, int legacyLimit = 260)
    {
        // Use the extended form of long absolute paths regardless of the process's long-path policy.
        if (path.Length < legacyLimit || path.StartsWith(@"\\?\", StringComparison.Ordinal) || path.StartsWith(@"\\.\", StringComparison.Ordinal))
            return path;

        return path.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\?\UNC\" + path[2..] : @"\\?\" + path;
    }

    private static void MoveUnixDirectory(string path, string destination)
    {
        if (RenameUnix(path, destination) == 0)
            return;

        var error = Marshal.GetLastPInvokeError();
        if (error == 2)
            throw new DirectoryNotFoundException(path);
        if (error == 17 || error == (OperatingSystem.IsMacOS() ? 66 : 39))
            throw new ObjectNameCollisionException(destination);

        var inner = new Win32Exception(error);
        throw new IOException(inner.Message, inner);
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string path, uint access, FileShare share, IntPtr security, uint creation, uint flags, IntPtr template);

    [DllImport("kernel32.dll", EntryPoint = "MoveFileExW", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool MoveFileEx(string source, string destination, uint flags);

    [DllImport("kernel32.dll", EntryPoint = "CreateDirectoryW", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateDirectoryWindows(string path, IntPtr security);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int informationClass, out FileAttributeTagInfo tagInfo, uint size);

    [DllImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetWindowsFileId(SafeFileHandle handle, int informationClass, out WindowsFileId fileId, uint size);

    [DllImport("libc", EntryPoint = "open", SetLastError = true)]
    private static extern int OpenUnix([MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags);

    [DllImport("libc", EntryPoint = "mkdir", SetLastError = true)]
    private static extern int MkdirUnix([MarshalAs(UnmanagedType.LPUTF8Str)] string path, uint mode);

    [DllImport("libc", EntryPoint = "statx")]
    private static extern int Statx(int descriptor, [MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags, uint mask, out LinuxStatx result);

    [DllImport("libc", EntryPoint = "statx")]
    private static extern int Statx(SafeFileHandle directory, byte[] name, int flags, uint mask, out LinuxStatx result);

    [DllImport("libc", EntryPoint = "fstat$INODE64")]
    private static extern int FStatDarwinX64(int descriptor, out DarwinStat result);

    [DllImport("libc", EntryPoint = "fstat")]
    private static extern int FStatDarwinArm64(int descriptor, out DarwinStat result);

    [DllImport("libc", EntryPoint = "fstatat$INODE64")]
    private static extern int FStatAtDarwinX64(int descriptor, [MarshalAs(UnmanagedType.LPUTF8Str)] string path, out DarwinStat result, int flags);

    [DllImport("libc", EntryPoint = "fstatat")]
    private static extern int FStatAtDarwinArm64(int descriptor, [MarshalAs(UnmanagedType.LPUTF8Str)] string path, out DarwinStat result, int flags);

    [DllImport("libc", EntryPoint = "rename", SetLastError = true)]
    private static extern int RenameUnix([MarshalAs(UnmanagedType.LPUTF8Str)] string path, [MarshalAs(UnmanagedType.LPUTF8Str)] string destination);

    private static FileInfo Describe(string name, long length, bool directory, DateTimeOffset lastWrite) => Describe(name, length, directory, lastWrite, LocalFileTimes.FromDateTimeOffset(lastWrite));

    private static FileInfo Describe(string name, long length, bool directory, FiletimeTimestamp lastWrite)
    {
        lastWrite.TryToDateTimeOffset(out var projected);
        return Describe(name, length, directory, projected, lastWrite);
    }

    private static FileInfo Describe(string name, long length, bool directory, DateTimeOffset lastWrite, FiletimeTimestamp exactLastWrite)
    {
        var localWrite = lastWrite.ToLocalTime();
        return new FileInfo(name, length, directory, 0, localWrite, localWrite, localWrite, DateTimeOffset.Now)
        {
            CreationTimestamp = exactLastWrite,
            LastAccessTimestamp = exactLastWrite,
            LastWriteTimestamp = exactLastWrite,
        };
    }

    // Hard links and multiple SMB opens share the outstanding logical reservation.
    private sealed class OpenFile
    {
        public int Handles { get; set; }
        public long Reservation { get; set; }
    }

    private sealed class LocalHandle : IReadResultHandle, ISetInfoer, IFileAllocation, IRenamer, IFileIdentity
    {
        private readonly LocalBackend _backend;
        private readonly OpenFile? _openFile;
        private readonly object? _fileIdentity;
        private readonly string _root;
        private readonly string _originalPath;
        private readonly string _path;
        private readonly string _name;
        private readonly FileStream? _file;
        private readonly bool _append;
        private readonly SafeFileHandle? _directory;
        private readonly string? _linkPath;
        private readonly bool _readOnlyHandle;
        private readonly bool _shareRelativeRename;
        private readonly bool _renameByHandle;

        private volatile bool _closed;

        object IFileIdentity.FileIdentity => _fileIdentity ?? _path;

        public LocalHandle(
            LocalBackend backend,
            string root,
            string originalPath,
            string path,
            string name,
            FileStream? file,
            bool append,
            SafeFileHandle? directory = null,
            string? linkPath = null,
            bool readOnlyHandle = false,
            bool shareRelativeRename = false,
            bool renameByHandle = false)
        {
            _backend = backend;
            _root = root;
            _originalPath = originalPath;
            _path = path;
            _name = name;
            _file = file;
            _append = append;
            _directory = directory;
            _linkPath = linkPath;
            _readOnlyHandle = readOnlyHandle;
            _shareRelativeRename = shareRelativeRename;
            _renameByHandle = renameByHandle;
            if (file is not null)
            {
                _fileIdentity = GetFileIdentity(file.SafeFileHandle) ?? path;
                if (!backend._openFiles.TryGetValue(_fileIdentity, out _openFile))
                    backend._openFiles.Add(_fileIdentity, _openFile = new OpenFile());

                _openFile.Handles++;
            }
        }

        public int Read(long offset, Span<byte> buffer, CancellationToken cancellationToken) => ReadWithResult(offset, buffer, cancellationToken).BytesRead;

        public HandleReadResult ReadWithResult(long offset, Span<byte> buffer, CancellationToken cancellationToken)
        {
            CheckOffset(offset, "readat");
            if (buffer.IsEmpty)
                return default;

            CheckOpen("read");
            if (_file is null && !OperatingSystem.IsLinux() && !OperatingSystem.IsWindows())
                ThrowDirectoryRead();

            try
            {
                var (count, readError) = ReadAt(_backend._readFile, _file?.SafeFileHandle ?? _directory!, buffer, offset);
                if (readError is not null)
                    ThrowPartialRead(count, readError);

                return new HandleReadResult(count, count < buffer.Length);
            }
            catch (IOException error) when (_file is null && error is not HandleIoException)
            {
                throw DirectoryIoError("read", error);
            }

            [DoesNotReturn]
            [MethodImpl(MethodImplOptions.NoInlining)]
            static void ThrowDirectoryRead() => throw new IOException("Cannot read a directory as a file.");

            [DoesNotReturn]
            [MethodImpl(MethodImplOptions.NoInlining)]
            static void ThrowPartialRead(int count, Exception error) => throw new HandleIoException(count, error);
        }

        public int Write(long offset, ReadOnlySpan<byte> buffer, CancellationToken cancellationToken)
        {
            if (_append)
                ThrowAppendWrite();

            CheckOffset(offset, "writeat");
            if (buffer.IsEmpty)
                return 0;

            CheckOpen("write");
            if (_readOnlyHandle || (_file is null && !OperatingSystem.IsLinux() && !OperatingSystem.IsWindows()))
                throw ReadOnlyHandleError("write", 9); // EBADF

            try
            {
                WriteAt(_file?.SafeFileHandle ?? _directory!, buffer, offset, _originalPath);
                return buffer.Length;
            }
            catch (UnauthorizedAccessException error) when (_file is null && OperatingSystem.IsWindows())
            {
                throw new UnauthorizedAccessException(IoMessage("write", error), error);
            }
            catch (UnauthorizedAccessException error) when (_file is null && error.InnerException is IOException nativeError)
            {
                // On Linux the runtime wraps EBADF from the read-only directory descriptor.
                throw DirectoryIoError("write", nativeError);
            }
            catch (IOException error) when (_file is null)
            {
                throw DirectoryIoError("write", error);
            }

            [DoesNotReturn]
            [MethodImpl(MethodImplOptions.NoInlining)]
            static void ThrowAppendWrite() => throw new IOException("Invalid use of write at offset on a file opened for append.");
        }

        public void Flush(CancellationToken cancellationToken)
        {
            lock (_backend._paths)
            {
                cancellationToken.ThrowIfCancellationRequested();
                CheckOpen("flush");
                if (!_readOnlyHandle)
                    _file?.Flush(flushToDisk: true);
            }
        }

        public void Close(CancellationToken cancellationToken)
        {
            lock (_backend._paths)
            {
                CheckOpen("close");
                _closed = true;
                if (_openFile is not null && --_openFile.Handles == 0)
                    _backend._openFiles.Remove(_fileIdentity!);

                _file?.Dispose();
                _directory?.Dispose();
            }
        }

        public FileInfo Stat(CancellationToken cancellationToken)
        {
            lock (_backend._paths)
            {
                if (OperatingSystem.IsWindows())
                    CheckOpen("GetFileType", 6); // ERROR_INVALID_HANDLE in Go's closed-file Stat.
                else
                    CheckOpen("stat");

                if (_file is not null)
                {
                    var handle = _file.SafeFileHandle;
                    var info = Describe(_name, RandomAccess.GetLength(handle), false, LocalFileTimes.ReadModifiedTime(handle));
                    return _openFile!.Reservation > info.Size ? info with { AllocationSize = _openFile.Reservation } : info;
                }

                var size = OperatingSystem.IsWindows() ? 0 : RandomAccess.GetLength(_directory!);
                return Describe(_name, size, true, LocalFileTimes.ReadModifiedTime(_directory!));
            }
        }

        public void SetAllocationSize(long size, CancellationToken cancellationToken)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(size);
            lock (_backend._paths)
            {
                cancellationToken.ThrowIfCancellationRequested();
                CheckOpen("allocate");
                if (_file is null || _readOnlyHandle)
                    throw ReadOnlyHandleError("allocate", 9);

                SetLocalAllocation(_file.SafeFileHandle, size);
                _openFile!.Reservation = size;
            }
        }

        public void SetInfo(SetInfoRequest request, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(request);
            lock (_backend._paths)
            {
                if (request.EndOfFile is long length)
                {
                    CheckOpen("truncate");
                    if (_file is null || _readOnlyHandle)
                        throw ReadOnlyHandleError("truncate", 22); // EINVAL

                    try
                    {
                        var shrinksReservation = _openFile!.Reservation != 0 && length < RandomAccess.GetLength(_file.SafeFileHandle);
                        RandomAccess.SetLength(_file.SafeFileHandle, length);
                        if (shrinksReservation)
                            _openFile.Reservation = 0;
                    }
                    catch (ArgumentOutOfRangeException error) when (OperatingSystem.IsLinux() && length >= 0 && error.ParamName == "value")
                    {
                        throw FileTooLarge("truncate", _originalPath);
                    }
                }

                if (request.CreationTimestamp.HasValue || request.LastAccessTimestamp.HasValue || request.LastWriteTimestamp.HasValue || request.CreationTime.HasValue ||
                    request.LastAccessTime.HasValue || request.LastWriteTime.HasValue)
                {
                    CheckPath(_path);

                    var handle = _closed ? null : _file?.SafeFileHandle ?? _directory;
                    var isDirectory = _closed && OperatingSystem.IsWindows() ? File.GetAttributes(_path).HasFlag(FileAttributes.Directory) : _file is null;
                    LocalFileTimes.Set(_path, handle, isDirectory, request);
                }

                if ((request.Attributes.GetValueOrDefault() & 0x02) != 0)
                {
                    // File.SetUnixFileMode treats a regular-file ancestor as a missing path.
                    CheckPath(_path, requireDirectoryAncestors: !OperatingSystem.IsWindows());
                    if (OperatingSystem.IsWindows())
                        File.SetAttributes(_path, File.GetAttributes(_path) | FileAttributes.ReadOnly);
                    else
                        File.SetUnixFileMode(_path, UnixFileMode.UserRead);
                }
            }
        }

        public void Rename(string newPath, bool replaceIfExists, CancellationToken cancellationToken)
        {
            lock (_backend._paths)
            {
                if (_path == _root)
                    throw new UnauthorizedAccessException("The share root cannot be renamed.");

                var destinationName = Path.GetFileName(newPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
                if (destinationName is "" or "." or "..")
                    throw new UnauthorizedAccessException("Invalid destination name.");

                ValidatePart(destinationName);

                var source = _linkPath ?? _path;
                var parent = Path.GetDirectoryName(source)!;
                CheckPath(parent);
                if (_linkPath is null)
                    CheckPath(source);
                else if (ResolveRelativeSymbolicLink(_root, source) != _path)
                    throw DeniedLink();

                var destination = _shareRelativeRename ? SharePath(_root, newPath) : Path.Combine(parent, destinationName);
                if (destination == _root)
                    throw new UnauthorizedAccessException("The share root cannot be replaced.");
                if (source != destination)
                    CheckPath(destination);

                var attributes = GetAttributes(destination);
                if (!replaceIfExists && attributes.HasValue)
                    throw new ObjectNameCollisionException(newPath);

                if (!OperatingSystem.IsWindows() && (attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == FileAttributes.Directory)
                {
                    // Go's os.Rename rejects an existing directory, even when empty. The source
                    // lookup takes precedence, and two spellings of the same directory may rename it.
                    File.GetAttributes(source);
                    if (source == destination || ReadUnixEntry(null, source)?.Identity is not { } sourceId || sourceId != ReadUnixEntry(null, destination)?.Identity)
                        throw new ObjectNameCollisionException(newPath);
                }

                if (_renameByHandle && !_closed)
                {
                    RenameWindowsHandle(_file?.SafeFileHandle ?? _directory!, destination, replaceIfExists);
                    return;
                }

                if (source == destination)
                {
                    // A previous rename can leave this file ID open after its original path disappears.
                    File.GetAttributes(source);
                    if (OperatingSystem.IsWindows() && _linkPath is null)
                        RenameSameWindowsPath(source);

                    return;
                }

                // After close, the original path may identify a different kind of entry.
                var isDirectory = _closed ? File.GetAttributes(source).HasFlag(FileAttributes.Directory) : _file is null;
                if (_linkPath is not null && !OperatingSystem.IsWindows())
                {
                    MoveUnixDirectory(source, destination);
                }
                else if (!isDirectory)
                {
                    File.Move(source, destination, replaceIfExists);
                }
                else
                {
                    if (replaceIfExists && !OperatingSystem.IsWindows())
                        MoveUnixDirectory(source, destination);
                    else
                        Directory.Move(source, destination);
                }
            }
        }

        public IEnumerable<FileInfo> Enumerate(string pattern, CancellationToken cancellationToken) => Enumerate(FilePattern.FromString(pattern));

        public IEnumerable<FileInfo> EnumerateBytes(ReadOnlySpan<byte> pattern, CancellationToken cancellationToken) => Enumerate(new FilePattern(pattern.ToArray()));

        private IEnumerable<FileInfo> Enumerate(FilePattern pattern)
        {
            SafeFileHandle? listingDirectory = null;

            var snapshot = new List<ListingEntry>();
            var needsByteNames = false;
            string directoryPath;
            UnixIdentity? directoryIdentity = null;
            System.IO.FileInfo[]? pathComponents = null;

            try
            {
                lock (_backend._paths)
                {
                    (_, directoryPath, var followedLink) = ResolveSharePath(_root, _originalPath);
                    IEnumerator<ListingEntry?> scan;

                    try
                    {
                        scan = new FileSystemEnumerable<ListingEntry?>(directoryPath, SnapshotEntry, new EnumerationOptions { AttributesToSkip = 0, IgnoreInaccessible = false }).GetEnumerator();
                    }
                    catch (DirectoryNotFoundException) when (!OperatingSystem.IsWindows())
                    {
                        // The BCL uses the same exception for ENOENT and ENOTDIR.
                        CheckDirectoryAncestors(directoryPath);
                        throw;
                    }

                    using var entries = scan;
                    if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
                    {
                        // A trailing separator requires a directory even if the path changed after opening the scan.
                        var pathWithSeparator = Path.EndsInDirectorySeparator(directoryPath) ? directoryPath : directoryPath + Path.DirectorySeparatorChar;
                        listingDirectory = OpenDirectory(pathWithSeparator);
                        directoryIdentity = ReadUnixEntry(listingDirectory, "")?.Identity;
                        if (directoryIdentity.HasValue && !followedLink)
                            pathComponents = PrepareListingPath(_originalPath);
                    }

                    while (entries.MoveNext())
                    {
                        if (entries.Current is { } entry)
                            snapshot.Add(entry);
                    }

                    if (needsByteNames)
                        SnapshotLinuxByteNames();
                }

                if (needsByteNames)
                {
                    // Compute each sort key once. The terminal zero in a native key sorts before any name byte.
                    snapshot = snapshot.OrderBy(entry => entry.NativeName ?? Encoding.UTF8.GetBytes(entry.Name + "\0"), Comparer<byte[]>.Create(static (a, b) => a.AsSpan().SequenceCompareTo(b))).ToList();
                }
                else
                {
                    snapshot.Sort(static (left, right) => Utf8StringOrder.Compare(left.Name, right.Name));
                }

                foreach (var entry in snapshot)
                {
                    if (!pattern.IsEmpty)
                    {
                        var matched = entry.NativeName is { } bytes ? pattern.Matches(bytes.AsSpan(0, bytes.Length - 1)) : pattern.Matches(entry.Name);
                        if (!matched)
                            continue;
                    }

                    FileInfo result;
                    if (directoryIdentity.HasValue)
                    {
                        UnixEntry? current;
                        lock (_backend._paths)
                        {
                            // The original share path may have been redirected or replaced while the iterator was suspended.
                            var currentPath = pathComponents is null ? ResolveSharePath(_root, _originalPath).TargetPath : RecheckListingPath(_root, _originalPath, pathComponents);
                            if (currentPath != directoryPath || ReadUnixEntry(null, currentPath)?.Identity != directoryIdentity)
                                yield break;

                            current = entry.NativeName is { } rawName ? ReadLinuxEntry(listingDirectory!, rawName) : ReadUnixEntry(listingDirectory, entry.Name);
                            if (current is { IsLink: true } && !IsVisibleLink(entry))
                                continue;
                        }

                        if (current is not { } info)
                            continue;

                        result = Describe(entry.Name, info.Size, info.IsDirectory, info.LastWrite);
                    }
                    else
                    {
                        result = Describe(entry.Name, entry.Size, entry.IsDirectory, entry.LastWrite);
                    }

                    yield return entry.NativeName is { } raw ? result.WithUtf8Name(raw.AsSpan(0, raw.Length - 1)) : result;
                }
            }
            finally
            {
                listingDirectory?.Dispose();
            }

            ListingEntry? SnapshotEntry(ref FileSystemEntry entry)
            {
                // The BCL decodes before exposing FileName. Native enumeration distinguishes literal U+FFFD
                // from invalid UTF-8 and recovers the bytes required by the descriptor-relative metadata lookup.
                if (OperatingSystem.IsLinux() && directoryIdentity.HasValue && entry.FileName.Contains('\uFFFD'))
                {
                    needsByteNames = true;
                    return null;
                }

                var link = (entry.Attributes & FileAttributes.ReparsePoint) != 0;
                if (link && ResolveRelativeSymbolicLink(_root, entry.ToFullPath()) is null)
                    return null;

                // Windows stores metadata in each directory record. Unix reads metadata
                // relative to the open directory as each matching entry is yielded.
                var entryName = entry.FileName.ToString();
                return !directoryIdentity.HasValue ? new ListingEntry(entryName, entry.Length, entry.LastWriteTimeUtc.UtcDateTime, entry.IsDirectory && !link) : new ListingEntry(entryName);
            }

            bool IsVisibleLink(ListingEntry entry)
            {
                return entry.NativeName is { } name
                    ? ResolveRelativeLinkTarget(_root, directoryPath, LinuxDirectoryNames.ReadLink(listingDirectory!, name)) is not null
                    : ResolveRelativeSymbolicLink(_root, Path.Combine(directoryPath, entry.Name)) is not null;
            }

            void SnapshotLinuxByteNames()
            {
                foreach (var nativeName in LinuxDirectoryNames.Read(listingDirectory!))
                {
                    var bytes = nativeName.AsSpan(0, nativeName.Length - 1);
                    if (Utf8.IsValid(bytes) && bytes.IndexOf("�"u8) < 0)
                        continue;

                    var entry = new ListingEntry(nativeName);
                    if (ReadLinuxEntry(listingDirectory!, nativeName) is { IsLink: true } && !IsVisibleLink(entry))
                        continue;

                    snapshot.Add(entry);
                }
            }
        }

        private void CheckOffset(long offset, string operation)
        {
            if (offset >= 0)
                return;

            if (OperatingSystem.IsLinux() || OperatingSystem.IsWindows())
                ThrowNegativeOffset(offset, operation, _originalPath);

            ArgumentOutOfRangeException.ThrowIfNegative(offset);

            [DoesNotReturn]
            [MethodImpl(MethodImplOptions.NoInlining)]
            static void ThrowNegativeOffset(long offset, string operation, string path) => throw new ArgumentOutOfRangeException(nameof(offset), offset, $"{operation} {path}: negative offset");
        }

        private IOException DirectoryIoError(string operation, IOException error) => new IOException(IoMessage(operation, error), error.HResult);

        private UnauthorizedAccessException ReadOnlyHandleError(string operation, int errno)
        {
            if (!_readOnlyHandle || !OperatingSystem.IsLinux())
                return new UnauthorizedAccessException("The handle is read-only.");

            // The managed stream can be writable even when Go would open it with O_RDONLY.
            var error = new Win32Exception(errno);
            return new UnauthorizedAccessException(IoMessage(operation, error), error);
        }

        private string IoMessage(string operation, Exception error) => $"{operation} {_originalPath}: {error.Message}";

        private void CheckOpen(string operation, int? nativeErrorCode = null)
        {
            if (_closed)
                ThrowClosed(this, operation, nativeErrorCode);

            [DoesNotReturn]
            [MethodImpl(MethodImplOptions.NoInlining)]
            static void ThrowClosed(LocalHandle handle, string operation, int? nativeErrorCode) => throw new LocalHandleClosedException(handle.GetType().FullName!, operation, handle._originalPath, nativeErrorCode);
        }

        // Use one reference per entry. Only names requiring native lookup carry a nul-terminated byte array.
        private readonly record struct ListingEntry
        {
            public object NameValue { get; init; }
            public long Size { get; init; }
            public DateTime LastWrite { get; init; }
            public bool IsDirectory { get; init; }

            public string Name => NameValue as string ?? "";
            public byte[]? NativeName => NameValue as byte[];

            public ListingEntry(object nameValue, long size = 0, DateTime lastWrite = default, bool isDirectory = false)
            {
                NameValue = nameValue;
                Size = size;
                LastWrite = lastWrite;
                IsDirectory = isDirectory;
            }
        }
    }

    private readonly record struct UnixIdentity
    {
        public uint DeviceMajor { get; init; }
        public uint DeviceMinor { get; init; }
        public ulong Inode { get; init; }

        public UnixIdentity(uint deviceMajor, uint deviceMinor, ulong inode)
        {
            DeviceMajor = deviceMajor;
            DeviceMinor = deviceMinor;
            Inode = inode;
        }
    }

    private readonly record struct UnixEntry
    {
        public UnixIdentity Identity { get; init; }
        public ushort Mode { get; init; }
        public long Size { get; init; }
        public long ModifiedSeconds { get; init; }
        public long ModifiedNanoseconds { get; init; }

        public bool IsDirectory => (Mode & 0xf000) == 0x4000;
        public bool IsLink => (Mode & 0xf000) == 0xa000;
        public FiletimeTimestamp LastWrite => new FiletimeTimestamp(ModifiedSeconds, (int)ModifiedNanoseconds);

        public UnixEntry(UnixIdentity identity, ushort mode, long size, long modifiedSeconds, long modifiedNanoseconds)
        {
            Identity = identity;
            Mode = mode;
            Size = size;
            ModifiedSeconds = modifiedSeconds;
            ModifiedNanoseconds = modifiedNanoseconds;
        }
    }

    [StructLayout(LayoutKind.Explicit, Size = 256)]
    private struct LinuxStatx
    {
        [FieldOffset(0x1c)] public ushort Mode;
        [FieldOffset(0x20)] public ulong Inode;
        [FieldOffset(0x28)] public long Size;
        [FieldOffset(0x70)] public long ModifiedSeconds;
        [FieldOffset(0x78)] public uint ModifiedNanoseconds;
        [FieldOffset(0x88)] public uint DeviceMajor;
        [FieldOffset(0x8c)] public uint DeviceMinor;

        public readonly UnixEntry ToEntry() => new UnixEntry(new UnixIdentity(DeviceMajor, DeviceMinor, Inode), Mode, Size, ModifiedSeconds, ModifiedNanoseconds);
    }

    [StructLayout(LayoutKind.Explicit, Size = 144)]
    private struct DarwinStat
    {
        [FieldOffset(0)] public uint Device;
        [FieldOffset(4)] public ushort Mode;
        [FieldOffset(8)] public ulong Inode;
        [FieldOffset(48)] public long ModifiedSeconds;
        [FieldOffset(56)] public long ModifiedNanoseconds;
        [FieldOffset(96)] public long Size;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileAttributeTagInfo
    {
        public uint Attributes;
        public uint Tag;
    }

    [StructLayout(LayoutKind.Sequential)]
    private readonly record struct WindowsFileId
    {
        public ulong VolumeSerialNumber { get; init; }
        public ulong Low { get; init; }
        public ulong High { get; init; }

        public WindowsFileId(ulong volumeSerialNumber, ulong low, ulong high)
        {
            VolumeSerialNumber = volumeSerialNumber;
            Low = low;
            High = high;
        }
    }
}
