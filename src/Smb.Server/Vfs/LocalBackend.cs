using System.Buffers;
using System.ComponentModel;
using System.IO.Enumeration;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Smb.Server.Vfs;

/// <summary>A local share backed by ordinary files and directories.</summary>
/// <remarks>Keep the share tree under trusted local administration. Existing files and directories
/// can be opened through a relative symbolic link to an ordinary target within the share.
/// A local process with write access can change paths independently of share synchronization.</remarks>
public sealed class LocalBackend : IBackend, IRemover, IMkdirer, ICopier
{
    private const FileShare HandleSharing = FileShare.ReadWrite | FileShare.Delete;
    private const UnixFileMode FilePermissions = UnixFileMode.UserRead | UnixFileMode.UserWrite |
        UnixFileMode.GroupRead | UnixFileMode.OtherRead;
    private const UnixFileMode DirectoryPermissions = FilePermissions | UnixFileMode.UserExecute |
        UnixFileMode.GroupExecute | UnixFileMode.OtherExecute;
    private readonly object _paths = new();

    public LocalBackend(string root)
    {
        Root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root.Length == 0 ? "." : root));
        CheckPath(Root);
    }

    public string Root { get; }

    public IHandle Open(OpenOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        lock (_paths)
        {
            string originalPath = SharePath(options.Path);
            var (entryPath, path, followedLink) = ResolveSharePath(originalPath);
            var disposition = (CreateDisposition)options.Disposition;
            FileAttributes? attributes = GetAttributes(path);
            if (followedLink && (attributes is null || options.Append ||
                disposition is not (CreateDisposition.Open or CreateDisposition.OpenIf)))
                throw new UnauthorizedAccessException("Symbolic link paths support opening existing files and directories.");

            if (options.CreateDir && attributes is null)
            {
                string? parent = Path.GetDirectoryName(path);
                if (parent is not null && !Directory.Exists(parent))
                    throw new DirectoryNotFoundException(parent);
                CreateDirectory(path);
                attributes = FileAttributes.Directory;
            }

            bool truncating = disposition is CreateDisposition.Supersede or CreateDisposition.Overwrite
                or CreateDisposition.OverwriteIf;
            if (disposition == CreateDisposition.Create && attributes.HasValue)
                throw new ObjectNameCollisionException(options.Path);

            string name = Path.GetFileName(entryPath);
            if (name.Length == 0)
                name = entryPath;
            string? linkPath = entryPath == path ? null : entryPath;
            if (attributes.HasValue && attributes.Value.HasFlag(FileAttributes.Directory))
            {
                if (truncating || options.Append)
                    throw new IOException("Cannot open a directory with truncation or append flags.");
                return new LocalHandle(this, originalPath, path, name, file: null, append: false, OpenDirectory(path), linkPath);
            }

            bool append = options.Append && !truncating && disposition != CreateDisposition.Create;
            FileMode mode = disposition switch
            {
                CreateDisposition.Create => FileMode.CreateNew,
                CreateDisposition.Supersede or CreateDisposition.Overwrite or CreateDisposition.OverwriteIf => FileMode.Create,
                _ when append => FileMode.OpenOrCreate,
                _ => FileMode.Open
            };
            bool readOnly = options.CreateDir || disposition is CreateDisposition.Create or CreateDisposition.Supersede;
            var streamOptions = new FileStreamOptions
            {
                Mode = mode,
                Access = FileAccess.ReadWrite,
                Share = HandleSharing,
                BufferSize = 0
            };
            if (!OperatingSystem.IsWindows() && mode != FileMode.Open)
                streamOptions.UnixCreateMode = FilePermissions;

            // The upstream create and supersede operations leave a read-only file descriptor.
            // FileStream requires write access for creation, even when the resulting handle is read-only.
            if (readOnly)
            {
                if (mode != FileMode.Open)
                {
                    using var created = new FileStream(path, streamOptions);
                }
                streamOptions.Mode = FileMode.Open;
                streamOptions.Access = FileAccess.Read;
                if (!OperatingSystem.IsWindows())
                    streamOptions.UnixCreateMode = null;
            }

            return new LocalHandle(this, originalPath, path, name, new FileStream(path, streamOptions), append, linkPath: linkPath);
        }
    }

    public void Remove(string path, CancellationToken cancellationToken = default)
    {
        lock (_paths)
        {
            string fullPath = SharePath(path);
            if (fullPath == Root)
                throw new UnauthorizedAccessException("The share root cannot be removed.");
            var (_, parent, _) = ResolveSharePath(Path.GetDirectoryName(fullPath)!);
            string entry = Path.Combine(parent, Path.GetFileName(fullPath));
            FileAttributes? attributes = GetAttributes(entry);
            if (attributes is FileAttributes link && link.HasFlag(FileAttributes.ReparsePoint))
            {
                if (ResolveRelativeSymbolicLink(entry) is null)
                    throw DeniedLink();
                if (OperatingSystem.IsWindows() && link.HasFlag(FileAttributes.Directory))
                    Directory.Delete(entry, recursive: false);
                else
                    File.Delete(entry);
            }
            else if (attributes.HasValue && attributes.Value.HasFlag(FileAttributes.Directory))
                Directory.Delete(entry, recursive: true);
            else if (attributes.HasValue)
                File.Delete(entry);
        }
    }

    public void Mkdir(string path, CancellationToken cancellationToken = default)
    {
        lock (_paths)
            CreateDirectory(Resolve(path));
    }

    public void CopyChunk(string sourcePath, long sourceOffset, long destinationOffset, long length,
        CancellationToken cancellationToken = default)
    {
        lock (_paths)
        {
            string path = Resolve(sourcePath);
            using var source = File.OpenHandle(path, FileMode.Open, FileAccess.Read, HandleSharing);
            using var destination = File.OpenHandle(path, FileMode.Open, FileAccess.Write, HandleSharing);
            if (length <= 0)
                return;
            byte[] buffer = ArrayPool<byte>.Shared.Rent(65536);
            try
            {
                while (length > 0)
                {
                    int requested = (int)Math.Min(length, 65536);
                    int count = ReadAt(source, buffer.AsSpan(0, requested), sourceOffset);
                    if (count > 0)
                        RandomAccess.Write(destination, buffer.AsSpan(0, count), destinationOffset);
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

    private string Resolve(string path)
    {
        string fullPath = SharePath(path);
        CheckPath(fullPath);
        return fullPath;
    }

    private string SharePath(string path)
    {
        // Go cleans share paths against a virtual slash root, clamping parent traversal there.
        var parts = new List<string>();
        char[] separators = OperatingSystem.IsWindows() ? ['/', '\\'] : ['/'];
        foreach (string part in path.Split(separators, StringSplitOptions.RemoveEmptyEntries))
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

        string fullPath = Root;
        foreach (string part in parts)
            fullPath = Path.Combine(fullPath, part);
        return fullPath;
    }

    private (string EntryPath, string TargetPath, bool FollowedLink) ResolveSharePath(string fullPath)
    {
        CheckPath(Root);
        string entry = Root;
        string target = Root;
        bool followedLink = false;
        foreach (string part in fullPath[Root.Length..].Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
        {
            entry = Path.Combine(target, part);
            target = entry;
            if (GetAttributes(entry) is FileAttributes attributes && attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                if (followedLink)
                    throw DeniedLink();
                target = ResolveRelativeSymbolicLink(entry) ?? throw DeniedLink();
                followedLink = true;
            }
        }
        return (entry, target, followedLink);
    }

    private string? ResolveRelativeSymbolicLink(string entry)
    {
        if (OperatingSystem.IsWindows() && !IsWindowsSymbolicLink(entry))
            return null;

        string? link = new System.IO.FileInfo(entry).LinkTarget;
        if (string.IsNullOrEmpty(link) || Path.IsPathRooted(link))
            return null;

        char[] separators = OperatingSystem.IsWindows() ? ['/', '\\'] : ['/'];
        string target = Path.GetDirectoryName(entry)!;
        foreach (string part in link.Split(separators, StringSplitOptions.RemoveEmptyEntries))
        {
            if (GetAttributes(target) is not FileAttributes parent || !parent.HasFlag(FileAttributes.Directory))
                return null;
            if (part == ".")
                continue;
            if (part == "..")
            {
                if (target == Root)
                    return null;
                target = Path.GetDirectoryName(target)!;
                continue;
            }

            try { ValidatePart(part); }
            catch (UnauthorizedAccessException) { return null; }
            target = Path.Combine(target, part);
            if (GetAttributes(target) is not FileAttributes attributes || attributes.HasFlag(FileAttributes.ReparsePoint))
                return null;
        }
        if (Path.EndsInDirectorySeparator(link) && GetAttributes(target)?.HasFlag(FileAttributes.Directory) != true)
            return null;
        return target == Root ? null : target;
    }

    private static UnauthorizedAccessException DeniedLink() =>
        new("The symbolic link does not have an unambiguous in-share target.");

    private static void ValidatePart(string name)
    {
        if (name.AsSpan().IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
            throw new UnauthorizedAccessException("Invalid share path component.");
        if (OperatingSystem.IsWindows())
        {
            int dot = name.IndexOf('.');
            ReadOnlySpan<char> device = (dot < 0 ? name.AsSpan() : name.AsSpan(0, dot)).TrimEnd(' ');
            bool reserved = device.Equals("CON", StringComparison.OrdinalIgnoreCase) ||
                device.Equals("PRN", StringComparison.OrdinalIgnoreCase) ||
                device.Equals("AUX", StringComparison.OrdinalIgnoreCase) ||
                device.Equals("NUL", StringComparison.OrdinalIgnoreCase) ||
                (device.Length == 4 && (device[..3].Equals("COM", StringComparison.OrdinalIgnoreCase) ||
                    device[..3].Equals("LPT", StringComparison.OrdinalIgnoreCase)) &&
                    "0123456789¹²³".Contains(device[3])) ||
                device.Equals("CONIN$", StringComparison.OrdinalIgnoreCase) ||
                device.Equals("CONOUT$", StringComparison.OrdinalIgnoreCase);
            if (reserved || name.EndsWith('.') || name.EndsWith(' '))
                throw new UnauthorizedAccessException("Invalid share path component.");
        }
    }

    private static void CheckPath(string path)
    {
        // Walk from the filesystem root so the configured root and its parents are also checked.
        string volume = Path.GetPathRoot(path)!;
        string current = volume;
        foreach (string part in path[volume.Length..].Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, part);
            if (GetAttributes(current) is FileAttributes attrs && attrs.HasFlag(FileAttributes.ReparsePoint))
                throw new UnauthorizedAccessException("Share paths cannot open links or reparse points.");
        }
    }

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

    private static int ReadAt(SafeFileHandle file, Span<byte> buffer, long offset)
    {
        int read = 0;
        while (!buffer.IsEmpty)
        {
            int count = RandomAccess.Read(file, buffer, offset + read);
            if (count == 0)
                break;
            read += count;
            buffer = buffer[count..];
        }
        return read;
    }

    private sealed class LocalHandle(LocalBackend backend, string originalPath, string path, string name, FileStream? file, bool append,
        SafeFileHandle? directory = null, string? linkPath = null)
        : IHandle, ISetInfoer, IRenamer
    {
        private volatile bool _closed;

        public int Read(long offset, Span<byte> buffer, CancellationToken cancellationToken)
        {
            CheckOpen();
            if (file is null)
                throw new IOException("Cannot read a directory as a file.");
            ArgumentOutOfRangeException.ThrowIfNegative(offset);
            return ReadAt(file.SafeFileHandle, buffer, offset);
        }

        public int Write(long offset, ReadOnlySpan<byte> buffer, CancellationToken cancellationToken)
        {
            CheckOpen();
            if (file is null || !file.CanWrite)
                throw new UnauthorizedAccessException("The handle is read-only.");
            if (append)
                throw new IOException("Invalid use of write at offset on a file opened for append.");
            RandomAccess.Write(file.SafeFileHandle, buffer, offset);
            return buffer.Length;
        }

        public void Close(CancellationToken cancellationToken)
        {
            lock (backend._paths)
            {
                CheckOpen();
                _closed = true;
                file?.Dispose();
                directory?.Dispose();
            }
        }

        public FileInfo Stat(CancellationToken cancellationToken)
        {
            lock (backend._paths)
            {
                CheckOpen();
                if (file is not null)
                {
                    var handle = file.SafeFileHandle;
                    return Describe(name, RandomAccess.GetLength(handle), false, File.GetLastWriteTimeUtc(handle));
                }
                long size = OperatingSystem.IsWindows() ? 0 : RandomAccess.GetLength(directory!);
                return Describe(name, size, true, File.GetLastWriteTimeUtc(directory!));
            }
        }

        public void SetInfo(SetInfoRequest request, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(request);
            lock (backend._paths)
            {
                CheckOpen();
                if (request.EndOfFile.HasValue)
                {
                    if (file is null || !file.CanWrite)
                        throw new UnauthorizedAccessException("The handle is read-only.");
                    RandomAccess.SetLength(file.SafeFileHandle, request.EndOfFile.Value);
                }
                if (request.CreationTime.HasValue || request.LastAccessTime.HasValue || request.LastWriteTime.HasValue)
                {
                    CheckPath(path);
                    DateTimeOffset modified = Stat(cancellationToken).LastWrite;
                    File.SetLastAccessTimeUtc(path, (request.LastAccessTime ?? modified).UtcDateTime);
                    File.SetLastWriteTimeUtc(path, (request.LastWriteTime ?? modified).UtcDateTime);
                }
                if ((request.Attributes.GetValueOrDefault() & 0x02) != 0)
                {
                    CheckPath(path);
                    if (OperatingSystem.IsWindows())
                        File.SetAttributes(path, File.GetAttributes(path) | FileAttributes.ReadOnly);
                    else
                        File.SetUnixFileMode(path, UnixFileMode.UserRead);
                }
            }
        }

        public void Rename(string newPath, bool replaceIfExists, CancellationToken cancellationToken)
        {
            lock (backend._paths)
            {
                CheckOpen();
                if (path == backend.Root)
                    throw new UnauthorizedAccessException("The share root cannot be renamed.");

                string destinationName = Path.GetFileName(newPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
                if (destinationName is "" or "." or "..")
                    throw new UnauthorizedAccessException("Invalid destination name.");
                ValidatePart(destinationName);
                string source = linkPath ?? path;
                string parent = Path.GetDirectoryName(source)!;
                CheckPath(parent);
                if (linkPath is null)
                    CheckPath(source);
                else if (backend.ResolveRelativeSymbolicLink(source) != path)
                    throw DeniedLink();

                string destination = Path.Combine(parent, destinationName);
                if (source == destination)
                {
                    if (!replaceIfExists)
                        throw new ObjectNameCollisionException(newPath);
                    return;
                }
                CheckPath(destination);
                FileAttributes? attributes = GetAttributes(destination);
                if (!replaceIfExists && attributes.HasValue)
                    throw new ObjectNameCollisionException(newPath);
                if (linkPath is not null && !OperatingSystem.IsWindows())
                    MoveUnixDirectory(source, destination);
                else if (file is not null)
                    File.Move(source, destination, replaceIfExists);
                else
                {
                    if (replaceIfExists && !OperatingSystem.IsWindows())
                        MoveUnixDirectory(source, destination);
                    else
                        Directory.Move(source, destination);
                }
            }
        }

        public IEnumerable<FileInfo> Enumerate(string pattern, CancellationToken cancellationToken)
        {
            FileInfo[] entries;
            lock (backend._paths)
            {
                CheckOpen();
                var (_, directoryPath, _) = backend.ResolveSharePath(originalPath);
                var directory = new FileSystemEnumerable<FileInfo?>(directoryPath, DescribeEntry,
                    new EnumerationOptions { AttributesToSkip = 0, IgnoreInaccessible = false });
                entries = directory.OfType<FileInfo>().ToArray();
            }

            Array.Sort(entries, (left, right) => CompareNames(left.Name, right.Name));
            Predicate<string>? matches = null;
            foreach (FileInfo entry in entries)
            {
                if (pattern.Length > 0)
                    matches ??= FilePattern.Compile(pattern);
                if (matches is null || matches(entry.Name))
                    yield return entry;
            }
        }

        private FileInfo? DescribeEntry(ref FileSystemEntry entry)
        {
            string name = entry.FileName.ToString();
            bool link = entry.Attributes.HasFlag(FileAttributes.ReparsePoint);
            if (link && backend.ResolveRelativeSymbolicLink(entry.ToFullPath()) is null)
                return null;
            // Go's directory enumeration reports the link entry. Stat on an open handle
            // reports the target because the backend already opened it for that handle.
            return Describe(name, entry.Length, entry.IsDirectory && !link, entry.LastWriteTimeUtc);
        }

        private void CheckOpen() => ObjectDisposedException.ThrowIf(_closed, this);
    }

    private static int CompareNames(string left, string right)
    {
        // Comparing Unicode scalars gives the same order as comparing their UTF-8 encodings.
        var leftRunes = left.EnumerateRunes();
        var rightRunes = right.EnumerateRunes();
        while (leftRunes.MoveNext())
        {
            if (!rightRunes.MoveNext())
                return 1;
            int comparison = leftRunes.Current.CompareTo(rightRunes.Current);
            if (comparison != 0)
                return comparison;
        }
        return rightRunes.MoveNext() ? -1 : 0;
    }

    private static SafeFileHandle OpenDirectory(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            const uint genericRead = 0x80000000;
            const uint openExisting = 3;
            const uint backupSemantics = 0x02000000;
            var directory = CreateFile(path, genericRead, HandleSharing, IntPtr.Zero, openExisting,
                backupSemantics, IntPtr.Zero);
            if (!directory.IsInvalid)
                return directory;

            var error = new Win32Exception(Marshal.GetLastPInvokeError());
            directory.Dispose();
            throw new IOException(error.Message, error);
        }

        // File.OpenHandle rejects directory descriptors on Unix.
        int closeOnExec = OperatingSystem.IsLinux() ? 0x80000 : OperatingSystem.IsMacOS() ? 0x1000000 : 0;
        int descriptor = OpenUnix(path, closeOnExec);
        if (descriptor < 0)
        {
            var error = new Win32Exception(Marshal.GetLastPInvokeError());
            throw new IOException(error.Message, error);
        }
        return new SafeFileHandle(descriptor, ownsHandle: true);
    }

    private static bool IsWindowsSymbolicLink(string path)
    {
        const uint openExisting = 3;
        const uint openReparsePoint = 0x00200000;
        const uint backupSemantics = 0x02000000;
        const int fileAttributeTagInfo = 9;
        const uint symbolicLinkTag = 0xa000000c;
        using var handle = CreateFile(path, 0, HandleSharing, IntPtr.Zero, openExisting,
            openReparsePoint | backupSemantics, IntPtr.Zero);
        return !handle.IsInvalid && GetFileInformationByHandleEx(handle, fileAttributeTagInfo, out var tagInfo, 8)
            && tagInfo.Tag == symbolicLinkTag;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileAttributeTagInfo
    {
        public uint Attributes;
        public uint Tag;
    }

    private static void MoveUnixDirectory(string path, string destination)
    {
        if (RenameUnix(path, destination) == 0)
            return;

        int error = Marshal.GetLastPInvokeError();
        if (error == 2)
            throw new DirectoryNotFoundException(path);
        if (error == 17 || error == (OperatingSystem.IsMacOS() ? 66 : 39))
            throw new ObjectNameCollisionException(destination);
        var inner = new Win32Exception(error);
        throw new IOException(inner.Message, inner);
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string path, uint access, FileShare share, IntPtr security,
        uint creation, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int informationClass,
        out FileAttributeTagInfo tagInfo, uint size);

    [DllImport("libc", EntryPoint = "open", SetLastError = true)]
    private static extern int OpenUnix([MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags);

    [DllImport("libc", EntryPoint = "rename", SetLastError = true)]
    private static extern int RenameUnix([MarshalAs(UnmanagedType.LPUTF8Str)] string path,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string destination);

    private static FileInfo Describe(string name, long length, bool directory, DateTimeOffset lastWrite) =>
        new(name, length, directory, 0, lastWrite, lastWrite, lastWrite, DateTimeOffset.UtcNow);
}
