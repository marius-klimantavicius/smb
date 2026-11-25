using System.Buffers;
using System.ComponentModel;
using System.IO.Enumeration;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Smb.Server.Vfs;

/// <summary>A local share backed by ordinary files and directories.</summary>
/// <remarks>The share tree must be controlled by trusted local processes. Links and reparse points
/// in a share path are denied. A local process with write access can change paths independently
/// of the share's synchronization.</remarks>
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
            string path = Resolve(options.Path);
            var disposition = (CreateDisposition)options.Disposition;
            FileAttributes? attributes = GetAttributes(path);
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

            string name = Path.GetFileName(path);
            if (name.Length == 0)
                name = path;
            if (attributes.HasValue && attributes.Value.HasFlag(FileAttributes.Directory))
            {
                if (truncating || options.Append)
                    throw new IOException("Cannot open a directory with truncation or append flags.");
                return new LocalHandle(this, path, name, file: null, append: false, OpenDirectory(path));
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

            return new LocalHandle(this, path, name, new FileStream(path, streamOptions), append);
        }
    }

    public void Remove(string path, CancellationToken cancellationToken = default)
    {
        lock (_paths)
        {
            string fullPath = Resolve(path);
            if (fullPath == Root)
                throw new UnauthorizedAccessException("The share root cannot be removed.");
            FileAttributes? attributes = GetAttributes(fullPath);
            if (attributes.HasValue && attributes.Value.HasFlag(FileAttributes.Directory))
                Directory.Delete(fullPath, recursive: true);
            else if (attributes.HasValue)
                File.Delete(fullPath);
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
        CheckPath(fullPath);
        return fullPath;
    }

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

    private sealed class LocalHandle(LocalBackend backend, string path, string name, FileStream? file, bool append,
        SafeFileHandle? directory = null)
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
                string destination = Path.Combine(Path.GetDirectoryName(path)!, destinationName);
                CheckPath(path);
                CheckPath(destination);
                FileAttributes? attributes = GetAttributes(destination);
                if (!replaceIfExists && attributes.HasValue)
                    throw new ObjectNameCollisionException(newPath);
                if (path == destination)
                    return;
                if (file is not null)
                    File.Move(path, destination, replaceIfExists);
                else
                {
                    if (replaceIfExists && !OperatingSystem.IsWindows())
                        MoveUnixDirectory(path, destination);
                    else
                        Directory.Move(path, destination);
                }
            }
        }

        public IEnumerable<FileInfo> Enumerate(string pattern, CancellationToken cancellationToken)
        {
            FileInfo[] entries;
            lock (backend._paths)
            {
                CheckOpen();
                CheckPath(path);
                var directory = new FileSystemEnumerable<FileInfo>(path,
                    (ref FileSystemEntry entry) => Describe(entry.FileName.ToString(), entry.Length, entry.IsDirectory,
                        entry.LastWriteTimeUtc),
                    new EnumerationOptions { AttributesToSkip = 0, IgnoreInaccessible = false })
                {
                    ShouldIncludePredicate = (ref FileSystemEntry entry) =>
                        !entry.Attributes.HasFlag(FileAttributes.ReparsePoint)
                };
                entries = directory.ToArray();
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

    [DllImport("libc", EntryPoint = "open", SetLastError = true)]
    private static extern int OpenUnix([MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags);

    [DllImport("libc", EntryPoint = "rename", SetLastError = true)]
    private static extern int RenameUnix([MarshalAs(UnmanagedType.LPUTF8Str)] string path,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string destination);

    private static FileInfo Describe(string name, long length, bool directory, DateTimeOffset lastWrite) =>
        new(name, length, directory, 0, lastWrite, lastWrite, lastWrite, DateTimeOffset.UtcNow);
}
