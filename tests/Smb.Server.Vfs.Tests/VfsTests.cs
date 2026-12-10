using System.Collections.Immutable;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using Smb.Server.Vfs;
using Filetime = Smb.Wire.Filetime;
using FiletimeTimestamp = Smb.Wire.FiletimeTimestamp;

public sealed class VfsTests
{
    public static bool IsWindows => OperatingSystem.IsWindows();

    public static bool IsLinux => OperatingSystem.IsLinux();

    [Fact(DisplayName = "Linux positional I/O on local directory handles", Skip = "Requires Linux", SkipUnless = nameof(IsLinux))]
    public static void LinuxDirectoryIoCases() => LinuxDirectoryIo.Run();

    [Fact(DisplayName = "Windows positional I/O on local directory handles", Skip = "Requires Windows", SkipUnless = nameof(IsWindows))]
    public static void WindowsDirectoryIoCases() => WindowsDirectoryIo.Run();

    [Fact(DisplayName = "Local SET_INFO timestamp boundaries")]
    public static void SetInfoTimestampBoundariesCases() => SetInfoTimestampBoundaries.Run();

    [Fact(DisplayName = "Linux directory names with original bytes", Skip = "Requires Linux", SkipUnless = nameof(IsLinux))]
    public static void LinuxDirectoryNamesCases() => LinuxDirectoryNames.Run();

    [Fact(DisplayName = "Linux file-size limit on direct writes, same-file copy and handle extension", Skip = "Requires Linux", SkipUnless = nameof(IsLinux))]
    public static void CopyChunkFileSizeLimitCases() => CopyChunkFileSizeLimit.Run();

    [Fact(DisplayName = "Named pipe transaction buffer ownership")]
    public static void NamedPipeTransactionBufferOwnership() => PipeInputOwnership(nullable: false);

    [Fact(DisplayName = "Nullable named pipe transaction buffer ownership")]
    public static void NullableNamedPipeTransactionBufferOwnership() => PipeInputOwnership(nullable: true);

    [Fact(DisplayName = "Local disk and create dispositions")]
    public static void Disk()
    {
        using var root = new ScratchDirectory();
        var backend = new LocalBackend(root.Path);
        IShare share = new DiskShare("data", backend);
        Check(share.Name == "data" && ReferenceEquals(share.Backend, backend));

        var dir = backend.Open(new OpenOptions("", CreateDisposition.Open));
        Check(dir.Stat().IsDir);
        dir.Close();

        Throws<FileNotFoundException>(() => backend.Open(new OpenOptions("test.txt", CreateDisposition.OpenIf)));

        var created = backend.Open(new OpenOptions("test.txt", CreateDisposition.Create));
        Check(created.Stat().Size == 0);
        CheckCreateAccess(created);
        created.Close();
        Throws<ObjectNameCollisionException>(() => backend.Open(new OpenOptions("test.txt", CreateDisposition.Create)));

        var file = backend.Open(new OpenOptions("test.txt", CreateDisposition.OpenIf));
        Check(file.Write(0, [1, 2, 3]) == 3);
        Span<byte> storage = stackalloc byte[8];
        Check(file.Read(1, storage) == 2 && storage[..2].SequenceEqual(new byte[] { 2, 3 }));
        Check(file.Read(3, storage) == 0);
        file.Close();
        Throws<ObjectDisposedException>(() => file.Stat());

        var append = backend.Open(new OpenOptions("test.txt", CreateDisposition.Open, append: true));
        Throws<IOException>(() => append.Write(0, [5]));
        append.Close();

        var superseded = backend.Open(new OpenOptions("test.txt", CreateDisposition.Supersede));
        Check(superseded.Stat().Size == 0);
        CheckCreateAccess(superseded);
        superseded.Close();

        var overwrite = backend.Open(new OpenOptions("other.txt", CreateDisposition.Overwrite));
        Check(overwrite.Write(0, [7]) == 1);
        overwrite.Close();
        backend.Remove("test.txt");
        backend.Remove("test.txt");
        Check(!File.Exists(Path.Combine(root.Path, "test.txt")));
    }

    [Fact(DisplayName = "Exclusive directory creation across independent local backends")]
    public static void ExclusiveDirectoryCreate()
    {
        using var root = new ScratchDirectory();
        var first = new LocalBackend(root.Path);
        var second = new LocalBackend(root.Path);
        var options = new OpenOptions("new", CreateDisposition.Create, createDir: true);
        var successes = 0;
        var collisions = 0;
        Parallel.Invoke(() => Create(first), () => Create(second));
        Check(successes == 1 && collisions == 1 && Directory.Exists(Path.Combine(root.Path, "new")));

        if (!OperatingSystem.IsWindows())
            Check(File.GetUnixFileMode(Path.Combine(root.Path, "new")) == File.GetUnixFileMode(Directory.CreateDirectory(Path.Combine(root.Path, "mode"), (UnixFileMode)0x1ED).FullName));

        var missingParent = options with { Path = "missing/child" };
        Throws<DirectoryNotFoundException>(() => first.Open(missingParent));
        Check(!Directory.Exists(Path.Combine(root.Path, "missing")));

        void Create(LocalBackend backend)
        {
            IHandle handle;
            try
            {
                handle = backend.Open(options);
            }
            catch (ObjectNameCollisionException)
            {
                Interlocked.Increment(ref collisions);
                return;
            }

            try
            {
                Check(handle.Stat().IsDir);
            }
            finally
            {
                handle.Close();
            }

            Interlocked.Increment(ref successes);
        }
    }

    [Fact(DisplayName = "New file access with a restrictive umask", Skip = "Requires a Unix umask", SkipWhen = nameof(IsWindows))]
    public static void CreateWithUmask()
    {
        if (OperatingSystem.IsWindows())
            return;

        using var root = new ScratchDirectory();
        var backend = new LocalBackend(root.Path);
        var previous = UnixTestMode.Umask((uint)UnixFileMode.UserRead);

        try
        {
            foreach (var disposition in new[] { CreateDisposition.Create, CreateDisposition.Supersede })
            {
                var name = disposition.ToString();
                var handle = backend.Open(new OpenOptions(name, disposition));

                try
                {
                    Check(handle.Stat().Size == 0 && handle.Read(0, new byte[1]) == 0);
                    CheckCreateAccess(handle);
                    Check(!File.GetUnixFileMode(Path.Combine(root.Path, name)).HasFlag(UnixFileMode.UserRead));
                }
                finally
                {
                    handle.Close();
                }
            }
        }
        finally
        {
            UnixTestMode.Umask(previous);
        }
    }

    [Fact(DisplayName = "Linux writes and truncation on read-only regular handles", Skip = "Requires Linux", SkipUnless = nameof(IsLinux))]
    public static void LinuxReadOnlyFileMutations()
    {
        if (!OperatingSystem.IsLinux())
            return;

        using var root = new ScratchDirectory();
        var backend = new LocalBackend(root.Path);
        (string Name, CreateDisposition Disposition, bool CreateDir, byte[] Contents)[] cases =
        [("create", CreateDisposition.Create, false, []), ("supersede", CreateDisposition.Supersede, false, []), ("existing", CreateDisposition.Open, true, [1, 2, 3])];
        foreach (var (name, disposition, createDir, contents) in cases)
        {
            var path = Path.Combine(root.Path, name);
            if (createDir)
            {
                File.WriteAllBytes(path, contents);
                File.SetUnixFileMode(path, UnixFileMode.UserRead);
            }

            var handle = backend.Open(new OpenOptions("./" + name, disposition, createDir));
            var renamed = path + "-renamed";

            try
            {
                File.Move(path, renamed);

                var buffer = new byte[contents.Length + 1];
                Check(handle.ReadWithError(0, buffer) == (contents.Length, HandleReadExtensions.EndOfFile));
                Check(buffer.AsSpan(0, contents.Length).SequenceEqual(contents) && buffer[^1] == 0);
                Check(handle.WriteWithResult(0, []) == default);
                foreach (var offset in new[] { 0L, long.MaxValue })
                {
                    CheckIoError("write", 9, Throws<UnauthorizedAccessException>(() => handle.Write(offset, [5])));

                    var result = handle.WriteWithResult(offset, [5]);
                    Check(result.BytesWritten == 0 && result.Error is UnauthorizedAccessException);
                    CheckIoError("write", 9, (UnauthorizedAccessException)result.Error!);
                }

                var setter = (ISetInfoer)handle;
                var mtime = File.GetLastWriteTimeUtc(renamed);
                var mode = File.GetUnixFileMode(renamed);
                foreach (var length in new[] { -1L, 0L, 1L })
                {
                    var error = Throws<UnauthorizedAccessException>(() => setter.SetInfo(new SetInfoRequest { EndOfFile = length, LastWriteTime = mtime.AddDays(-1), Attributes = 0x02 }));
                    CheckIoError("truncate", 22, error);
                }

                Check(File.GetLastWriteTimeUtc(renamed) == mtime && File.GetUnixFileMode(renamed) == mode);
            }
            finally
            {
                handle.Close();
            }

            Check(File.ReadAllBytes(renamed).AsSpan().SequenceEqual(contents));

            void CheckIoError(string operation, int errno, UnauthorizedAccessException error)
            {
                if (error.HResult != new UnauthorizedAccessException().HResult || error.InnerException is not Win32Exception nativeError || nativeError.NativeErrorCode != errno ||
                    error.Message != $"{operation} {path}: {nativeError.Message}")
                {
                    throw new InvalidOperationException($"Unexpected {operation} error for {path}.", error);
                }
            }
        }
    }

    [Fact(DisplayName = "Local read status and directory operations")]
    public static void LocalOperations()
    {
        using var root = new ScratchDirectory();
        using var outside = new ScratchDirectory();
        var backend = new LocalBackend(root.Path);
        Throws<DirectoryNotFoundException>(() => backend.Open(new OpenOptions("outer/inner", CreateDisposition.Create, createDir: true)));
        CreateDirectory(backend, "outer");
        CreateDirectory(backend, "outer/inner");
        if (!OperatingSystem.IsWindows())
        {
            var outer = File.GetUnixFileMode(Path.Combine(root.Path, "outer"));
            var inner = File.GetUnixFileMode(Path.Combine(root.Path, "outer", "inner"));
            Check(outer == inner && (outer & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) == 0);
        }

        var directory = (IReadResultHandle)backend.Open(new OpenOptions("outer/inner", CreateDisposition.Open));
        Check(directory.ReadWithResult(0, []) == default && directory.Write(0, []) == 0);
        directory.Close();

        var created = backend.Open(new OpenOptions("outer/inner/data", CreateDisposition.Create));
        Check(created.Write(0, []) == 0);
        created.Close();

        var file = (IReadResultHandle)backend.Open(new OpenOptions("outer/inner/data", CreateDisposition.Open));
        Check(file.Write(0, [1, 2, 3]) == 3);
        Span<byte> buffer = stackalloc byte[3];
        Check(file.ReadWithResult(0, buffer) == new HandleReadResult(3, false));
        Check(file.ReadWithResult(1, buffer) == new HandleReadResult(2, true) && buffer[..2].SequenceEqual(new byte[] { 2, 3 }));
        Check(file.ReadWithResult(3, buffer) == new HandleReadResult(0, true));
        Check(file.ReadWithResult(3, []) == default);
        buffer.Fill(0xff);
        Check(file.ReadWithError(1, buffer) == (2, HandleReadExtensions.EndOfFile));
        Check(buffer.SequenceEqual(new byte[] { 2, 3, 0xff }));
        Check(file.ReadWithError(3, buffer) == (0, HandleReadExtensions.EndOfFile));
        Check(file.ReadWithError(3, []) == (0, null));
        Throws<ArgumentOutOfRangeException>(() => file.ReadWithResult(-1, []));
        if (OperatingSystem.IsLinux() || OperatingSystem.IsWindows())
        {
            var path = Path.Combine(root.Path, "outer", "inner", "data");
            var canceled = new CancellationToken(canceled: true);
            foreach (var request in new[] { Array.Empty<byte>(), new byte[] { 0xa5 } })
            {
                var (bytesRead, readError) = file.ReadWithError(-1, request, canceled);
                var write = file.WriteWithResult(-1, request, canceled);
                Check(bytesRead == 0 && write.BytesWritten == 0 && request.All(value => value == 0xa5));
                CheckNegativeOffset("readat", path, readError);
                CheckNegativeOffset("writeat", path, write.Error);
            }
        }

        file.Close();

        Check(directory.Enumerate("*").Single().Name == "data");
        backend.Remove("outer");
        Check(!Directory.Exists(Path.Combine(root.Path, "outer")));
        backend.Remove("outer");
        if (!OperatingSystem.IsWindows())
        {
            Directory.CreateSymbolicLink(Path.Combine(root.Path, "outer"), outside.Path);
            Throws<UnauthorizedAccessException>(() => directory.Enumerate("*").ToArray());
            Throws<UnauthorizedAccessException>(() => CreateDirectory(backend, "outer/inner"));
            Check(!Directory.Exists(Path.Combine(outside.Path, "inner")));
        }
    }

    [Fact(DisplayName = "Directory creation and recursive removal with missing and regular-file parents")]
    public static void RecursivePathComponents()
    {
        using var scratch = new ScratchDirectory();
        var root = Path.Combine(scratch.Path, "share");
        var backend = new LocalBackend(root);
        Directory.CreateDirectory(root);
        File.WriteAllText(Path.Combine(root, "marker"), "keep");
        backend.Remove("missing/parent/leaf");
        Check(!Directory.Exists(Path.Combine(root, "missing")));

        CreateDirectory(backend, "nested");
        CreateDirectory(backend, "nested/parent");
        CreateDirectory(backend, "nested/parent/leaf");
        File.WriteAllText(Path.Combine(root, "nested", "parent", "leaf", "file"), "payload");
        backend.Remove("nested/parent");
        backend.Remove("nested/parent");
        Check(!Directory.EnumerateFileSystemEntries(Path.Combine(root, "nested")).Any());

        var notDirectory = OperatingSystem.IsWindows() ? unchecked((int)0x80070003) : 20;
        Throws<ObjectNameCollisionException>(() => CreateDirectory(backend, "marker"));

        foreach (var path in new[] { "marker/child", "marker/child/leaf" })
        {
            Check(Throws<IOException>(() => CreateDirectory(backend, path)).HResult == notDirectory);
            Check(Throws<IOException>(() => backend.Open(new OpenOptions(path, CreateDisposition.Open))).HResult == notDirectory);
            foreach (var length in new[] { 0, 1 })
                Check(Throws<IOException>(() => backend.CopyChunk(path, 0, 1, length)).HResult == notDirectory);

            if (OperatingSystem.IsWindows())
                backend.Remove(path);
            else
                Check(Throws<IOException>(() => backend.Remove(path)).HResult == notDirectory);
        }

        if (OperatingSystem.IsWindows())
        {
            var used = DriveInfo.GetDrives().Select(drive => char.ToUpperInvariant(drive.Name[0])).ToHashSet();
            for (var letter = 'Z'; letter >= 'A'; letter--)
            {
                if (used.Contains(letter))
                    continue;

                var missingRoot = $@"{letter}:\smb-vfs-{Guid.NewGuid():N}";
                var unavailable = new LocalBackend(missingRoot);
                var error = Throws<DirectoryNotFoundException>(() => CreateDirectory(unavailable, "child/leaf"));
                Check(error.HResult == unchecked((int)0x80070003) && error.Message.Contains(missingRoot, StringComparison.Ordinal));
                break;
            }
        }

        Throws<UnauthorizedAccessException>(() => backend.Remove(""));
        Check(File.ReadAllText(Path.Combine(root, "marker")) == "keep");
        backend.Remove("marker");
        backend.Remove("marker");
        Check(Directory.GetFileSystemEntries(root).SequenceEqual([Path.Combine(root, "nested")]));
    }

    [Fact(DisplayName = "Metadata and rename")]
    public static void Metadata()
    {
        using var root = new ScratchDirectory();
        var backend = new LocalBackend(root.Path);
        CreateDirectory(backend, "parent");

        var file = backend.Open(new OpenOptions("parent/original", CreateDisposition.OverwriteIf));
        file.Write(0, [4, 3, 2, 1]);

        var access = new DateTimeOffset(2018, 4, 5, 6, 7, 8, TimeSpan.Zero);
        var write = access.AddDays(2);
        var before = DateTimeOffset.UtcNow;
        ((ISetInfoer)file).SetInfo(new SetInfoRequest { EndOfFile = 2, LastAccessTime = access, LastWriteTime = write, CreationTime = write.AddYears(-2), ChangeTime = write.AddYears(2), Attributes = 0 });

        var info = file.Stat();
        Check(info.Name == "original" && info.Size == 2 && !info.IsDir && info.Attributes == 0);
        Check(info.LastWrite == write && info.LastAccess == write && info.CreationTime == write);
        Check(info.LastWrite.EqualsExact(write.ToLocalTime()) && info.LastAccess.EqualsExact(info.LastWrite) && info.CreationTime.EqualsExact(info.LastWrite) && info.ChangeTime.EqualsExact(info.ChangeTime.ToLocalTime()));
        Check(info.ChangeTime >= before && info.ChangeTime <= DateTimeOffset.UtcNow);
        Check(File.GetLastAccessTimeUtc(Path.Combine(root.Path, "parent", "original")) == access.UtcDateTime);

        var parent = backend.Open(new OpenOptions("parent", CreateDisposition.Open, createDir: true));
        try
        {
            var entry = parent.Enumerate("original").Single();
            Check(entry.LastWrite.EqualsExact(info.LastWrite) && entry.LastWriteTimestamp == info.LastWriteTimestamp);
        }
        finally
        {
            parent.Close();
        }

        var revised = info with { LastWrite = write.AddDays(1) };
        Check(revised.LastWrite == write.AddDays(1) && revised.LastWriteTimestamp is null);
        Check(revised.CreationTimestamp == info.CreationTimestamp && revised.LastAccessTimestamp == info.LastAccessTimestamp);
        Check(info.LastWriteTimestamp.HasValue);

        var conflicting = backend.Open(new OpenOptions("parent/other", CreateDisposition.OverwriteIf));
        conflicting.Close();
        Throws<ObjectNameCollisionException>(() => ((IRenamer)file).Rename("ignored/other", false));
        if (OperatingSystem.IsWindows())
        {
            Throws<IOException>(() => ((IRenamer)file).Rename("ignored/other", true));
            Check(file.Stat().Name == "original" && file.Stat().Size == 2);
            file.Close();
        }

        ((IRenamer)file).Rename("ignored/other", true);
        Check(!File.Exists(Path.Combine(root.Path, "parent", "original")));
        using (var renamed = new FileStream(Path.Combine(root.Path, "parent", "other"), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        {
            Span<byte> content = stackalloc byte[2];
            renamed.ReadExactly(content);
            Check(content.SequenceEqual(new byte[] { 4, 3 }));
        }

        if (!OperatingSystem.IsWindows())
        {
            Check(file.Stat().Name == "original" && file.Stat().Size == 2);
            file.Close();
        }
    }

    [Fact(DisplayName = "Removing a file with another handle open")]
    public static void LocalRemoveSharing()
    {
        using var root = new ScratchDirectory();
        var backend = new LocalBackend(root.Path);
        var path = Path.Combine(root.Path, "file");
        File.WriteAllText(path, "seed");

        var first = backend.Open(new OpenOptions("file", CreateDisposition.Open));
        try
        {
            var second = backend.Open(new OpenOptions("file", CreateDisposition.Open));
            second.Close();

            if (OperatingSystem.IsWindows())
            {
                Throws<IOException>(() => ((IRenamer)second).Rename("renamed", false));
                Throws<IOException>(() => backend.Remove("file"));
                Check(File.Exists(path));
            }
            else
            {
                backend.Remove("file");
                Check(!File.Exists(path));
            }

            Span<byte> content = stackalloc byte[4];
            Check(first.Read(0, content) == content.Length && content.SequenceEqual("seed"u8));
        }
        finally
        {
            first.Close();
        }

        if (OperatingSystem.IsWindows())
            Check(File.ReadAllText(path) == "seed");

        backend.Remove("file");
        Check(!File.Exists(path));
    }

    [Fact(DisplayName = "Local error identity and path operations after close")]
    public static void ClosedLocalHandle()
    {
        using var root = new ScratchDirectory();
        using var outside = new ScratchDirectory();
        var backend = new LocalBackend(root.Path);
        CreateDirectory(backend, "parent");

        var parent = Path.Combine(root.Path, "parent");
        var source = Path.Combine(parent, "source");
        var target = Path.Combine(parent, "target");
        File.WriteAllText(target, "other");

        var handle = backend.Open(new OpenOptions("parent/./source", CreateDisposition.OverwriteIf));
        Check(handle is not IDisposable && handle is not IAsyncDisposable);
        Check(handle.Write(0, "disk"u8) == 4);

        var reader = (IReadResultHandle)handle;
        var buffer = new byte[2];
        Check(reader.ReadWithResult(3, buffer) == new HandleReadResult(1, true) && buffer[0] == (byte)'k');
        Check(reader.ReadWithResult(4, buffer) == new HandleReadResult(0, true));
        handle.Close();
        Check(File.ReadAllText(source) == "disk");

        var statOperation = OperatingSystem.IsWindows() ? "GetFileType" : "stat";
        int? statNativeError = OperatingSystem.IsWindows() ? 6 : null;

        var previousDisposal = Throws<ObjectDisposedException>(() => ObjectDisposedException.ThrowIf(true, handle));
        void CheckClosed(string operation, Action action, int? nativeError = null)
        {
            var error = Throws<ObjectDisposedException>(action);
            Check(error is LocalHandleClosedException closed && closed.Operation == operation && closed.Path == source && closed.NativeErrorCode == nativeError);
            Check(error.ObjectName == previousDisposal.ObjectName && error.HResult == previousDisposal.HResult && error.Message == previousDisposal.Message);
        }

        var set = (ISetInfoer)handle;
        var rename = (IRenamer)handle;
        CheckClosed(statOperation, () => handle.Stat(), statNativeError);
        CheckClosed("read", () => handle.Read(0, buffer));
        CheckClosed("read", () => reader.ReadWithResult(4, buffer));
        CheckClosed("write", () => handle.Write(0, "x"u8));
        Check(reader.ReadWithResult(long.MaxValue, []) == default);
        Check(handle.Write(long.MaxValue, []) == 0);
        foreach (var bytes in new[] { Array.Empty<byte>(), buffer })
        {
            CheckNegativeOffset("readat", source, Throws<ArgumentOutOfRangeException>(() => handle.Read(-1, bytes)));
            CheckNegativeOffset("writeat", source, Throws<ArgumentOutOfRangeException>(() => handle.Write(-1, bytes)));
        }

        var appendHandle = backend.Open(new OpenOptions("parent/source", CreateDisposition.Open, append: true));
        appendHandle.Close();
        Check(appendHandle.Read(0, []) == 0);
        Throws<IOException>(() => appendHandle.Write(-1, []));
        Throws<IOException>(() => appendHandle.Write(0, "x"u8));
        CheckClosed("close", () => handle.Close());
        Throws<ArgumentNullException>(() => set.SetInfo(null!));

        var stamp = DateTimeOffset.FromUnixTimeSeconds(1704164645).AddTicks(1234567);
        var access = stamp.AddHours(-1);
        var write = stamp.AddHours(1);
        File.SetLastAccessTimeUtc(source, stamp.UtcDateTime);
        File.SetLastWriteTimeUtc(source, stamp.UtcDateTime);

        var nativeCreation = File.GetCreationTimeUtc(source);
        var attributes = File.GetAttributes(source);
        set.SetInfo(new SetInfoRequest());
        set.SetInfo(new SetInfoRequest { ChangeTime = write, Attributes = 0x01 });
        CheckClosed("truncate", () => set.SetInfo(new SetInfoRequest { EndOfFile = -1, LastWriteTime = write, Attributes = 0x02 }));
        Check(new System.IO.FileInfo(source).Length == 4 && File.GetAttributes(source) == attributes);
        Check(File.GetLastAccessTimeUtc(source) == stamp.UtcDateTime && File.GetLastWriteTimeUtc(source) == stamp.UtcDateTime);

        var before = DateTime.UtcNow.AddSeconds(-1);
        set.SetInfo(new SetInfoRequest { LastAccessTime = access });

        var actualWrite = File.GetLastWriteTimeUtc(source);
        Check(actualWrite >= before && actualWrite <= DateTime.UtcNow.AddSeconds(1));
        Check(File.GetLastAccessTimeUtc(source) == access.UtcDateTime);

        File.SetLastAccessTimeUtc(source, stamp.UtcDateTime);
        File.SetLastWriteTimeUtc(source, stamp.UtcDateTime);
        before = DateTime.UtcNow.AddSeconds(-1);
        set.SetInfo(new SetInfoRequest { CreationTime = stamp });

        var after = DateTime.UtcNow.AddSeconds(1);
        var actualAccess = File.GetLastAccessTimeUtc(source);
        actualWrite = File.GetLastWriteTimeUtc(source);
        Check(actualAccess >= before && actualAccess <= after && actualWrite >= before && actualWrite <= after);
        if (OperatingSystem.IsWindows())
            Check(File.GetCreationTimeUtc(source) == nativeCreation);

        set.SetInfo(new SetInfoRequest { LastAccessTime = access, LastWriteTimestamp = new FiletimeTimestamp(write.ToUnixTimeSeconds(), 123456700), Attributes = 0x02 });
        Check(File.GetLastAccessTimeUtc(source) == access.UtcDateTime && File.GetLastWriteTimeUtc(source) == write.UtcDateTime);
        if (OperatingSystem.IsWindows())
        {
            Check(File.GetAttributes(source) == (attributes | FileAttributes.ReadOnly));
            File.SetAttributes(source, attributes);
        }
        else
        {
            Check(File.GetUnixFileMode(source) == UnixFileMode.UserRead);
            File.SetUnixFileMode(source, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        Throws<ObjectNameCollisionException>(() => rename.Rename("ignored/target", false));
        Check(File.ReadAllText(target) == "other");
        rename.Rename("ignored/target", true);
        Check(!File.Exists(source) && File.ReadAllText(target) == "disk");
        Throws<ObjectNameCollisionException>(() => rename.Rename("target", false));
        Throws<FileNotFoundException>(() => rename.Rename("source", true));
        Check(Throws<FileNotFoundException>(() => set.SetInfo(new SetInfoRequest { LastWriteTime = stamp })).FileName == source);
        CheckClosed(statOperation, () => handle.Stat(), statNativeError);
        CheckClosed("truncate", () => set.SetInfo(new SetInfoRequest { EndOfFile = 1, LastWriteTime = stamp }));
        set.SetInfo(new SetInfoRequest());
        Check(File.ReadAllText(target) == "disk");

        Directory.CreateDirectory(source);
        File.WriteAllText(Path.Combine(source, "marker"), "fresh");
        set.SetInfo(new SetInfoRequest { LastWriteTime = stamp });
        Check(Directory.GetLastWriteTimeUtc(source) == stamp.UtcDateTime && File.GetLastWriteTimeUtc(target) == write.UtcDateTime);
        CheckClosed(statOperation, () => handle.Stat(), statNativeError);

        var directory = backend.Open(new OpenOptions("parent/source", CreateDisposition.Open));
        directory.Close();
        Check(directory.Enumerate("*").Single().Name == "marker");
        rename.Rename("ignored/moved", false);
        Check(!Directory.Exists(source) && File.ReadAllText(Path.Combine(parent, "moved", "marker")) == "fresh");
        CheckClosed(statOperation, () => directory.Stat(), statNativeError);

        var rootHandle = backend.Open(new OpenOptions("", CreateDisposition.Open));
        rootHandle.Close();
        Throws<UnauthorizedAccessException>(() => ((IRenamer)rootHandle).Rename("moved-root", true));

        if (!OperatingSystem.IsWindows())
        {
            var external = Path.Combine(outside.Path, "external");
            File.WriteAllText(external, "outside");

            var initialWrite = File.GetLastWriteTimeUtc(external);
            File.CreateSymbolicLink(source, external);
            Throws<UnauthorizedAccessException>(() => set.SetInfo(new SetInfoRequest { LastWriteTime = stamp }));
            Throws<UnauthorizedAccessException>(() => rename.Rename("ignored/escaped", false));
            Throws<UnauthorizedAccessException>(() => ((ISetInfoer)directory).SetInfo(new SetInfoRequest { Attributes = 0x02 }));
            CheckClosed("truncate", () => set.SetInfo(new SetInfoRequest { EndOfFile = 1, LastWriteTime = stamp }));
            Check(new System.IO.FileInfo(source).LinkTarget == external && File.GetLastWriteTimeUtc(external) == initialWrite);
            Check(File.ReadAllText(external) == "outside");
        }
    }

    [Fact(DisplayName = "Local SET_INFO timestamp precision")]
    public static void TimestampPrecision()
    {
        using var root = new ScratchDirectory();
        var backend = new LocalBackend(root.Path);
        var handle = backend.Open(new OpenOptions("timestamps", CreateDisposition.OverwriteIf));
        var setter = (ISetInfoer)handle;
        var path = Path.Combine(root.Path, "timestamps");

        var time = new DateTimeOffset(2024, 1, 2, 3, 4, 5, TimeSpan.Zero);
        setter.SetInfo(new SetInfoRequest { LastAccessTime = time, LastWriteTime = time.AddHours(1) });
        setter.SetInfo(new SetInfoRequest { LastAccessTimestamp = new FiletimeTimestamp(-62135596801, 1000000000), LastWriteTimestamp = new FiletimeTimestamp(-62135596799, -1000000000) });
        setter.SetInfo(new SetInfoRequest { ChangeTimestamp = Filetime.FiletimeToTime(1) });
        setter.SetInfo(new SetInfoRequest());
        Check(File.GetLastAccessTimeUtc(path) == time.UtcDateTime && handle.Stat().LastWrite == time.AddHours(1));

        if (Environment.Is64BitProcess && (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS()))
        {
            using var diskHandle = File.OpenHandle(path, share: FileShare.ReadWrite | FileShare.Delete);
            setter.SetInfo(new SetInfoRequest { LastWriteTimestamp = new FiletimeTimestamp(1704164645, 123456789) });

            var initial = LocalFileTimes.ReadModifiedTime(diskHandle);
            Check(initial.UnixSeconds == 1704164645);
            if (OperatingSystem.IsLinux())
                Check(initial.Nanoseconds == 123456789);

            CheckPartialUpdates(diskHandle, initial);
            Console.WriteLine(FormattableString.Invariant($"{RuntimeInformation.ProcessArchitecture} mtime before and after both partial updates = {initial.UnixSeconds}.{initial.Nanoseconds:D9}"));
        }

        if (OperatingSystem.IsLinux() && Environment.Is64BitProcess)
        {
            using var diskHandle = File.OpenHandle(path, share: FileShare.ReadWrite | FileShare.Delete);
            var expected = new FiletimeTimestamp(-102, 889_999_980);
            setter.SetInfo(new SetInfoRequest { LastWriteTimestamp = expected });
            Check(LocalFileTimes.ReadModifiedTime(diskHandle) == expected);
            CheckPartialUpdates(diskHandle, expected);
        }

        handle.Close();

        void CheckPartialUpdates(SafeFileHandle diskHandle, FiletimeTimestamp expected)
        {
            setter.SetInfo(new SetInfoRequest { LastAccessTime = time });
            Check(LocalFileTimes.ReadModifiedTime(diskHandle) == expected);
            Check(File.GetLastAccessTimeUtc(path) == time.UtcDateTime);

            setter.SetInfo(new SetInfoRequest { CreationTime = time });
            Check(LocalFileTimes.ReadModifiedTime(diskHandle) == expected);
            Check(File.GetLastAccessTimeUtc(path) == expected.ToDateTimeOffset().UtcDateTime);

            CheckExactModifiedTime(handle.Stat(), expected);

            var directory = backend.Open(new OpenOptions("", CreateDisposition.Open));
            try
            {
                CheckExactModifiedTime(directory.Enumerate("timestamps").Single(), expected);
            }
            finally
            {
                directory.Close();
            }
        }

        static void CheckExactModifiedTime(Smb.Server.Vfs.FileInfo info, FiletimeTimestamp expected)
        {
            Check(info.LastWrite == expected.ToDateTimeOffset());
            Check(info.CreationTimestamp == expected && info.LastAccessTimestamp == expected && info.LastWriteTimestamp == expected);
        }
    }

    [Fact(DisplayName = "Windows local file and directory metadata", Skip = "Requires Windows", SkipUnless = nameof(IsWindows))]
    public static void WindowsLocalMetadata()
    {
        if (!OperatingSystem.IsWindows())
            return;

        using var root = new ScratchDirectory();
        var backend = new LocalBackend(root.Path);
        var parent = backend.Open(new OpenOptions("", CreateDisposition.Open));

        try
        {
            CheckEntry("file", false);
            CheckEntry("directory", true);
        }
        finally
        {
            parent.Close();
        }

        void CheckEntry(string name, bool directory)
        {
            var path = Path.Combine(root.Path, name);
            long size = directory ? 0 : 4;

            var entry = backend.Open(new OpenOptions(name, directory ? CreateDisposition.Open : CreateDisposition.OverwriteIf, directory));
            if (!directory)
            {
                try
                {
                    Check(entry.Write(0, [1, 2, 3, 4, 5]) == 5);
                }
                finally
                {
                    entry.Close();
                }

                entry = backend.Open(new OpenOptions(name, CreateDisposition.Open));
            }

            var originalAttributes = File.GetAttributes(path);
            var seededAttributes = originalAttributes | FileAttributes.System;

            try
            {
                File.SetAttributes(path, seededAttributes);

                var initial = new DateTimeOffset(2024, 1, 2, 3, 4, 5, TimeSpan.Zero).AddTicks(1_234_567);
                var access = initial.AddHours(-1).AddTicks(1);
                var creation = File.GetCreationTimeUtc(path);
                if (directory)
                {
                    Directory.SetLastWriteTimeUtc(path, initial.UtcDateTime);
                    Directory.SetLastAccessTimeUtc(path, access.UtcDateTime);
                }
                else
                {
                    File.SetLastWriteTimeUtc(path, initial.UtcDateTime);
                    File.SetLastAccessTimeUtc(path, access.UtcDateTime);
                }

                var setter = (ISetInfoer)entry;
                if (!directory)
                    setter.SetInfo(new SetInfoRequest { EndOfFile = size, LastAccessTime = access, LastWriteTime = initial });

                Verify("initial", initial, access, seededAttributes);

                setter.SetInfo(new SetInfoRequest { LastAccessTime = access.AddTicks(1) });
                Verify("access-only", initial, access.AddTicks(1), seededAttributes);

                setter.SetInfo(new SetInfoRequest { CreationTime = access });
                Verify("creation-only", initial, initial, seededAttributes);

                var explicitWrite = new FiletimeTimestamp(-1, 123_456_789);
                var roundedWrite = new FiletimeTimestamp(-1, 123_456_800).ToDateTimeOffset();
                setter.SetInfo(new SetInfoRequest { LastWriteTimestamp = explicitWrite });
                Verify("write-only", roundedWrite, initial, seededAttributes);

                setter.SetInfo(new SetInfoRequest { LastAccessTime = access, LastWriteTime = initial, CreationTime = access });
                Verify("explicit", initial, access, seededAttributes);

                setter.SetInfo(new SetInfoRequest { ChangeTime = access, Attributes = 1 });
                setter.SetInfo(new SetInfoRequest());
                Verify("omitted", initial, access, seededAttributes);

                setter.SetInfo(new SetInfoRequest { Attributes = 2 });
                setter.SetInfo(new SetInfoRequest { Attributes = 0 });
                Verify("read-only", initial, access, seededAttributes | FileAttributes.ReadOnly);

                void Verify(string step, DateTimeOffset write, DateTimeOffset expectedAccess, FileAttributes attributes)
                {
                    var before = DateTimeOffset.UtcNow;
                    var stat = entry.Stat();
                    var listing = parent.Enumerate(name).Single();
                    var after = DateTimeOffset.UtcNow;
                    var exact = new FiletimeTimestamp(write.ToUnixTimeSeconds(), (int)(write.UtcTicks % TimeSpan.TicksPerSecond) * 100);
                    foreach (var (source, info) in new[] { ("stat", stat), ("listing", listing) })
                    {
                        if (info.Name != name || info.Size != size || info.IsDir != directory || info.Attributes != 0 || info.CreationTime != write || info.LastAccess != write || info.LastWrite != write ||
                            info.CreationTimestamp != exact || info.LastAccessTimestamp != exact || info.LastWriteTimestamp != exact ||
                            info.ChangeTime < before || info.ChangeTime > after)
                        {
                            throw new InvalidOperationException($"Unexpected {name} {source} metadata at {step}: {info}");
                        }
                    }

                    if (File.GetCreationTimeUtc(path) != creation || File.GetLastAccessTimeUtc(path) != expectedAccess.UtcDateTime || File.GetLastWriteTimeUtc(path) != write.UtcDateTime || File.GetAttributes(path) != attributes)
                        throw new InvalidOperationException($"Unexpected {name} filesystem metadata at {step}.");
                }
            }
            finally
            {
                entry.Close();
                File.SetAttributes(path, originalAttributes);
            }
        }
    }

    [Fact(DisplayName = "Directory enumeration")]
    public static void Enumeration()
    {
        using var root = new ScratchDirectory();
        var backend = new LocalBackend(root.Path);
        CreateDirectory(backend, "listing");
        CreateDirectory(backend, "listing/nested");
        File.WriteAllText(Path.Combine(root.Path, "listing", "z.txt"), "");
        File.WriteAllText(Path.Combine(root.Path, "listing", "a.txt"), "");
        File.WriteAllText(Path.Combine(root.Path, "listing", "𝄞.txt"), "");

        var directory = backend.Open(new OpenOptions("listing", CreateDisposition.Open, createDir: true));
        Check(directory.Enumerate("").Select(info => info.Name).SequenceEqual(["a.txt", "nested", "z.txt", "𝄞.txt"]));
        Check(directory.Enumerate("[^a-z].txt").Single().Name == "𝄞.txt");
        Check(directory.Enumerate("?.txt").Count() == 3);
        Check(directory.Enumerate("nest*").Single().IsDir);
        Throws<ArgumentException>(() => directory.Enumerate("[").ToArray());
        directory.Close();

        var created = backend.Open(new OpenOptions("new", CreateDisposition.Open, createDir: true));
        Check(created.Stat().IsDir);
        created.Close();
        backend.Remove("listing");
        Check(!Directory.Exists(Path.Combine(root.Path, "listing")));
    }

    [Fact(DisplayName = "Directory enumeration distinguishes a regular file from a missing path")]
    public static void EnumerationPathErrors()
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
            return;

        using var root = new ScratchDirectory();
        var backend = new LocalBackend(root.Path);
        var path = Path.Combine(root.Path, "entry");
        File.WriteAllText(path, "file");

        var handle = backend.Open(new OpenOptions("entry", CreateDisposition.Open));
        try
        {
            var listing = handle.Enumerate("*");
            Check(Throws<IOException>(() => listing.ToArray()).HResult == 20);

            File.Move(path, Path.Combine(root.Path, "renamed"));
            Throws<DirectoryNotFoundException>(() => listing.ToArray());

            Directory.CreateDirectory(path);
            File.WriteAllText(Path.Combine(path, "child"), "data");
            Check(listing.Single().Name == "child");
            Check(!handle.Stat().IsDir);
        }
        finally
        {
            handle.Close();
        }
    }

    [Fact(DisplayName = "Directory enumeration during file changes")]
    public static void EnumerationMutation()
    {
        using var root = new ScratchDirectory();
        foreach (var name in new[] { "c", "b", "a" })
            File.WriteAllText(Path.Combine(root.Path, name), "1");

        var backend = new LocalBackend(root.Path);
        var directory = backend.Open(new OpenOptions("", CreateDisposition.Open));

        try
        {
            var listing = directory.Enumerate("*");
            var first = new List<(string Name, long Size)>();
            using (var iterator = listing.GetEnumerator())
            {
                Check(iterator.MoveNext());
                first.Add((iterator.Current.Name, iterator.Current.Size));
                File.WriteAllText(Path.Combine(root.Path, "b"), "123");
                File.Delete(Path.Combine(root.Path, "c"));
                File.WriteAllText(Path.Combine(root.Path, "d"), "1234");
                while (iterator.MoveNext())
                    first.Add((iterator.Current.Name, iterator.Current.Size));
            }

            (string, long)[] expected = OperatingSystem.IsLinux() || OperatingSystem.IsMacOS() ? [("a", 1), ("b", 3)] : [("a", 1), ("b", 1), ("c", 1)];

            var second = listing.Select(entry => (entry.Name, entry.Size)).ToArray();
            Check(first.SequenceEqual(expected));
            Check(second.SequenceEqual([("a", 1L), ("b", 3L), ("d", 4L)]));
            Console.WriteLine($"Directory entries during mutation [{FormatEntries(first)}], after mutation [{FormatEntries(second)}]");
        }
        finally
        {
            directory.Close();
        }

        static string FormatEntries(IEnumerable<(string Name, long Size)> entries) => string.Join(" ", entries.Select(entry => FormattableString.Invariant($"{entry.Name}:{entry.Size}")));
    }

    [Fact(DisplayName = "Directory enumeration after replacing the directory")]
    public static void EnumerationDirectoryReplacement()
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
            return;

        using var root = new ScratchDirectory();
        using var outside = new ScratchDirectory();
        var backend = new LocalBackend(root.Path);
        var path = Path.Combine(root.Path, "listing");
        Directory.CreateDirectory(path);
        File.WriteAllText(Path.Combine(path, "a"), "1");
        File.WriteAllText(Path.Combine(path, "b"), "1");

        var directory = backend.Open(new OpenOptions("listing", CreateDisposition.Open));
        try
        {
            var listing = directory.Enumerate("*");
            using (var iterator = listing.GetEnumerator())
            {
                Check(iterator.MoveNext() && iterator.Current.Name == "a");
                Directory.Move(path, Path.Combine(root.Path, "moved"));
                Directory.CreateDirectory(path);
                File.WriteAllText(Path.Combine(path, "a"), "123");
                File.WriteAllText(Path.Combine(path, "b"), "1234");
                Check(!iterator.MoveNext());
            }

            using var replacement = listing.GetEnumerator();
            Check(replacement.MoveNext() && replacement.Current.Size == 3);
            Directory.Move(path, Path.Combine(root.Path, "replacement"));
            File.WriteAllText(Path.Combine(outside.Path, "b"), "outside");
            Directory.CreateSymbolicLink(path, outside.Path);
            Throws<UnauthorizedAccessException>(() => replacement.MoveNext());
            Directory.Delete(path);
        }
        finally
        {
            directory.Close();
        }
    }

    [Fact(DisplayName = "Directory enumeration after redirecting ancestor paths")]
    public static void EnumerationAncestorRedirect()
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
            return;

        using var root = new ScratchDirectory();
        var parent = Path.Combine(root.Path, "parent");
        var share = Path.Combine(parent, "share");
        var nested = Path.Combine(share, "nested");
        var path = Path.Combine(nested, "listing");
        Directory.CreateDirectory(path);
        File.WriteAllText(Path.Combine(path, "a"), "1");
        File.WriteAllText(Path.Combine(path, "b"), "12");

        var backend = new LocalBackend(share);
        var directory = backend.Open(new OpenOptions("nested/listing", CreateDisposition.Open));

        try
        {
            var listing = directory.Enumerate("*");
            using (var iterator = listing.GetEnumerator())
            {
                Check(iterator.MoveNext() && iterator.Current.Name == "a");

                var movedParent = Path.Combine(root.Path, "moved");
                Directory.Move(parent, movedParent);
                Directory.CreateSymbolicLink(parent, "moved");
                Throws<UnauthorizedAccessException>(() => iterator.MoveNext());
                Directory.Delete(parent);
                Directory.Move(movedParent, parent);
            }

            using (var iterator = listing.GetEnumerator())
            {
                Check(iterator.MoveNext() && iterator.Current.Name == "a");
                Directory.Move(nested, Path.Combine(share, "moved"));
                Directory.CreateSymbolicLink(nested, "moved");
                Check(!iterator.MoveNext());
            }

            Check(listing.Select(entry => (entry.Name, entry.Size)).SequenceEqual([("a", 1L), ("b", 2L)]));
        }
        finally
        {
            directory.Close();
        }
    }

    [Fact(DisplayName = "Go filesystem search patterns")]
    public static void FilePatterns()
    {
        var fixturePath = Path.Combine(AppContext.BaseDirectory, "Reference", "file-pattern.json");
        using var fixtures = JsonDocument.Parse(File.ReadAllText(fixturePath));
        var platform = OperatingSystem.IsWindows() ? "windows" : "unix";
        foreach (var fixture in fixtures.RootElement.EnumerateArray())
        {
            var pattern = fixture.GetProperty("pattern").GetString()!;
            var name = fixture.GetProperty("name").GetString()!;
            var expected = fixture.GetProperty(platform).GetString()!;
            var matcher = FilePattern.FromString(pattern);
            string result;

            try
            {
                result = matcher.Matches(name) ? "match" : "miss";
            }
            catch (ArgumentException error) when (error.ParamName == "pattern")
            {
                result = "bad";
            }

            if (result != expected)
                throw new InvalidOperationException($"Pattern \"{pattern}\" with name \"{name}\" returned {result}, expected {expected}.");
        }

        using var root = new ScratchDirectory();
        var backend = new LocalBackend(root.Path);
        var directory = backend.Open(new OpenOptions("", CreateDisposition.Open));

        try
        {
            Check(!directory.Enumerate("[").Any());
            File.WriteAllText(Path.Combine(root.Path, "日"), "");
            Check(directory.Enumerate("*??").Single().Name == "日");
            Check(!directory.Enumerate("z*[").Any());
            File.WriteAllText(Path.Combine(root.Path, "é"), "");
            Check(directory.Enumerate("*[�]").Any(entry => entry.Name == "é"));
            File.WriteAllText(Path.Combine(root.Path, "z"), "");
            Throws<ArgumentException>(() => directory.Enumerate("z*[").ToArray());

            var error = Throws<ArgumentException>(() => directory.Enumerate("[é\"\t\n").ToArray());
            Check(error.ParamName == "pattern");
            Check(error.Message == """vfs: bad search pattern "[é\"\t\n": syntax error in pattern""");
        }
        finally
        {
            directory.Close();
        }
    }

    [Fact(DisplayName = "Directory handle across rename and removal")]
    public static void DirectoryMetadata()
    {
        using var root = new ScratchDirectory();
        var backend = new LocalBackend(root.Path);
        CreateDirectory(backend, "parent");

        var openPath = OperatingSystem.IsWindows() ? @"parent\original" : "parent/original";
        var original = backend.Open(new OpenOptions(openPath, CreateDisposition.Open, createDir: true));
        var sourcePath = Path.Combine(root.Path, "parent", "original");
        var targetPath = Path.Combine(root.Path, "parent", "target");

        try
        {
            var stat = original.Stat();
            Check(stat.IsDir && stat.Name == "original");
            if (OperatingSystem.IsWindows())
            {
                Throws<IOException>(() => ((IRenamer)original).Rename("target", true));
                Check(Directory.Exists(sourcePath) && !Directory.Exists(targetPath));
            }
            else
            {
                Directory.CreateDirectory(targetPath);

                var marker = Path.Combine(targetPath, "marker");
                File.WriteAllText(marker, "present");
                Throws<ObjectNameCollisionException>(() => ((IRenamer)original).Rename("target", true));
                Check(File.Exists(marker) && Directory.Exists(sourcePath));
                File.Delete(marker);
                Throws<ObjectNameCollisionException>(() => ((IRenamer)original).Rename("target", true));
                Throws<ObjectNameCollisionException>(() => ((IRenamer)original).Rename("original", true));
                Check(Directory.Exists(sourcePath) && Directory.Exists(targetPath));
                Directory.Delete(targetPath);
                ((IRenamer)original).Rename("target", true);
                Check(Directory.Exists(targetPath) && !Directory.Exists(sourcePath));
                Throws<FileNotFoundException>(() => ((IRenamer)original).Rename("target", true));
                Check(original.Stat().IsDir && original.Stat().Name == "original");
                backend.Remove("parent/target");
                Check(original.Stat().IsDir && original.Stat().Name == "original");
            }
        }
        finally
        {
            original.Close();
        }

        if (OperatingSystem.IsWindows())
        {
            ((IRenamer)original).Rename("target", true);
            Check(Directory.Exists(targetPath) && !Directory.Exists(sourcePath));
            backend.Remove("parent/target");
            Check(!Directory.Exists(targetPath));
        }

        Throws<UnauthorizedAccessException>(() => backend.Remove(""));
    }

    [Fact(DisplayName = "Local read and same-file copy with a partial read error")]
    public static void LocalPartialRead()
    {
        using var root = new ScratchDirectory();
        const string name = "partial-read";
        const long sourceOffset = 1;
        const int requested = 4;
        const int prefixLength = 2;

        var path = Path.Combine(root.Path, name);
        File.WriteAllBytes(path, [10, 20, 30, 40, 50, 60, 70, 80]);

        var readError = new IOException("Scripted storage read failure.");
        var backend = new LocalBackend(root.Path, ReadPrefixThenFail);

        var handle = backend.Open(new OpenOptions(name, CreateDisposition.Open));
        try
        {
            byte[] buffer = [255, 255, 255, 255];

            var partial = Throws<HandleIoException>(() => handle.Read(sourceOffset, buffer));
            Check(partial.BytesTransferred == prefixLength && ReferenceEquals(partial.InnerException, readError));
            Check(buffer.AsSpan().SequenceEqual(new byte[] { 20, 30, 255, 255 }));
            Array.Fill(buffer, (byte)255);

            var result = handle.ReadWithError(sourceOffset, buffer);
            Check(result == (prefixLength, readError));
            Check(buffer.AsSpan().SequenceEqual(new byte[] { 20, 30, 255, 255 }));

            var firstRead = Throws<IOException>(() => handle.Read(sourceOffset + prefixLength, new byte[prefixLength]));
            Check(ReferenceEquals(firstRead, readError));
        }
        finally
        {
            handle.Close();
        }

        var copy = Throws<IOException>(() => backend.CopyChunk(name, sourceOffset, 5, requested));
        Check(ReferenceEquals(copy, readError));
        byte[] expected = [10, 20, 30, 40, 50, 20, 30, 80];
        Check(File.ReadAllBytes(path).AsSpan().SequenceEqual(expected));

        var writeError = Throws<ArgumentOutOfRangeException>(() => backend.CopyChunk(name, sourceOffset, -1, requested));
        Check(writeError.ParamName == "destinationOffset");

        var noPrefix = Throws<IOException>(() => backend.CopyChunk(name, sourceOffset + prefixLength, -1, prefixLength));
        Check(ReferenceEquals(noPrefix, readError));
        Check(File.ReadAllBytes(path).AsSpan().SequenceEqual(expected));

        int ReadPrefixThenFail(SafeFileHandle file, Span<byte> buffer, long offset)
        {
            if (offset == sourceOffset)
            {
                Check(buffer.Length == requested);
                return RandomAccess.Read(file, buffer[..prefixLength], offset);
            }

            Check(offset == sourceOffset + prefixLength && buffer.Length == requested - prefixLength);
            throw readError;
        }
    }

    [Fact(DisplayName = "Same-file copy with overlapping ranges and partial EOF")]
    public static void Copy()
    {
        using var root = new ScratchDirectory();
        var backend = new LocalBackend(root.Path);
        ICopier copier = backend;

        var path = Path.Combine(root.Path, "copy");
        File.WriteAllBytes(path, [1, 2, 3, 4, 5, 6]);
        backend.CopyChunk("copy", 0, 3, 2);
        Check(File.ReadAllBytes(path).SequenceEqual(new byte[] { 1, 2, 3, 1, 2, 6 }));
        Throws<EndOfStreamException>(() => backend.CopyChunk("copy", 5, 0, 2));
        Check(File.ReadAllBytes(path)[0] == 6);

        Check(Throws<ArgumentOutOfRangeException>(() => copier.CopyChunk("copy", -1, -1, 1)).ParamName == "sourceOffset");
        Check(Throws<ArgumentOutOfRangeException>(() => copier.CopyChunk("copy", 5, -1, 2)).ParamName == "destinationOffset");
        Throws<EndOfStreamException>(() => copier.CopyChunk("copy", 6, -1, 1));
        copier.CopyChunk("copy", -1, -1, long.MinValue);
        Check(File.ReadAllBytes(path).SequenceEqual(new byte[] { 6, 2, 3, 1, 2, 6 }));

        const int chunk = 65536;

        var seed = new byte[chunk + 8];
        for (var i = 0; i < seed.Length; i++)
            seed[i] = (byte)(i % 251);

        // Build expected bytes from the original seed, including the bytes reread after the first write.
        CheckCopy("forward-overlap", seed, 0, 3, chunk + 3, false, [.. seed[..3], .. seed[..chunk], .. seed[(chunk - 3)..chunk], .. seed[(chunk + 6)..]]);
        CheckCopy("backward-overlap", seed, 3, 0, chunk + 3, false, [.. seed[3..(chunk + 6)], .. seed[(chunk + 3)..]]);
        CheckCopy("partial-final-read", seed, 4, 0, chunk + 8, true, [.. seed[4..], .. seed[^4..]]);

        var block = seed[..chunk];
        CheckCopy("append-full-blocks", block, 0, chunk, 2 * chunk + 3, false, [.. block, .. block, .. block, .. block[..3]]);
        CheckCopy("append-short-read", seed[..3], 0, 3, 6, true, [0, 1, 2, 0, 1, 2]);
        CheckCopy("zero-length", seed[..3], 19, 24, 0, false, [0, 1, 2]);
        Throws<FileNotFoundException>(() => backend.CopyChunk("missing", 19, 24, 0));
        Check(!File.Exists(Path.Combine(root.Path, "missing")));

        var readOnlyPath = Path.Combine(root.Path, "read-only");
        File.WriteAllBytes(readOnlyPath, [17]);

        var attributes = File.GetAttributes(readOnlyPath);
        File.SetAttributes(readOnlyPath, attributes | FileAttributes.ReadOnly);

        try
        {
            bool writable;
            try
            {
                using var probe = File.OpenHandle(readOnlyPath, FileMode.Open, FileAccess.Write);
                writable = true;
            }
            catch (UnauthorizedAccessException)
            {
                writable = false;
            }

            if (writable) // A privileged process may write a read-only file.
            {
                backend.CopyChunk("read-only", 1, 0, 0);
                Throws<EndOfStreamException>(() => backend.CopyChunk("read-only", 1, 0, 1));
            }
            else
            {
                Throws<UnauthorizedAccessException>(() => backend.CopyChunk("read-only", 1, 0, 0));
                Throws<UnauthorizedAccessException>(() => backend.CopyChunk("read-only", 1, 0, 1));
            }

            Check(File.ReadAllBytes(readOnlyPath).SequenceEqual(new byte[] { 17 }));
        }
        finally
        {
            File.SetAttributes(readOnlyPath, attributes);
        }

        void CheckCopy(string name, byte[] initial, int from, int to, int length, bool expectEof, byte[] expected)
        {
            var copyPath = Path.Combine(root.Path, name);
            File.WriteAllBytes(copyPath, initial);

            var observer = backend.Open(new OpenOptions(name, CreateDisposition.Open));
            try
            {
                if (expectEof)
                    Throws<EndOfStreamException>(() => backend.CopyChunk(name, from, to, length));
                else
                    backend.CopyChunk(name, from, to, length);

                var visible = new byte[expected.Length];
                if (observer.Stat().Size != expected.Length || observer.Read(0, visible) != expected.Length || !visible.AsSpan().SequenceEqual(expected))
                    throw new InvalidDataException($"Unexpected bytes or file size after {name}.");
            }
            finally
            {
                observer.Close();
            }

            Check(File.ReadAllBytes(copyPath).AsSpan().SequenceEqual(expected));
        }
    }

    [Fact(DisplayName = "Local backend root replacement")]
    public static void RootReplacement()
    {
        using var scratch = new ScratchDirectory();
        var first = Path.Combine(scratch.Path, "first");
        var replacement = Path.Combine(scratch.Path, "replacement-longer");
        foreach (var root in new[] { first, replacement })
        {
            Directory.CreateDirectory(Path.Combine(root, "listing"));
            File.WriteAllText(Path.Combine(root, "remove"), "remove candidate");
        }

        File.WriteAllText(Path.Combine(first, "file"), "abc");
        File.WriteAllText(Path.Combine(replacement, "file"), "UVWXYZ");
        File.WriteAllText(Path.Combine(first, "listing", "a"), "");
        File.WriteAllText(Path.Combine(first, "listing", "b"), "");
        File.WriteAllText(Path.Combine(replacement, "listing", "c"), "");

        var backend = new LocalBackend(first);
        var oldRoot = backend.Open(new OpenOptions("", CreateDisposition.Open));
        var oldFile = backend.Open(new OpenOptions("file", CreateDisposition.Open));
        var oldListing = backend.Open(new OpenOptions("listing", CreateDisposition.Open));

        try
        {
            using (var entries = oldListing.Enumerate("*").GetEnumerator())
            {
                Check(entries.MoveNext() && entries.Current.Name == "a");
                backend.Root = Path.Combine(first, "..", "replacement-longer") + Path.DirectorySeparatorChar;
                Check(backend.Root == replacement);
                Check(entries.MoveNext() && entries.Current.Name == "b" && !entries.MoveNext());
            }

            Check(oldListing.Enumerate("*").Select(entry => entry.Name).SequenceEqual(["a", "b"]));
            Throws<UnauthorizedAccessException>(() => ((IRenamer)oldRoot).Rename("renamed-root", false));
            Throws<UnauthorizedAccessException>(() => backend.Remove(".."));

            if (!OperatingSystem.IsWindows())
            {
                var alias = Path.Combine(scratch.Path, "alias");
                Directory.CreateSymbolicLink(alias, "replacement-longer");
                Throws<UnauthorizedAccessException>(() => backend.Root = alias);
                Throws<UnauthorizedAccessException>(() => backend.Root = Path.Combine(alias, "listing"));
                Check(backend.Root == replacement);

                File.CreateSymbolicLink(Path.Combine(first, "listing", "escape"), Path.Combine("..", "..", "replacement-longer", "file"));
                Check(oldListing.Enumerate("*").Select(entry => entry.Name).SequenceEqual(["a", "b"]));
            }

            var newListing = backend.Open(new OpenOptions("listing", CreateDisposition.Open));
            try
            {
                Check(newListing.Enumerate("*").Single().Name == "c");
            }
            finally
            {
                newListing.Close();
            }

            Span<byte> content = stackalloc byte[6];
            Check(oldFile.Stat().Size == 3 && oldFile.Read(0, content) == 3 && content[..3].SequenceEqual("abc"u8));

            var newFile = backend.Open(new OpenOptions("file", CreateDisposition.Open));
            try
            {
                Check(newFile.Read(0, content) == 6 && content.SequenceEqual("UVWXYZ"u8));
            }
            finally
            {
                newFile.Close();
            }

            Check(oldFile.Write(1, "!"u8) == 1);

            var modified = new DateTimeOffset(2024, 1, 15, 0, 0, 0, TimeSpan.Zero);
            ((ISetInfoer)oldFile).SetInfo(new SetInfoRequest { LastWriteTime = modified });
            Check(File.GetLastWriteTimeUtc(Path.Combine(first, "file")) == modified.UtcDateTime);
            if (!OperatingSystem.IsWindows())
                ((IRenamer)oldFile).Rename("renamed", false);

            CreateDirectory(backend, "../new");
            CreateDirectory(backend, "../new/nested");
            backend.CopyChunk("../file", 0, 3, 2);
            backend.Remove("../remove");
        }
        finally
        {
            oldListing.Close();
            oldFile.Close();
            oldRoot.Close();
        }

        if (OperatingSystem.IsWindows())
            ((IRenamer)oldFile).Rename("renamed", false);

        Check(File.ReadAllText(Path.Combine(first, "renamed")) == "a!c");
        Check(!Directory.Exists(Path.Combine(first, "new")) && File.Exists(Path.Combine(first, "remove")));
        Check(File.ReadAllText(Path.Combine(replacement, "file")) == "UVWUVZ");
        Check(Directory.Exists(Path.Combine(replacement, "new", "nested")) && !File.Exists(Path.Combine(replacement, "remove")));
    }

    [Fact(DisplayName = "Local share link policy")]
    public static void ShareLinks()
    {
        using var root = new ScratchDirectory();
        using var sibling = new ScratchDirectory();
        var backend = new LocalBackend(root.Path);
        var target = Path.Combine(root.Path, "regular.txt");
        var directoryPath = Path.Combine(root.Path, "tree");
        Directory.CreateDirectory(directoryPath);
        File.WriteAllBytes(target, [1, 2, 3]);
        File.WriteAllBytes(Path.Combine(directoryPath, "child.txt"), [4]);

        var otherFile = Path.Combine(sibling.Path, "ordinary.txt");
        File.WriteAllText(otherFile, "another directory");

        try
        {
            File.CreateSymbolicLink(Path.Combine(root.Path, "alias.txt"), "regular.txt");
            Directory.CreateSymbolicLink(Path.Combine(root.Path, "alias-tree"), "tree");
            File.CreateSymbolicLink(Path.Combine(directoryPath, "back.txt"), Path.Combine("..", "regular.txt"));
            File.CreateSymbolicLink(Path.Combine(root.Path, "chain.txt"), "alias.txt");
            File.CreateSymbolicLink(Path.Combine(root.Path, "other.txt"), otherFile);
        }
        catch (Exception error) when (OperatingSystem.IsWindows() && error.HResult == unchecked((int)0x80070522))
        {
            Console.WriteLine("SKIP Operating system denied the privilege to create symlinks.");
            return;
        }

        var alias = backend.Open(new OpenOptions("alias.txt", CreateDisposition.Open));
        var aliasInfo = alias.Stat();
        Check(aliasInfo.Name == "alias.txt" && aliasInfo.Size == 3 && !aliasInfo.IsDir);
        Span<byte> read = stackalloc byte[3];
        Check(alias.Read(0, read) == 3 && read.SequenceEqual(new byte[] { 1, 2, 3 }));
        Throws<UnauthorizedAccessException>(() => backend.Open(new OpenOptions("alias.txt", CreateDisposition.Overwrite)));

        var modified = DateTimeOffset.UnixEpoch.AddDays(20_000);
        ((ISetInfoer)alias).SetInfo(new SetInfoRequest { LastWriteTimestamp = Filetime.FiletimeToTime(Filetime.TimeToFiletime(modified)) });
        Check(File.GetLastWriteTimeUtc(target) == modified.UtcDateTime);
        Check(new System.IO.FileInfo(Path.Combine(root.Path, "alias.txt")).LinkTarget == "regular.txt");

        var aliasTree = backend.Open(new OpenOptions("alias-tree", CreateDisposition.Open));
        Check(aliasTree.Stat().Name == "alias-tree" && aliasTree.Stat().IsDir);
        Check(aliasTree.Enumerate("*").Select(info => info.Name).SequenceEqual(["back.txt", "child.txt"]));

        var child = backend.Open(new OpenOptions("alias-tree/child.txt", CreateDisposition.Open));
        Check(child.Read(0, read) == 1 && read[0] == 4);
        child.Close();
        if (OperatingSystem.IsWindows())
        {
            WindowsJunction();

            var windowsChild = backend.Open(new OpenOptions(@"alias-tree\child.txt", CreateDisposition.Open));
            Check(windowsChild.Read(0, read) == 1 && read[0] == 4);
            windowsChild.Close();
        }

        var back = backend.Open(new OpenOptions("tree/back.txt", CreateDisposition.Open));
        Check(back.Read(0, read) == 3 && read.SequenceEqual(new byte[] { 1, 2, 3 }));
        back.Close();
        Throws<UnauthorizedAccessException>(() => CreateDirectory(backend, "alias-tree/new"));
        Check(!Directory.Exists(Path.Combine(directoryPath, "new")));
        backend.CopyChunk("alias.txt", 0, 1, 2);
        Check(alias.Read(0, read) == 3 && read.SequenceEqual(new byte[] { 1, 1, 2 }));
        backend.CopyChunk("alias-tree/child.txt", 0, 1, 1);
        Check(File.ReadAllBytes(Path.Combine(directoryPath, "child.txt")).SequenceEqual(new byte[] { 4, 4 }));

        var removable = Path.Combine(directoryPath, "remove.txt");
        File.WriteAllText(removable, "temporary file");
        backend.Remove("alias-tree/remove.txt");
        Check(!File.Exists(removable));
        backend.Remove("alias-tree/back.txt");
        Check(new System.IO.FileInfo(Path.Combine(directoryPath, "back.txt")).LinkTarget is null && File.Exists(target));

        var directory = backend.Open(new OpenOptions("", CreateDisposition.Open));
        var entries = directory.Enumerate("*").ToArray();
        Check(entries.Select(info => info.Name).SequenceEqual(["alias-tree", "alias.txt", "regular.txt", "tree"]));
        Check(!entries[0].IsDir && !entries[1].IsDir && entries[3].IsDir);
        if (OperatingSystem.IsLinux())
            Check(entries[0].Size == "tree"u8.Length && entries[1].Size == "regular.txt"u8.Length);

        if (Environment.Is64BitProcess && (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS()))
        {
            var aliasPath = Path.Combine(root.Path, "alias.txt");
            var removedPath = Path.Combine(root.Path, "aliasz");
            File.CreateSymbolicLink(removedPath, "regular.txt");

            using var iterator = directory.Enumerate("alias*").GetEnumerator();
            Check(iterator.MoveNext() && iterator.Current.Name == "alias-tree");

            var stamp = new FiletimeTimestamp(1704164645, 123456789);
            File.Delete(aliasPath);
            File.CreateSymbolicLink(aliasPath, "tree");
            LocalFileTimes.Set(aliasPath, null, false, new SetInfoRequest { LastWriteTimestamp = stamp });
            File.Delete(removedPath);
            Check(iterator.MoveNext() && iterator.Current.Name == "alias.txt" && !iterator.Current.IsDir && iterator.Current.Size == "tree"u8.Length);
            Check(iterator.Current.LastWriteTimestamp == stamp && iterator.Current.CreationTimestamp == stamp && iterator.Current.LastAccessTimestamp == stamp);
            Check(!iterator.MoveNext());
            File.Delete(aliasPath);
            File.CreateSymbolicLink(aliasPath, "regular.txt");
        }

        directory.Close();

        Throws<UnauthorizedAccessException>(() => backend.Open(new OpenOptions("chain.txt", CreateDisposition.Open)));
        Throws<UnauthorizedAccessException>(() => backend.Open(new OpenOptions("other.txt", CreateDisposition.Open)));
        Throws<UnauthorizedAccessException>(() => backend.Remove("other.txt"));
        Throws<UnauthorizedAccessException>(() => new LocalBackend(Path.Combine(root.Path, "alias-tree")));

        ((IRenamer)alias).Rename("renamed-alias.txt", false);

        var originalDirectory = aliasTree.Stat();
        ((IRenamer)aliasTree).Rename("renamed-tree", false);
        Check(new System.IO.FileInfo(Path.Combine(root.Path, "renamed-alias.txt")).LinkTarget == "regular.txt");
        Check(new DirectoryInfo(Path.Combine(root.Path, "renamed-tree")).LinkTarget == "tree");
        Check(aliasTree.Stat().Name == "alias-tree" && aliasTree.Stat().LastWrite == originalDirectory.LastWrite);
        Throws<DirectoryNotFoundException>(() => aliasTree.Enumerate("*").ToArray());

        var replacement = Path.Combine(root.Path, "replacement");
        Directory.CreateDirectory(replacement);
        File.CreateSymbolicLink(Path.Combine(replacement, "new-alias.txt"), Path.Combine("..", "regular.txt"));
        Directory.CreateSymbolicLink(Path.Combine(root.Path, "alias-tree"), "replacement");
        Check(aliasTree.Enumerate("*").Single().Name == "new-alias.txt");
        Check(aliasTree.Stat().Name == "alias-tree" && aliasTree.Stat().LastWrite == originalDirectory.LastWrite);
        backend.Remove("alias-tree");
        alias.Close();
        aliasTree.Close();
        backend.Remove("renamed-alias.txt");
        backend.Remove("renamed-tree");
        Check(File.ReadAllBytes(target).SequenceEqual(new byte[] { 1, 1, 2 }));
        Check(File.Exists(target) && File.Exists(Path.Combine(directoryPath, "child.txt")) && File.Exists(otherFile));
    }

    [Fact(DisplayName = "Named pipe requests and responses")]
    public static void Pipes()
    {
        var backend = new PipeBackend();
        backend.Register("echo", input => input.Reverse().ToArray());

        var pipe = (IReadResultHandle)backend.Open(new OpenOptions("\\PIPE\\echo", CreateDisposition.Open));
        foreach (var (requested, quotedName) in new[]
        { (@"\PIPE\Echo", "\"Echo\""), (@"\PIPE\folder\missing", "\"folder\\\\missing\""), ("say\"hi\t\n", "\"say\\\"hi\\t\\n\""), ("é-📄-\u00a0-\u200b", "\"é-📄-\\u00a0-\\u200b\"") })
        {
            var error = Throws<IOException>(() => backend.Open(new OpenOptions(requested, CreateDisposition.Open)));
            Check(error.Message == $"vfs: pipe {quotedName} not found");
        }

        var info = pipe.Stat();
        Check(info.Name == "echo" && !info.IsDir && info.Size == 0);
        foreach (var time in new[] { info.CreationTime, info.LastWrite, info.LastAccess, info.ChangeTime })
            Check(time.EqualsExact(time.ToLocalTime()));

        Check(!pipe.Enumerate("*").Any());
        Check(!pipe.EnumerateBytes([0xff]).Any());

        Span<byte> output = stackalloc byte[2];
        Check(pipe.Read(900, output) == 0);
        Check(pipe.ReadWithResult(900, output) == default);
        Check(pipe.ReadWithError(900, output) == (0, null));
        Check(pipe.Write(700, [1]) == 1);
        Check(pipe.Write(600, [8, 9, 10]) == 3);
        Check(pipe.Read(123, output[..1]) == 1 && output[0] == 10);

        Check(pipe.Write(5, [4, 5, 6]) == 3);
        Span<byte> shorterRequest = stackalloc byte[] { 7 };
        Check(pipe.Write(4, shorterRequest) == 1);
        shorterRequest[0] = 99;
        Check(pipe.ReadWithResult(3, Span<byte>.Empty) == default);
        Check(pipe.ReadWithResult(2, output) == new HandleReadResult(2, false) && output.SequenceEqual(new byte[] { 9, 8 }));
        Check(pipe.ReadWithResult(1, output) == new HandleReadResult(1, false) && output[0] == 7);
        Check(pipe.Read(0, output) == 0);
        Check(((IPipeProcessor)pipe).ProcessPipe([1, 2]).SequenceEqual(new byte[] { 2, 1 }));

        var emptyCalls = 0;
        backend.Register("empty", input =>
        {
            Check(input.Length == 0);
            emptyCalls++;
            return null;
        });

        var empty = (IReadResultHandle)backend.Open(new OpenOptions("empty", CreateDisposition.Open));
        Check(empty.Write(0, []) == 0);
        Check(empty.ReadWithResult(0, output) == default && emptyCalls == 1);
        Check(empty.Write(0, [1]) == 1);
        Check(empty.Write(0, []) == 0);
        Check(empty.ReadWithResult(0, output) == default && emptyCalls == 2);
        Check(empty.ReadWithResult(0, output) == default && emptyCalls == 2);

        pipe.Close();
        pipe.Write(0, [5]);
        Check(pipe.Read(0, output) == 0);
        Check(pipe.ReadWithResult(0, output) == new HandleReadResult(0, true));
        Check(pipe.ReadWithError(0, output) == (0, HandleReadExtensions.EndOfFile));
        Check(((IPipeProcessor)pipe).ProcessPipe([1]).SequenceEqual(new byte[] { 1 }));
    }

    [Fact(DisplayName = "Named pipe handler replacement")]
    public static void PipeHandlerReplacement()
    {
        var backend = new PipeBackend();
        var originalCalls = 0;
        byte[] reply = [10, 20];
        backend.Register("service", input =>
        {
            Check(input.AsSpan().SequenceEqual(new byte[] { 7 }));
            originalCalls++;
            return reply;
        });

        var options = new OpenOptions(@"\PIPE\service", CreateDisposition.Open);
        var original = (IReadResultHandle)backend.Open(options);
        var info = original.Stat();
        Check(info.Name == "service" && info.Size == 0 && !info.IsDir && info.Attributes == 0);
        Check(info.CreationTime != default && info.CreationTime <= info.LastWrite && info.LastWrite <= info.LastAccess && info.LastAccess <= info.ChangeTime);
        byte[] request = [7];
        Check(original.Write(17, request) == 1);

        var replacementCalls = 0;
        backend.Register("service", input =>
        {
            replacementCalls++;
            input[0]++;
            return input;
        });

        var replacement = backend.Open(options);
        request[0] = 8;

        var directReply = ((IPipeProcessor)replacement).ProcessPipe(request);
        Check(directReply.AsSpan().SequenceEqual(new byte[] { 9 }) && request[0] == 8);
        replacement.Close();

        Check(originalCalls == 0 && replacementCalls == 1);
        Check(original.ReadWithResult(99, []) == default && originalCalls == 1);
        Span<byte> output = stackalloc byte[1];
        Check(original.Read(64, output) == 1 && output[0] == 10);
        reply[1] = 21;
        Check(original.Read(3, output) == 1 && output[0] == 21);
        Check(original.ReadWithResult(0, output) == default && originalCalls == 1 && replacementCalls == 1);
        original.Close();
        Check(original.Stat() == info);
    }

    [Fact(DisplayName = "Nullable named pipe buffered requests")]
    public static void NullablePipeBufferedRequests()
    {
        var backend = new PipeBackend();
        var requests = new List<byte[]?>();
        backend.RegisterNullable("echo", input =>
        {
            requests.Add(input);
            return input;
        });

        var handle = (IReadResultHandle)backend.Open(new OpenOptions("echo", CreateDisposition.Open));
        var output = new byte[2];
        Check(handle.ReadWithResult(0, output) == default && requests.Count == 0);
        foreach (var emptyRequest in new byte[]?[] { [], null })
        {
            var before = requests.Count;
            Check(handle.Write(0, emptyRequest) == 0);
            Check(handle.ReadWithResult(0, output) == default && requests.Count == before + 1 && requests[^1] is null);

            Check(handle.Write(0, [7, 8]) == 2);
            Check(handle.Write(0, emptyRequest) == 0);
            Check(handle.ReadWithResult(0, output) == default && requests.Count == before + 2 && requests[^1] is { Length: 0 });
        }

        byte[] request = [7, 8];
        Check(handle.Write(0, request) == 2);
        request[0] = 9;
        Check(handle.ReadWithResult(0, output.AsSpan(0, 1)) == new HandleReadResult(1, false) && output[0] == 7);

        var retained = requests[^1] ?? throw new InvalidOperationException("The pipe callback did not receive the request.");
        retained[1] = 10;
        Check(handle.ReadWithResult(0, output) == new HandleReadResult(1, false) && output[0] == 10 && request[1] == 8);
        Check(handle.Write(0, []) == 0);
        Check(handle.ReadWithResult(0, output) == default && requests.Count == 6 && requests[^1] is null);
        Check(handle.ReadWithResult(0, output) == default && requests.Count == 6);
        handle.Close();
    }

    [Fact(DisplayName = "Nullable named pipe replies and handler replacement")]
    public static void NullablePipeRepliesAndReplacement()
    {
        var backend = new PipeBackend();
        var options = new OpenOptions("service", CreateDisposition.Open);
        backend.Register("service", input => input);

        var original = backend.Open(options);

        byte[]? reply = null;
        backend.RegisterNullable("service", input =>
        {
            Check(input is null);
            return reply;
        });

        var nullableHandle = backend.Open(options);
        var nullable = (IPipeProcessor)nullableHandle;
        Check(((IPipeProcessor)original).ProcessPipeOrNull([]) is { Length: 0 });
        Check(nullable.ProcessPipeOrNull([]) is null && nullable.ProcessPipe([]).Length == 0);

        reply = new byte[0];
        Check(ReferenceEquals(nullable.ProcessPipeOrNull([]), reply) && ReferenceEquals(nullable.ProcessPipe([]), reply));
        reply = [9];
        Check(ReferenceEquals(nullable.ProcessPipeOrNull([]), reply));

        backend.Register("service", input => [3, .. input]);

        var replacement = backend.Open(options);
        Check(((IPipeProcessor)replacement).ProcessPipe([]).AsSpan().SequenceEqual(new byte[] { 3 }));
        Check(ReferenceEquals(nullable.ProcessPipeOrNull([]), reply));
        Check(((IPipeProcessor)original).ProcessPipeOrNull([]) is { Length: 0 });
        replacement.Close();
        nullableHandle.Close();
        original.Close();
    }

    [Fact(DisplayName = "Named pipe concurrent callbacks")]
    public static void ConcurrentPipeReads()
    {
        var timeout = TimeSpan.FromSeconds(10);
        using var entered = new ManualResetEventSlim();
        using var resume = new ManualResetEventSlim();
        var backend = new PipeBackend();
        var calls = 0;
        backend.Register("echo", input =>
        {
            Interlocked.Increment(ref calls);
            if (input[0] == 1)
            {
                entered.Set();
                resume.Wait();
            }

            return input;
        });

        var pipe = (IReadResultHandle)backend.Open(new OpenOptions("echo", CreateDisposition.Open));
        byte[] first = [1, 2, 3];
        byte[] firstOutput = [0];
        Check(pipe.Write(0, first) == first.Length);
        Array.Fill<byte>(first, 99);

        var firstRead = ReadWithPausedCallback(pipe, firstOutput, () =>
        {
            Span<byte> output = stackalloc byte[1];
            Check(pipe.Read(0, output) == 0);
            Check(Volatile.Read(ref calls) == 1);
            Check(pipe.Write(0, [40, 41, 42]) == 3);
            byte[] second = [4, 5, 6];
            Check(pipe.Write(0, second) == second.Length);
            Array.Fill<byte>(second, 99);
            Check(pipe.Read(0, output) == 1 && output[0] == 4);

            Check(pipe.Write(0, [7, 8]) == 2);
            Check(pipe.Read(0, Span<byte>.Empty) == 0);
            Check(pipe.Read(0, output) == 1 && output[0] == 5);
            Check(Volatile.Read(ref calls) == 2);
            // Leave 6 unread while the first callback publishes its response.
        });

        Check(firstRead == new HandleReadResult(1, false) && firstOutput[0] == 1);
        Span<byte> remaining = stackalloc byte[4];
        Check(pipe.Read(0, remaining) == 2 && remaining[..2].SequenceEqual(new byte[] { 2, 3 }));
        Check(pipe.Read(0, Span<byte>.Empty) == 0);
        Check(Volatile.Read(ref calls) == 3);
        Check(pipe.Read(0, remaining) == 2 && remaining[..2].SequenceEqual(new byte[] { 7, 8 }));
        Check(pipe.Read(0, remaining) == 0);

        pipe.Close();
        foreach (var output in new byte[][] { [99], [] })
        {
            var closing = (IReadResultHandle)backend.Open(new OpenOptions("echo", CreateDisposition.Open));
            var expectedCalls = Volatile.Read(ref calls) + 1;
            Check(closing.Write(0, [1, 9]) == 2);

            var inFlight = ReadWithPausedCallback(closing, output, () =>
            {
                Check(closing.Write(0, [10]) == 1);
                closing.Close();
                CheckClosedReads(closing);
            });
            Check(inFlight == new HandleReadResult(output.Length, false));
            Check(output.Length == 0 || output[0] == 1);
            CheckClosedReads(closing);
            Check(Volatile.Read(ref calls) == expectedCalls);
        }

        static void CheckClosedReads(IReadResultHandle handle)
        {
            Span<byte> output = stackalloc byte[] { 99 };

            var eof = new HandleReadResult(0, true);
            Check(handle.ReadWithResult(0, output) == eof && output[0] == 99);
            Check(handle.ReadWithResult(0, Span<byte>.Empty) == eof);
        }

        HandleReadResult ReadWithPausedCallback(IReadResultHandle handle, byte[] output, Action whilePaused)
        {
            entered.Reset();
            resume.Reset();

            var read = Task.Factory.StartNew(() => handle.ReadWithResult(0, output), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            try
            {
                Check(entered.Wait(timeout));
                Task.Run(whilePaused).WaitAsync(timeout).GetAwaiter().GetResult();
            }
            finally
            {
                resume.Set();
                read.WaitAsync(timeout).GetAwaiter().GetResult();
            }

            return read.Result;
        }
    }

    [Fact(DisplayName = "SRVSVC bind, Unicode enumeration and fault")]
    public static void SrvsvcFixtures()
    {
        var handler = Srvsvc.CreateHandler([("DATA", "Files"), ("𝄞", "📄")]);
        var bind = Convert.FromHexString("05000b03100000001000000078654321");
        var enumerate = Convert.FromHexString("050000031000000018000000786543210000000000000f00");

        var bindAck = "05000c03100000004400000078654321d016d016b6530000" + "0d005c504950455c7372767376630000" + "0100000000000000045d888aeb1cc9119fe808002b10486002000000";
        var enumeration = "0500020310000000ac000000786543219400000000000000" + "010000000100000000000200020000000400020002000000" + "08000200000000000c000200100002000000000014000200" +
            "050000000000000005000000440041005400410000000000" +
            "060000000000000006000000460069006c00650073000000" +
            "03000000000000000300000034d81edd00000000" +
            "0300000000000000030000003dd8c4dc00000000" +
            "020000000000000000000000";
        Check(handler(bind)!.SequenceEqual(Convert.FromHexString(bindAck)));
        Check(handler(enumerate)!.SequenceEqual(Convert.FromHexString(enumeration)));
        enumerate[22]++;
        Check(handler(enumerate)!.SequenceEqual(Convert.FromHexString("050003031000000020000000786543211400000000000000e406000000000000")));
    }

    [Fact(DisplayName = "SRVSVC share capture")]
    public static void SrvsvcShareCapture()
    {
        var request = Convert.FromHexString("050000031000000018000000786543210000000000000f00");
        var empty = Convert.FromHexString("050002031000000038000000786543212000000000000000" + "0100000001000000000002000000000000000000000000000000000000000000");
        var initial = Convert.FromHexString("050002031000000078000000786543216000000000000000" + "01000000010000000000020001000000040002000100000008000200000000000c000200" +
            "050000000000000005000000440041005400410000000000060000000000000006000000460069006c00650073000000" +
            "010000000000000000000000");
        var replacement = Convert.FromHexString("05000203100000007c000000786543216400000000000000" + "01000000010000000000020001000000040002000100000008000200000000000c000200" +
            "05000000000000000500000045004400490054000000000008000000000000000800000055007000640061007400650064000000" +
            "010000000000000000000000");

        var first = ("DATA", "Files");
        var edit = ("EDIT", "Updated");
        var registrationOrder = Srvsvc.CreateHandler([("IPC$", "Remote IPC"), ("DATA", ""), ("caf\u00e9", ""), ("data", ""), ("DATA", ""), ("cafe\u0301", "")]);
        CheckResponse(registrationOrder, Convert.FromHexString(
            "050002031000000088010000786543217001000000000000" + "010000000100000000000200060000000400020006000000" + "08000200030000800c00020010000200000000001400020018000200000000001c000200" +
            "20000200000000002400020028000200000000002c000200300002000000000034000200" +
            "0500000000000000050000004900500043002400000000000b000000000000000b000000" +
            "520065006d006f0074006500200049005000430000000000" +
            "05000000000000000500000044004100540041000000000001000000000000000100000000000000" +
            "050000000000000005000000630061006600e9000000000001000000000000000100000000000000" +
            "05000000000000000500000064006100740061000000000001000000000000000100000000000000" +
            "05000000000000000500000044004100540041000000000001000000000000000100000000000000" +
            "06000000000000000600000063006100660065000103000001000000000000000100000000000000" +
            "060000000000000000000000"),
            "registration order");
        CheckResponse(Srvsvc.CreateHandler(null), empty, "null");
        CheckResponse(Srvsvc.CreateHandler(default(ImmutableArray<(string, string)>)), empty, "default immutable array");
        CheckResponse(Srvsvc.CreateHandler(ImmutableArray<(string, string)>.Empty), empty, "empty immutable array");
        CheckResponse(Srvsvc.CreateHandler(ImmutableArray.Create(first)), initial, "populated immutable array");

        var zeroInitialized = new (string Name, string Remark)[1];
        var blank = Convert.FromHexString("050002031000000068000000786543215000000000000000" + "01000000010000000000020001000000040002000100000008000200000000000c000200" +
            "0100000000000000010000000000000001000000000000000100000000000000" +
            "010000000000000000000000");
        CheckResponse(Srvsvc.CreateHandler(zeroInitialized), blank, "zero-initialized entry");

        var emptyList = new List<(string, string)>(1);
        var emptyHandler = Srvsvc.CreateHandler(emptyList);
        CheckResponse(emptyHandler, empty, "empty");
        emptyList.Add(first);
        CheckResponse(emptyHandler, empty, "append to empty");

        var array = new[] { first };
        var arrayHandler = Srvsvc.CreateHandler(array);
        CheckResponse(arrayHandler, initial, "array");
        array[0] = edit;
        CheckResponse(arrayHandler, replacement, "replace in array");
        Array.Resize(ref array, 2);
        array[1] = ("MORE", "");
        array[0] = first;
        CheckResponse(arrayHandler, replacement, "replace in resized array");

        var storage = new[] { ("SKIP", ""), first, ("MORE", "") };
        var segment = new ArraySegment<(string, string)>(storage, 1, 1);
        var segmentHandler = Srvsvc.CreateHandler(segment);
        CheckResponse(segmentHandler, initial, "array segment with offset");
        storage[1] = edit;
        CheckResponse(segmentHandler, replacement, "replace in array segment");

        var builder = ImmutableArray.CreateBuilder<(string, string)>(2);
        builder.Add(first);

        var original = ImmutableCollectionsMarshal.AsMemory(builder);
        var builderHandler = Srvsvc.CreateHandler(builder);
        builder.Add(("MORE", ""));
        builder[0] = edit;
        CheckResponse(builderHandler, replacement, "builder edit within capacity");
        builder.Add(("GROW", ""));
        builder[0] = first;
        CheckResponse(builderHandler, replacement, "builder edit after growth");
        original.Span[0] = first;
        CheckResponse(builderHandler, initial, "edit through original builder storage");

        var list = new List<(string, string)>(2) { first };
        var listHandler = Srvsvc.CreateHandler(list);
        var readOnlyHandler = Srvsvc.CreateHandler(list.AsReadOnly());
        CheckList(initial, "initial entries");
        list.Add(("MORE", ""));
        CheckList(initial, "append within capacity");
        list[0] = edit;
        CheckList(replacement, "replace in original storage");
        list.Add(("GROW", ""));
        CheckList(replacement, "append beyond capacity");
        list[0] = first;
        CheckList(initial, "replace after growth");
        list.Clear();
        CheckList(empty, "clear");

        void CheckList(byte[] expected, string stage)
        {
            CheckResponse(listHandler, expected, $"list {stage}");
            CheckResponse(readOnlyHandler, expected, $"read-only list {stage}");
        }

        void CheckResponse(PipeHandler handler, byte[] expected, string stage)
        {
            var actual = handler(request);
            if (actual is null || !actual.AsSpan().SequenceEqual(expected))
                throw new InvalidOperationException($"Unexpected SRVSVC enumeration for {stage}.");
        }
    }

    private static void CreateDirectory(IBackend backend, string path) => backend.Open(new OpenOptions(path, CreateDisposition.Create, createDir: true)).Close();

    private static void CheckCreateAccess(IHandle handle)
    {
        var setter = (ISetInfoer)handle;
        if (OperatingSystem.IsWindows())
        {
            Check(handle.Write(0, [5]) == 1);
            setter.SetInfo(new SetInfoRequest { EndOfFile = 0 });
            Check(handle.Stat().Size == 0);
        }
        else
        {
            Throws<UnauthorizedAccessException>(() => handle.Write(0, [5]));
            Throws<UnauthorizedAccessException>(() => setter.SetInfo(new SetInfoRequest { EndOfFile = 1 }));
        }
    }

    private static void CheckNegativeOffset(string operation, string path, Exception? error)
    {
        if (error is not ArgumentOutOfRangeException { ParamName: "offset", ActualValue: -1L } ||
            ((OperatingSystem.IsLinux() || OperatingSystem.IsWindows()) && !error.Message.StartsWith($"{operation} {path}: negative offset", StringComparison.Ordinal)))
        {
            throw new InvalidOperationException($"Unexpected {operation} error for {path}.", error);
        }
    }

    private static void WindowsJunction()
    {
        var root = Directory.CreateTempSubdirectory("smb-junction-");
        var target = Path.Combine(root.FullName, "tree");
        var junction = Path.Combine(root.FullName, "junction");
        Exception? failure = null;

        try
        {
            Directory.CreateDirectory(target);

            using var mklink = Process.Start(new ProcessStartInfo
            {
                FileName = "cmd.exe",
                WorkingDirectory = root.FullName,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                ArgumentList = { "/d", "/c", "mklink", "/J", "junction", target },
            }) ?? throw new InvalidOperationException("Cannot create a junction fixture.");
            Check(mklink.WaitForExit(5000) && mklink.ExitCode == 0);

            var backend = new LocalBackend(root.FullName);
            Throws<UnauthorizedAccessException>(() => backend.Open(new OpenOptions("junction", CreateDisposition.Open)));
            Throws<UnauthorizedAccessException>(() => backend.Remove("junction"));

            var directory = backend.Open(new OpenOptions("", CreateDisposition.Open));
            try
            {
                Check(directory.Enumerate("*").Single().Name == "tree");
            }
            finally
            {
                directory.Close();
            }
        }
        catch (Exception error)
        {
            failure = error;
            throw;
        }
        finally
        {
            try
            {
                try
                {
                    Directory.Delete(junction, recursive: false);
                }
                catch (DirectoryNotFoundException)
                {
                }

                root.Delete(recursive: true);
            }
            catch (Exception cleanupError) when (failure is not null && cleanupError is IOException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"Junction fixture cleanup failed. {cleanupError.Message}");
            }
        }
    }

    private static void PipeInputOwnership(bool nullable)
    {
        var backend = new PipeBackend();
        byte[]? received = null;
        byte[]? Echo(byte[]? input)
        {
            received = input;
            if (input is { Length: > 0 })
                input[0]++;

            return input;
        }
        if (nullable)
            backend.RegisterNullable("echo", Echo);
        else
            backend.Register("echo", Echo);

        var handle = backend.Open(new OpenOptions("echo", CreateDisposition.Open));
        var processor = (IPipeProcessor)handle;
        byte[] storage = [6, 7, 8, 9];
        ReadOnlySpan<byte> request = storage.AsSpan(1, 2);

        var first = processor.ProcessPipeOrNull(request);
        var retained = received ?? throw new InvalidOperationException("The pipe callback did not receive the request.");
        Check(ReferenceEquals(first, retained) && retained.AsSpan().SequenceEqual(new byte[] { 8, 8 }));
        Check(storage.AsSpan().SequenceEqual(new byte[] { 6, 7, 8, 9 }));
        storage[2] = 42;
        retained[0] = 0xa5;
        Check(first.AsSpan().SequenceEqual(new byte[] { 0xa5, 8 }) && storage[1] == 7);

        var second = processor.ProcessPipe(request);
        Check(ReferenceEquals(second, received) && second.AsSpan().SequenceEqual(new byte[] { 8, 42 }));
        Check(first.AsSpan().SequenceEqual(new byte[] { 0xa5, 8 }) && storage[1] == 7);

        foreach (var emptyRequest in new byte[]?[] { [], null })
        {
            received = retained;

            var result = processor.ProcessPipeOrNull(emptyRequest);
            Check(nullable ? result is null : result is { Length: 0 });
            Check(ReferenceEquals(result, received));
            Check(processor.ProcessPipe(emptyRequest).Length == 0);
        }

        handle.Close();
    }

    private static void Check(bool condition)
    {
        if (!condition)
            throw new InvalidOperationException("Assertion failed.");
    }

    private static T Throws<T>(Action action)
        where T : Exception
    {
        try
        {
            action();
        }
        catch (T error)
        {
            return error;
        }

        throw new InvalidOperationException($"Expected {typeof(T).Name}.");
    }
}

sealed class ScratchDirectory : IDisposable
{
    public string Path { get; } = Directory.CreateTempSubdirectory("smb-vfs-").FullName;

    public void Dispose() => Directory.Delete(Path, recursive: true);
}

internal static class UnixTestMode
{
    [DllImport("libc", EntryPoint = "umask")]
    internal static extern uint Umask(uint mask);
}
