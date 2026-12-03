// Recursive directory operations are adapted from go-smb2 all.go.
// Copyright 2009 The Go Authors. Portions copyright 2016 Hiroshi Ioka.
// See the root LICENSE file for the BSD license.

using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using static Smb.Client.ClientFileWire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

namespace Smb.Client;

/// <summary>Access and creation flags for opening a remote SMB file.</summary>
[Flags]
public enum SmbOpenFlags
{
    ReadOnly = 0,
    WriteOnly = 1,
    ReadWrite = 2,
    Create = 0x40,
    Exclusive = 0x80,
    Truncate = 0x200,
    Append = 0x400,
    Sync = 0x101000,
}

public sealed partial class SmbShare : IAsyncDisposable
{
    public const UnixFileMode DefaultFileMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.OtherRead | UnixFileMode.OtherWrite;

    private readonly SmbTree _tree;
    private readonly OperationCancellation _context;
    private readonly SmbDfsMount? _dfs;
    private readonly SmbTree? _namespaceTree;

    public string Path => _dfs?.Path ?? _tree.Path;
    public bool IsEncrypted => _tree.Connection.EncryptData || (_tree.Flags & ShareEncryptData) != 0;

    internal OperationCancellation Context => _context;
    internal NegotiatedParameters Parameters => _tree.Connection.Parameters;
    internal SmbTree Tree => _tree;

    internal SmbShare(SmbTree tree, OperationCancellation context, SmbDfsMount? dfs = null, SmbTree? namespaceTree = null)
    {
        _tree = tree;
        _context = context;
        _dfs = dfs;
        _namespaceTree = namespaceTree;
    }

    public SmbShare WithContext(CancellationToken token) => WithOperationContext(token);

    /// <summary>Returns a view that uses the given deadline context for share and file operations.</summary>
    public SmbShare WithDeadline(SmbDeadline deadline)
    {
        ArgumentNullException.ThrowIfNull(deadline);
        return WithOperationContext(deadline.Context);
    }

    /// <summary>Sends a tree disconnect request and validates the reply, including on repeated calls.</summary>
    /// <remarks>After a successful unmount, file and directory requests still use the original tree ID.</remarks>
    public Task UnmountAsync(CancellationToken cancellationToken = default) => DisconnectAsync(disposing: false, _context, cancellationToken);

    /// <summary>Disconnects the tree unless a previous unmount or disposal already succeeded.</summary>
    public ValueTask DisposeAsync() => new ValueTask(DisconnectAsync(disposing: true, default, CancellationToken.None));

    public Task<SmbFile> CreateAsync(string name, CancellationToken cancellationToken = default) => OpenFileAsync(name, FileMode.Create, FileAccess.ReadWrite, DefaultFileMode, cancellationToken);

    public Task<SmbFile> OpenAsync(string name, CancellationToken cancellationToken = default) => OpenFileAsync(name, FileMode.Open, FileAccess.Read, 0, cancellationToken);

    public Task<SmbFile> OpenFileAsync(string name, FileMode mode, FileAccess access, UnixFileMode permissions = DefaultFileMode, CancellationToken cancellationToken = default)
    {
        var accessFlags = access switch
        {
            FileAccess.Read => SmbOpenFlags.ReadOnly,
            FileAccess.Write => SmbOpenFlags.WriteOnly,
            FileAccess.ReadWrite => SmbOpenFlags.ReadWrite,
            _ => throw new ArgumentOutOfRangeException(nameof(access)),
        };
        SmbOpenFlags modeFlags = mode switch
        {
            FileMode.CreateNew => SmbOpenFlags.Create | SmbOpenFlags.Exclusive,
            FileMode.Create => SmbOpenFlags.Create | SmbOpenFlags.Truncate,
            FileMode.Open => 0,
            FileMode.OpenOrCreate => SmbOpenFlags.Create,
            FileMode.Append => SmbOpenFlags.Create | SmbOpenFlags.Append,
            FileMode.Truncate => SmbOpenFlags.Truncate,
            _ => throw new ArgumentOutOfRangeException(nameof(mode)),
        };
        return OpenFileAsync(name, accessFlags | modeFlags, permissions, cancellationToken);
    }

    public async Task<SmbFile> OpenFileAsync(string name, SmbOpenFlags flags, UnixFileMode permissions = DefaultFileMode, CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(_context, cancellationToken);
        return await OpenFileCoreAsync(name, flags, permissions, scope.Context, cancellationToken).ConfigureAwait(false);
    }

    public async Task CreateDirectoryAsync(string name, UnixFileMode permissions = DefaultFileMode, CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(_context, cancellationToken);
        await CreateDirectoryCoreAsync(name, scope.Context).ConfigureAwait(false);
    }

    public async Task CreateDirectoryAllAsync(string path, UnixFileMode permissions = DefaultFileMode, CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(_context, cancellationToken);
        await CreateDirectoryAllCoreAsync(path, scope.Context, cancellationToken).ConfigureAwait(false);
    }

    public async Task RemoveAsync(string name, CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(_context, cancellationToken);
        await RemoveWithRetryAsync(name, scope.Context, cancellationToken).ConfigureAwait(false);
    }

    public async Task RemoveAllAsync(string path, CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(_context, cancellationToken);
        await RemoveAllCoreAsync(path, scope.Context, cancellationToken).ConfigureAwait(false);
    }

    public async Task RenameAsync(string oldPath, string newPath, CancellationToken cancellationToken = default)
    {
        oldPath = ValidatePath("rename from", oldPath);
        newPath = ValidatePath("rename to", newPath);

        using var scope = new CancellationScope(_context, cancellationToken);
        try
        {
            var file = await OpenHandleAsync(oldPath, DeleteAccess, AttributeNormal, ShareDelete, FileOpen, OpenReparsePoint, false, false, false, scope.Context).ConfigureAwait(false);
            await UseHandleAsync(file, static async state =>
            {
                var (self, newPath, scope, file) = state;
                var destination = self._dfs is null ? newPath : await self.ResolveDfsRenameAsync(file, newPath, scope.Context).ConfigureAwait(false);
                var info = ClientMetadataWire.EncodeRename(0, 0, destination);
                await file.SetInfoAsync(FileRenameInformation, info, scope.Context).ConfigureAwait(false);
                return 0;
            }, (this, newPath, scope, file)).ConfigureAwait(false);
        }
        catch (Exception exception) when (IsOperationError(exception))
        {
            throw new SmbLinkException("rename", oldPath, newPath, exception);
        }
    }

    public async Task<string> ReadLinkAsync(string name, CancellationToken cancellationToken = default)
    {
        name = ValidatePath("readlink", name);

        using var scope = new CancellationScope(_context, cancellationToken);
        try
        {
            var file = await OpenMetadataAsync(name, FileReadAttributes, OpenReparsePoint, false, scope.Context).ConfigureAwait(false);
            var response = await UseHandleAsync(file,
                static state =>
                {
                    var (file, scope) = state;
                    return file.IoctlAsync(GetReparsePoint, default, file.MaxTransactSize, scope.Context);
                },
                (file, scope)
            ).ConfigureAwait(false);
            return DecodeSymlink(response.Output.Span);
        }
        catch (Exception exception) when (IsOperationError(exception))
        {
            throw new SmbPathException("readlink", name, exception);
        }
    }

    /// <summary>Reads a symbolic link and returns its target and path error together.</summary>
    /// <remarks>Share context cancellation returns a path error. Per-call cancellation during open
    /// or the reparse query and local disposal failures throw through the same path as
    /// <see cref="ReadLinkAsync"/>.</remarks>
    public async Task<SmbReadLinkResult> ReadLinkWithResultAsync(string name, CancellationToken cancellationToken = default)
    {
        try
        {
            return new SmbReadLinkResult(await ReadLinkAsync(name, cancellationToken).ConfigureAwait(false), null);
        }
        catch (SmbPathException error) when (
            error.InnerException is not SmbResponseException { IsLocalTreeDisposal: true } && !CausedBy<ObjectDisposedException>(error) &&
            !(cancellationToken.IsCancellationRequested && CausedBy<OperationCanceledException>(error)))
        {
            return new SmbReadLinkResult(string.Empty, error);
        }
    }

    public async Task CreateSymbolicLinkAsync(string target, string linkPath, CancellationToken cancellationToken = default)
    {
        target = ValidatePath("symlink target", target, true);
        linkPath = ValidatePath("symlink linkpath", linkPath);
        ArgumentException.ThrowIfNullOrEmpty(target);

        // A colon at UTF-8 byte index 1 can only follow an ASCII character.
        var drive = target.Length >= 2 && char.IsAscii(target[0]) && target[1] == ':';
        if (drive && target.Length == 2)
            throw new SmbFileErrors.InvalidTarget(nameof(target));

        var relative = drive ? target[2] != '\\' : target[0] != '\\';
        var reparse = EncodeSymlink(drive ? @"\??\" + target : target, target, relative);

        using var scope = new CancellationScope(_context, cancellationToken);
        SmbFile file;

        try
        {
            file = await OpenHandleAsync(linkPath, FileWriteAttributes | DeleteAccess, AttributeReparsePoint, ShareReadWrite, FileCreate, OpenReparsePoint, false, false, false, scope.Context).ConfigureAwait(false);
        }
        catch (Exception exception) when (IsOperationError(exception))
        {
            throw new SmbLinkException("symlink", target, linkPath, exception);
        }

        try
        {
            try
            {
                await file.IoctlAsync(SetReparsePoint, reparse, 0, scope.Context).ConfigureAwait(false);
            }
            catch
            {
                try
                {
                    await file.SetInfoAsync(FileDispositionInformation, ClientMetadataWire.EncodeDisposition(1), _context).ConfigureAwait(false);
                }
                catch (Exception error) when (IsOperationError(error))
                {
                }

                await file.TryCloseAsync(_context).ConfigureAwait(false);
                throw;
            }

            await file.CloseHandleAsync(_context).ConfigureAwait(false);
        }
        catch (Exception exception) when (IsOperationError(exception))
        {
            throw new SmbPathException("symlink", linkPath, exception);
        }
    }

    public Task<SmbFileStat> StatAsync(string name, CancellationToken cancellationToken = default) => StatAsync(name, true, cancellationToken);

    public Task<SmbFileStat> LstatAsync(string name, CancellationToken cancellationToken = default) => StatAsync(name, false, cancellationToken);

    public async Task TruncateAsync(string name, long size, CancellationToken cancellationToken = default)
    {
        name = ValidatePath("truncate", name);
        if (size < 0)
            throw new SmbFileErrors.InvalidRange(nameof(size), size);

        using var scope = new CancellationScope(_context, cancellationToken);
        try
        {
            var file = await OpenMetadataAsync(name, FileWriteData, NonDirectoryFile | SynchronousIoNonAlert, true, scope.Context).ConfigureAwait(false);
            await UseHandleAsync(file, static async state =>
            {
                var (file, size, scope) = state;
                await file.TruncateCoreAsync(size, scope.Context).ConfigureAwait(false);
                return 0;
            }, (file, size, scope)).ConfigureAwait(false);
        }
        catch (Exception exception) when (IsOperationError(exception))
        {
            throw new SmbPathException("truncate", name, exception);
        }
    }

    public Task SetTimesAsync(string name, DateTimeOffset accessTime, DateTimeOffset modificationTime, CancellationToken cancellationToken = default) =>
        SetTimesUnixNanosecondsAsync(name, ClientFiletime.ToUnixNanoseconds(accessTime), ClientFiletime.ToUnixNanoseconds(modificationTime), cancellationToken);

    /// <summary>Sets access and modification times from signed Unix nanoseconds, truncating toward zero to SMB's 100 ns units.</summary>
    public async Task SetTimesUnixNanosecondsAsync(string name, long accessTimeUnixNanoseconds, long modificationTimeUnixNanoseconds, CancellationToken cancellationToken = default)
    {
        name = ValidatePath("chtimes", name);

        using var scope = new CancellationScope(_context, cancellationToken);
        try
        {
            var file = await OpenMetadataAsync(name, FileWriteAttributes, 0, true, scope.Context).ConfigureAwait(false);
            await UseHandleAsync(file, static async state =>
            {
                var (file, scope, accessTimeUnixNanoseconds, modificationTimeUnixNanoseconds) = state;
                var info = ClientMetadataWire.EncodeBasic(new ClientFileBasicInformation(default, ClientFiletime.FromNanoseconds(accessTimeUnixNanoseconds),
                    ClientFiletime.FromNanoseconds(modificationTimeUnixNanoseconds), default, 0));
                await file.SetInfoAsync(FileBasicInfoClass, info, scope.Context).ConfigureAwait(false);
                return 0;
            }, (file, scope, accessTimeUnixNanoseconds, modificationTimeUnixNanoseconds)).ConfigureAwait(false);
        }
        catch (Exception exception) when (IsOperationError(exception))
        {
            throw new SmbPathException("chtimes", name, exception);
        }
    }

    public async Task ChmodAsync(string name, UnixFileMode permissions, CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(_context, cancellationToken);
        await ChmodCoreAsync(name, permissions, scope.Context).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<SmbFileStat>> ReadDirectoryAsync(string name, CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(_context, cancellationToken);
        var file = await OpenFileCoreAsync(name, SmbOpenFlags.ReadOnly, 0, scope.Context, CancellationToken.None).ConfigureAwait(false);

        try
        {
            var list = await file.ReadDirectoryCoreAsync(0, scope.Context).ConfigureAwait(false);
            return list.OrderBy(static entry => entry.Name, SmbNameComparer.Instance).ToArray();
        }
        finally
        {
            await file.TryCloseAsync(_context).ConfigureAwait(false);
        }
    }

    /// <summary>Reads the file through the end of the stream and returns its contents.</summary>
    /// <exception cref="SmbPathException">
    /// The file could not be opened or read. After a read failure, <see cref="SmbPathException.PartialData"/>
    /// contains bytes from completed read windows.
    /// </exception>
    public async Task<byte[]> ReadFileAsync(string name, CancellationToken cancellationToken = default) => (await ReadFileCoreAsync(name, cancellationToken).ConfigureAwait(false)).GetDataOrThrow();

    /// <summary>Reads the file and returns its contents and any open or read error together.</summary>
    /// <remarks>Per-call cancellation during open or read throws. Cancellation of the opening share
    /// context during open or read is returned in <see cref="SmbReadFileResult.Error"/>.</remarks>
    public async Task<SmbReadFileResult> ReadFileWithResultAsync(string name, CancellationToken cancellationToken = default)
    {
        var result = await ReadFileCoreAsync(name, cancellationToken).ConfigureAwait(false);
        if (cancellationToken.IsCancellationRequested && result.Error is { } error && CausedBy<OperationCanceledException>(error))
            result.GetDataOrThrow();

        return result;
    }

    public async Task WriteFileAsync(string name, ReadOnlyMemory<byte> data, UnixFileMode permissions = DefaultFileMode, CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(_context, cancellationToken);
        var file = await OpenFileCoreAsync(name, SmbOpenFlags.Create | SmbOpenFlags.Truncate | SmbOpenFlags.WriteOnly, permissions, scope.Context, CancellationToken.None).ConfigureAwait(false);

        try
        {
            await file.WriteCoreAsync(data, scope.Context, retryEmptyWrite: true).ConfigureAwait(false);
        }
        catch
        {
            await file.TryCloseAsync(_context).ConfigureAwait(false);
            throw;
        }

        // After the write succeeds, only the share context governs CLOSE.
        await file.CloseAsync(CancellationToken.None).ConfigureAwait(false);
    }

    public async Task<SmbFileSystemInfo> StatFileSystemAsync(string name, CancellationToken cancellationToken = default)
    {
        name = ValidatePath("statfs", name);

        using var scope = new CancellationScope(_context, cancellationToken);
        try
        {
            var file = await OpenMetadataAsync(name, FileReadAttributes, FileDirectoryFile, true, scope.Context).ConfigureAwait(false);
            return await UseHandleAsync(file, static state =>
            {
                var (file, scope) = state;
                return file.StatFileSystemCoreAsync(scope.Context);
            }, (file, scope)).ConfigureAwait(false);
        }
        catch (Exception exception) when (IsOperationError(exception))
        {
            throw new SmbPathException("statfs", name, exception);
        }
    }

    public SmbDirectoryFileSystem DirFs(string directory) => new SmbDirectoryFileSystem(this, SmbPath.Normalize(directory));

    internal SmbShare WithOperationContext(OperationCancellation cancellation) => new SmbShare(_tree, cancellation, _dfs, _namespaceTree);

    internal static long GetInitialReadFileCapacity(long size)
    {
        // Go narrows to its native int before applying the minimum, including for negative metadata sizes.
        var withEofProbe = unchecked(size + 1);
        var capacity = withEofProbe > nint.MaxValue ? nint.MaxValue : unchecked((nint)withEofProbe);
        return Math.Max(capacity, 512L);
    }

    internal int MaximumPayload(uint size) => _tree.Connection.MaximumPayload(size);

    internal ValueTask<ClientResponse> ExchangeAsync(
        ushort command,
        byte[] packet,
        OperationCancellation cancellation,
        int payloadSize = 0,
        Memory<byte> readBuffer = default,
        ReadOnlyMemory<byte> writeBuffer = default,
        SmbFile? requestHandle = null,
        uint headerFlags = 0)
    {
        if (_tree.DisconnectState == SmbTree.State.Disposed || _namespaceTree?.DisconnectState == SmbTree.State.Disposed)
            ThrowTreeDisposed();

        return _tree.Connection.ExchangeAsync(command, packet, cancellation, _tree.Id, _tree.Flags,
            payloadSize: payloadSize, readBuffer: readBuffer, writeBuffer: writeBuffer, requestHandle: requestHandle,
            headerFlags: headerFlags);

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowTreeDisposed() => throw new SmbResponseException(StatusNetworkNameDeleted) { IsLocalTreeDisposal = true };
    }

    internal async ValueTask<T> ExchangeFileAsync<T>(
        ushort command,
        byte[] packet,
        OperationCancellation cancellation,
        Func<ClientResponse, T> decode,
        int payloadSize = 0,
        Memory<byte> readBuffer = default,
        ReadOnlyMemory<byte> writeBuffer = default,
        SmbFile? requestHandle = null)
    {
        var response = await ExchangeAsync(command, packet, cancellation, payloadSize, readBuffer, writeBuffer, requestHandle).ConfigureAwait(false);

        // The receiver already applied the peer's grant. A failed file exchange also returns its original loan.
        var succeeded = false;

        try
        {
            var result = decode(response);
            succeeded = response.Header.Status == StatusSuccess;
            return result;
        }
        finally
        {
            if (!succeeded)
                _tree.Connection.RefundFileLoan(response.BorrowedCredits);
        }
    }

    internal static bool IsOperationError(Exception error) => error is IOException or UnauthorizedAccessException or OperationCanceledException;

    internal static bool CausedBy<T>(Exception error)
        where T : Exception
    {
        for (var cause = error; cause is not null; cause = cause.InnerException)
        {
            if (cause is T)
                return true;
        }

        return false;
    }

    private async Task<SmbFile> OpenFileCoreAsync(string name, SmbOpenFlags flags, UnixFileMode permissions, OperationCancellation cancellation, CancellationToken requestToken = default)
    {
        name = ValidatePath("open", name);

        const SmbOpenFlags accessMask = SmbOpenFlags.WriteOnly | SmbOpenFlags.ReadWrite;

        var desiredAccess = (flags & accessMask) switch
        {
            SmbOpenFlags.ReadOnly => GenericRead,
            SmbOpenFlags.WriteOnly => GenericWrite,
            SmbOpenFlags.ReadWrite => GenericRead | GenericWrite,
            _ => 0U,
        };

        var create = (flags & SmbOpenFlags.Create) != 0;
        var append = (flags & SmbOpenFlags.Append) != 0;
        var truncate = (flags & SmbOpenFlags.Truncate) != 0;
        var exclusive = (flags & SmbOpenFlags.Exclusive) != 0;
        if (create)
            desiredAccess |= GenericWrite;
        if (append)
            desiredAccess = (desiredAccess & ~GenericWrite) | FileAppendData;

        var disposition = (create, exclusive, truncate) switch { (true, true, _) => FileCreate, (true, _, true) => FileOverwriteIf, (true, _, _) => FileOpenIf, (_, _, true) => FileOverwrite, _ => FileOpen };
        var attributes = (permissions & UnixFileMode.UserWrite) == 0 ? (uint)FileAttributes.ReadOnly : AttributeNormal;

        try
        {
            var file = await OpenHandleAsync(name, desiredAccess, attributes, ShareReadWrite,
                disposition, SynchronousIoNonAlert, true,
                canRead: (desiredAccess & GenericRead) != 0,
                canWrite: (desiredAccess & (GenericWrite | FileAppendData)) != 0,
                cancellation).ConfigureAwait(false);
            if (append)
            {
                try
                {
                    await file.SeekCoreAsync(0, SeekOrigin.End, requireOpen: false, cancellation).ConfigureAwait(false);
                }
                catch (Exception exception) when (CausedBy<OperationCanceledException>(exception) && (requestToken.IsCancellationRequested || !_context.Token.IsCancellationRequested))
                {
                    await file.TryCloseAsync().ConfigureAwait(false);
                    throw;
                }
                catch (Exception exception) when (IsOperationError(exception))
                {
                    // The reference keeps the append handle if its initial size query fails.
                }
            }

            return file;
        }
        catch (Exception exception) when (IsOperationError(exception))
        {
            throw new SmbPathException("open", name, exception);
        }
    }

    private async Task CreateDirectoryCoreAsync(string name, OperationCancellation cancellation)
    {
        name = ValidatePath("mkdir", name);
        try
        {
            var file = await OpenHandleAsync(name, FileWriteAttributes, AttributeNormal, ShareReadWrite, FileCreate, FileDirectoryFile, false, false, false, cancellation).ConfigureAwait(false);
            await file.CloseHandleAsync(_context).ConfigureAwait(false);
        }
        catch (Exception exception) when (IsOperationError(exception))
        {
            throw new SmbPathException("mkdir", name, exception);
        }
    }

    private async Task CreateDirectoryAllCoreAsync(string path, OperationCancellation cancellation, CancellationToken requestToken)
    {
        path = SmbPath.Normalize(path);
        SmbFileStat? current = null;

        try
        {
            current = await StatCoreAsync(path, true, cancellation).ConfigureAwait(false);
        }
        catch (SmbPathException error) when (error.InnerException is SmbContextException cause && (cause.IsTimeout || (_context.Token.IsCancellationRequested && !requestToken.IsCancellationRequested)))
        {
            // With the share canceled, go-smb2 reaches the first mkdir after its ancestor stats fail.
            ReadOnlySpan<char> ancestor = path;
            int parentSeparator;
            while ((parentSeparator = MkdirAllParentSeparator(ancestor)) > 0)
                ancestor = ancestor[..parentSeparator];

            throw new SmbPathException("mkdir", path[..ancestor.Length], cause);
        }
        catch (SmbPathException error) when (!CausedBy<OperationCanceledException>(error))
        {
        }

        if (current is not null)
        {
            if (current.IsDirectory)
                return;

            // Go returns the local syscall.ENOTDIR here. On Windows that aliases ERROR_PATH_NOT_FOUND.
            const int unixNotDirectory = 20;
            const int windowsPathNotFound = 3;

            var cause = OperatingSystem.IsWindows() ? new DirectoryNotFoundException(new System.ComponentModel.Win32Exception(windowsPathNotFound).Message) : new IOException("not a directory", unixNotDirectory);
            throw new SmbPathException("mkdir", path, cause);
        }

        var separator = MkdirAllParentSeparator(path);
        if (separator > 0)
            await CreateDirectoryAllCoreAsync(path[..separator], cancellation, requestToken).ConfigureAwait(false);

        try
        {
            await CreateDirectoryCoreAsync(path, cancellation).ConfigureAwait(false);
        }
        catch (SmbPathException error) when (!CausedBy<OperationCanceledException>(error))
        {
            try
            {
                if ((await StatCoreAsync(path, false, cancellation).ConfigureAwait(false)).IsDirectory)
                    return;
            }
            catch (SmbPathException retryError) when (!IsRequestCancellation(retryError, requestToken))
            {
            }

            throw;
        }
    }

    private static int MkdirAllParentSeparator(ReadOnlySpan<char> path) => path.TrimEnd(SmbPath.PathSeparator).LastIndexOf(SmbPath.PathSeparator);

    private async Task RemoveWithRetryAsync(string name, OperationCancellation cancellation, CancellationToken requestToken)
    {
        name = ValidatePath("remove", name);
        try
        {
            await RemoveCoreAsync(name, cancellation).ConfigureAwait(false);
        }
        catch (SmbPathException error) when (SmbFileErrors.IsPermission(error))
        {
            try
            {
                await ChmodCoreAsync(name, DefaultFileMode, cancellation).ConfigureAwait(false);
            }
            catch (SmbPathException retryError) when (!IsRequestCancellation(retryError, requestToken))
            {
                // go-smb2 preserves the original removal error if chmod fails.
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(error);
            }

            await RemoveCoreAsync(name, cancellation).ConfigureAwait(false);
        }
    }

    private async Task RemoveAllCoreAsync(string path, OperationCancellation cancellation, CancellationToken requestToken)
    {
        path = SmbPath.Normalize(path);
        SmbPathException initial;

        try
        {
            await RemoveWithRetryAsync(path, cancellation, requestToken).ConfigureAwait(false);
            return;
        }
        catch (SmbPathException error) when (!IsRequestCancellation(error, requestToken))
        {
            if (SmbFileErrors.IsNotExist(error))
                return;

            initial = error;
        }

        SmbFileStat metadata;
        try
        {
            metadata = await StatCoreAsync(path, false, cancellation).ConfigureAwait(false);
        }
        catch (SmbPathException error) when (SmbFileErrors.IsNotExist(error))
        {
            return;
        }

        if (!metadata.IsDirectory)
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(initial);

        SmbFile directory;
        try
        {
            directory = await OpenFileCoreAsync(path, SmbOpenFlags.ReadOnly, 0, cancellation, CancellationToken.None).ConfigureAwait(false);
        }
        catch (SmbPathException error) when (SmbFileErrors.IsNotExist(error))
        {
            return;
        }

        SmbPathException? first = null;
        try
        {
            while (true)
            {
                IReadOnlyList<string> names;
                try
                {
                    names = await directory.ReadDirectoryNamesCoreAsync(100, cancellation, requestToken).ConfigureAwait(false);
                }
                catch (EndOfStreamException)
                {
                    break;
                }
                catch (SmbPathException error) when (!IsRequestCancellation(error, requestToken))
                {
                    first ??= error;
                    break;
                }

                if (names.Count == 0)
                    break;

                foreach (var name in names)
                {
                    try
                    {
                        await RemoveAllCoreAsync(path + "\\" + name, cancellation, requestToken).ConfigureAwait(false);
                    }
                    catch (SmbPathException error) when (!IsRequestCancellation(error, requestToken))
                    {
                        first ??= error;
                    }
                }
            }
        }
        finally
        {
            await directory.TryCloseAsync(_context).ConfigureAwait(false);
        }

        try
        {
            await RemoveWithRetryAsync(path, cancellation, requestToken).ConfigureAwait(false);
        }
        catch (SmbPathException error) when (!IsRequestCancellation(error, requestToken))
        {
            if (!SmbFileErrors.IsNotExist(error))
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(first ?? error);
        }
    }

    // A canceled share still participates in go-smb2 fallback and error selection.
    private bool IsRequestCancellation(SmbPathException error, CancellationToken requestToken) =>
        CausedBy<OperationCanceledException>(error) && (requestToken.IsCancellationRequested || !_context.Token.IsCancellationRequested);

    private async Task ChmodCoreAsync(string name, UnixFileMode permissions, OperationCancellation cancellation)
    {
        name = ValidatePath("chmod", name);
        try
        {
            var file = await OpenMetadataAsync(name, FileReadAttributes | FileWriteAttributes, 0, true, cancellation).ConfigureAwait(false);
            await UseHandleAsync(file, static async state =>
            {
                var (file, permissions, cancellation) = state;
                await file.ChmodCoreAsync(permissions, cancellation).ConfigureAwait(false);
                return 0;
            }, (file, permissions, cancellation)).ConfigureAwait(false);
        }
        catch (Exception exception) when (IsOperationError(exception))
        {
            throw new SmbPathException("chmod", name, exception);
        }
    }

    private async Task<SmbReadFileResult> ReadFileCoreAsync(string name, CancellationToken cancellationToken)
    {
        var output = new ArrayBufferWriter<byte>();
        using var scope = new CancellationScope(_context, cancellationToken);
        SmbFile file;

        try
        {
            file = await OpenFileCoreAsync(name, SmbOpenFlags.ReadOnly, 0, scope.Context, CancellationToken.None).ConfigureAwait(false);
        }
        catch (SmbPathException error)
        {
            return new SmbReadFileResult(null, error);
        }

        var completed = 0;
        try
        {
            var capacity = GetInitialReadFileCapacity(file.InitialStat.Size);
            while (true)
            {
                if (completed == capacity)
                    capacity = GoSliceGrowth.AppendOne(completed, sizeof(byte));
                if (await file.ReadFileWindowAsync(output, capacity - completed, scope.Context).ConfigureAwait(false))
                    return new SmbReadFileResult(output.WrittenSpan.ToArray(), null);

                completed = output.WrittenCount;
            }
        }
        catch (SmbPathException error)
        {
            // A failed logical read can have filled several SMB chunks. Go returns the preceding windows.
            return new SmbReadFileResult(output.WrittenSpan[..completed].ToArray(), error);
        }
        finally
        {
            await file.TryCloseAsync(_context).ConfigureAwait(false);
        }
    }

    private async Task DisconnectAsync(bool disposing, OperationCancellation context, CancellationToken token)
    {
        using var scope = new CancellationScope(context, token);
        try
        {
            await _tree.DisconnectGate.WaitAsync(scope.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException error)
        {
            throw scope.Context.CreateException(error);
        }

        try
        {
            if (!disposing || _tree.DisconnectState == SmbTree.State.Mounted)
            {
                var response = await _tree.Connection.ExchangeAsync(CmdTreeDisconnect, ClientRequestWire.EncodeEmpty(CmdTreeDisconnect), scope.Context, _tree.Id, _tree.Flags).ConfigureAwait(false);
                ClientResponseWire.DecodeEmpty(CmdTreeDisconnect, response.Accept(CmdTreeDisconnect).Span);
            }

            if (disposing)
                _tree.DisconnectState = SmbTree.State.Disposed;
            else if (_tree.DisconnectState == SmbTree.State.Mounted)
                _tree.DisconnectState = SmbTree.State.Unmounted;

            if (_dfs is not null)
                await _dfs.DisconnectAsync(scope.Context).ConfigureAwait(false);
        }
        finally
        {
            _tree.DisconnectGate.Release();
        }
    }

    private async Task RemoveCoreAsync(string name, OperationCancellation token)
    {
        try
        {
            var file = await OpenHandleAsync(name, DeleteAccess, 0, ShareDelete, FileOpen, OpenReparsePoint, false, false, false, token).ConfigureAwait(false);
            await UseHandleAsync(file, static async state =>
            {
                var (file, token) = state;
                await file.SetInfoAsync(FileDispositionInformation, ClientMetadataWire.EncodeDisposition(1), token).ConfigureAwait(false);
                return 0;
            }, (file, token)).ConfigureAwait(false);
        }
        catch (Exception exception) when (IsOperationError(exception))
        {
            throw new SmbPathException("remove", name, exception);
        }
    }

    private async Task<SmbFileStat> StatAsync(string name, bool follow, CancellationToken token)
    {
        using var scope = new CancellationScope(_context, token);
        return await StatCoreAsync(name, follow, scope.Context).ConfigureAwait(false);
    }

    private async Task<SmbFileStat> StatCoreAsync(string name, bool follow, OperationCancellation token)
    {
        name = ValidatePath(follow ? "stat" : "lstat", name);
        try
        {
            var file = await OpenMetadataAsync(name, FileReadAttributes, follow ? 0 : OpenReparsePoint, follow, token).ConfigureAwait(false);
            await file.CloseHandleAsync(_context).ConfigureAwait(false);
            return file.InitialStat;
        }
        catch (Exception exception) when (IsOperationError(exception))
        {
            throw new SmbPathException("stat", name, exception);
        }
    }

    private Task<SmbFile> OpenMetadataAsync(string name, uint access, uint options, bool follow, OperationCancellation token) =>
        OpenHandleAsync(name, access, AttributeNormal, ShareReadWrite, FileOpen, options, follow, false, false, token);

    private Task<SmbFile> OpenHandleAsync(string name, uint access, uint attributes, uint sharing, uint disposition, uint options, bool follow, bool canRead, bool canWrite, OperationCancellation token)
    {
        if (_dfs is null)
            return OpenHandleOnTreeAsync(name, null, access, attributes, sharing, disposition, options, follow, canRead, canWrite, token);

        return _dfs.OpenAsync(name, (tree, relativePath) =>
        {
            var share = tree == _tree ? this : new SmbShare(tree, _context, namespaceTree: _tree);
            return share.OpenHandleOnTreeAsync(relativePath, name, access, attributes, sharing, disposition, options, follow, canRead, canWrite, token);
        }, token);
    }

    private async Task<SmbFile> OpenHandleOnTreeAsync(
        string name,
        string? namespaceName,
        uint access,
        uint attributes,
        uint sharing,
        uint disposition,
        uint options,
        bool follow,
        bool canRead,
        bool canWrite,
        OperationCancellation token)
    {
        // CREATE keeps its loans across symlink redirects and refunds them if the open fails.
        ushort borrowed = 0;
        try
        {
            for (var i = 0; i < 8; i++)
            {
                var wireName = _tree.IsDfs ? SmbPath.CombineRoot(_tree.DfsPath, name) : name;
                var packet = Create(wireName, access, attributes, sharing, disposition, options);
                var response = await ExchangeAsync(CmdCreate, packet, token, headerFlags: _tree.IsDfs ? FlagDfsOperations : 0).ConfigureAwait(false);
                borrowed += response.BorrowedCredits;

                try
                {
                    var (id, stat) = Opened(namespaceName ?? name, response.Accept(CmdCreate));
                    return new SmbFile(this, id, namespaceName ?? name, stat, canRead, canWrite, name);
                }
                catch (SmbResponseException error) when (follow && error.Status == StoppedOnSymlink && error.ErrorData.Count != 0)
                {
                    name = ResolveSymlinkError(name, error.ErrorData[0].Span);
                }
            }

            throw new SmbInternalException("Too many levels of symbolic links");
        }
        catch
        {
            _tree.Connection.RefundFileLoan(borrowed);
            throw;
        }
    }

    private async Task<string> ResolveDfsRenameAsync(SmbFile source, string destination, OperationCancellation token)
    {
        var (directory, leaf) = SmbPath.Split(destination);
        var parent = await OpenMetadataAsync(directory.TrimEnd('\\'), FileReadAttributes, FileDirectoryFile, true, token).ConfigureAwait(false);
        await parent.CloseHandleAsync(_context).ConfigureAwait(false);
        if (parent.Tree != source.Tree)
            throw new SmbResponseException(ClientDfsWire.NotSameDevice);

        return SmbPath.CombineRoot(parent.TreeRelativePath, leaf);
    }

    private async Task<T> UseHandleAsync<T, TState>(SmbFile file, Func<TState, Task<T>> action, TState state)
    {
        T result;
        try
        {
            result = await action(state).ConfigureAwait(false);
        }
        catch
        {
            await file.TryCloseAsync(_context).ConfigureAwait(false);
            throw;
        }

        await file.CloseHandleAsync(_context).ConfigureAwait(false);
        return result;
    }

    private static string ValidatePath(string operation, string path, bool allowAbsolute = false)
    {
        var normalized = SmbPath.Normalize(path);
        SmbPath.Validate(operation, normalized, allowAbsolute);
        return normalized;
    }
}
