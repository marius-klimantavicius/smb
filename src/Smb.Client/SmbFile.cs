using System.Buffers;
using System.Text;
using Smb.Wire;
using static Smb.Client.ClientFileWire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

namespace Smb.Client;

/// <summary>A remote SMB file or directory handle.</summary>
public sealed partial class SmbFile : Stream
{
    [Obsolete("Use the negotiated limits from the SMB session.")]
    public const int MaxReadSizeLimit = 0x100000;

    private static long nextOrder;
    private readonly long _lockOrder = Interlocked.Increment(ref nextOrder);
    private readonly SmbShare _share;
    private readonly WireId _id;
    private readonly bool _readable;
    private readonly bool _writable;
    private readonly SemaphoreSlim _sequential = new SemaphoreSlim(1);
    private readonly SemaphoreSlim _closeGate = new SemaphoreSlim(1);
    private readonly Queue<SmbFileStat> _directoryEntries = new Queue<SmbFileStat>();
    private bool _noMoreFiles;
    private volatile HandleState _state;
    private long _position;
    private int MaxReadSize => _share.MaximumPayload(_share.Parameters.MaxReadSize);
    private int MaxWriteSize => _share.MaximumPayload(_share.Parameters.MaxWriteSize);

    // The sequential gate protects updates. Standalone server copies can read the destination without that gate.
    private long FilePosition
    {
        get => Volatile.Read(ref _position);
        set => Volatile.Write(ref _position, value);
    }

    public string Name { get; }
    public override bool CanRead => _readable && _state == HandleState.Open;
    public override bool CanSeek => _state == HandleState.Open;
    public override bool CanWrite => _writable && _state == HandleState.Open;
    public override long Length => GetLengthAsync(_share.Context).GetAwaiter().GetResult();
    public override long Position
    {
        get => Seek(0, SeekOrigin.Current);
        set => Seek(value, SeekOrigin.Begin);
    }

    internal SmbSession? OwnedSession { get; set; }
    internal SmbFileStat InitialStat { get; }
    internal SmbTree Tree => _share.Tree;
    internal string TreeRelativePath { get; }
    internal bool OpenedThroughDirectoryAdapter { get; set; }
    internal int MaxTransactSize => _share.MaximumPayload(_share.Parameters.MaxTransactSize);

    internal SmbFile(SmbShare share, WireId id, string name, SmbFileStat stat, bool readable, bool writable,
        string treeRelativePath)
    {
        _share = share;
        _id = id;
        _readable = readable;
        _writable = writable;
        Name = name;
        InitialStat = stat;
        TreeRelativePath = treeRelativePath;
    }

    ~SmbFile()
    {
        // Network I/O and send-lock contention must stay off the CLR finalizer thread.
        if (OwnedSession is { } session)
            ThreadPool.UnsafeQueueUserWorkItem(static owned => _ = owned.DisposeAsync().AsTask(), session, preferLocal: false);
        else if (_state == HandleState.Open && _share is not null)
            ThreadPool.UnsafeQueueUserWorkItem(static file => _ = file.TryCloseAsync(file._share.Context),
                this, preferLocal: false);
    }

    public override int Read(byte[] buffer, int offset, int count) =>
        ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(_share.Context, cancellationToken);
        var (count, _) = await ReadCoreAsync(buffer, scope.Context, cancellationToken).ConfigureAwait(false);
        return count;
    }

    public async ValueTask<int> ReadAtAsync(Memory<byte> buffer, long offset, CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(_share.Context, cancellationToken);
        return await ReadAtWithContextAsync(buffer, offset, scope.Context).ConfigureAwait(false);
    }

    public override void Write(byte[] buffer, int offset, int count) =>
        WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(_share.Context, cancellationToken);
        await WriteCoreAsync(buffer, scope.Context, cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask<int> WriteAtAsync(ReadOnlyMemory<byte> buffer, long offset,
        CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(_share.Context, cancellationToken);
        return await WriteAtCoreAsync(buffer, offset, scope.Context).ConfigureAwait(false);
    }

    /// <summary>Writes a UTF-8 string at the current position and returns the byte count.</summary>
    /// <remarks>Retries successful zero-byte acknowledgements. After <see cref="CloseAsync"/>,
    /// sends nonempty writes with a zero file ID.</remarks>
    public async Task<int> WriteStringAsync(string value, CancellationToken cancellationToken = default)
    {
        var encoded = Encoding.UTF8.GetBytes(value);
        using var scope = new CancellationScope(_share.Context, cancellationToken);
        return await WriteCoreAsync(encoded, scope.Context, cancellationToken, allowClosed: true, retryEmptyWrite: true)
            .ConfigureAwait(false);
    }

    public override long Seek(long offset, SeekOrigin origin)
    {
        EnsureOpen();
        return SeekWithScopeAsync(offset, origin, requireOpen: true, default).GetAwaiter().GetResult();
    }

    /// <summary>Changes the file position.</summary>
    /// <remarks>After <see cref="CloseAsync"/>, beginning and current seeks use the local position and
    /// end-relative seeks query the server with a zero file ID.</remarks>
    public Task<long> SeekAsync(long offset, SeekOrigin origin, CancellationToken cancellationToken = default) =>
        SeekWithScopeAsync(offset, origin, requireOpen: false, cancellationToken);

    /// <summary>Returns the new file position or the pinned client's pair of -1 and a seek error.</summary>
    /// <remarks>A successful seek can also reach -1. Per-call cancellation and disposal throw.</remarks>
    public async Task<(long Position, SmbPathException? Error)> SeekWithResultAsync(long offset, SeekOrigin origin,
        CancellationToken cancellationToken = default)
    {
        try
        {
            return (await SeekAsync(offset, origin, cancellationToken).ConfigureAwait(false), null);
        }
        catch (SmbPathException error) when (IsResultError(error, cancellationToken))
        {
            return (-1, error);
        }
    }

    public async Task<SmbFileStat> StatAsync(CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(_share.Context, cancellationToken);
        try
        {
            var info = await QueryInfoAsync(InfoFile, FileAllInformation, MaxTransactSize,
                scope.Context, allowClosed: true).ConfigureAwait(false);
            var all = ClientMetadataWire.DecodeAll(info);
            var standard = all.Standard;
            return all.Basic.Stat(SmbPath.Base(Name), standard.EndOfFile, standard.AllocationSize);
        }
        catch (Exception exception) when (SmbShare.IsOperationError(exception))
        {
            throw new SmbPathException("stat", Name, exception);
        }
    }

    public async Task<SmbFileSystemInfo> StatFileSystemAsync(CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(_share.Context, cancellationToken);
        try
        {
            return await StatFileSystemCoreAsync(scope.Context, allowClosed: true).ConfigureAwait(false);
        }
        catch (Exception exception) when (SmbShare.IsOperationError(exception))
        {
            throw new SmbPathException("statfs", Name, exception);
        }
    }

    public override void Flush() => FlushAsync().GetAwaiter().GetResult();

    public override Task FlushAsync(CancellationToken cancellationToken) =>
        SyncWithScopeAsync(allowClosed: false, cancellationToken);

    /// <summary>Flushes the file through the SMB server.</summary>
    /// <remarks>After <see cref="CloseAsync"/>, sends a flush request with a zero file ID.</remarks>
    public Task SyncAsync(CancellationToken cancellationToken = default) =>
        SyncWithScopeAsync(allowClosed: true, cancellationToken);

    public override void SetLength(long value) =>
        TruncateWithScopeAsync(value, allowClosed: false, default).GetAwaiter().GetResult();

    public Task TruncateAsync(long size, CancellationToken cancellationToken = default) =>
        TruncateWithScopeAsync(size, allowClosed: true, cancellationToken);

    public async Task ChmodAsync(UnixFileMode permissions, CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(_share.Context, cancellationToken);
        try
        {
            await ChmodCoreAsync(permissions, scope.Context, allowClosed: true).ConfigureAwait(false);
        }
        catch (Exception exception) when (SmbShare.IsOperationError(exception))
        {
            throw new SmbPathException("chmod", Name, exception);
        }
    }

    /// <summary>Reads up to count entries. A nonpositive count reads all remaining entries.</summary>
    /// <remarks>Buffered entries and a known end of directory remain available after <see cref="CloseAsync"/>
    /// or cancellation of the opening share's context, until this stream is disposed.</remarks>
    /// <exception cref="EndOfStreamException">A positive count was requested and the directory has no remaining entries.</exception>
    public async Task<IReadOnlyList<SmbFileStat>> ReadDirectoryAsync(int count = 0,
        CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(_share.Context, cancellationToken);
        return await ReadDirectoryCoreAsync(count, scope.Context, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Reads up to count entries and returns the entries and any error together.
    /// A nonpositive count reads all remaining entries.</summary>
    /// <remarks>At end of directory a positive count returns <see cref="SmbErrors.EndOfFile"/> with an empty
    /// list for a file opened on the share, or null entries for a file opened through
    /// <see cref="SmbDirectoryFileSystem.OpenAsync"/>. A nonpositive count can return an empty list successfully.
    /// A failed query returns null entries and preserves buffered entries for a later read.
    /// Per-call cancellation and disposal throw.</remarks>
    public async Task<SmbDirectoryReadResult<SmbFileStat>> ReadDirectoryWithResultAsync(int count = 0,
        CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(_share.Context, cancellationToken);
        try
        {
            var entries = await ReadDirectoryEntriesAsync(count, scope.Context, cancellationToken)
                .ConfigureAwait(false);
            return entries is null
                ? new SmbDirectoryReadResult<SmbFileStat>(OpenedThroughDirectoryAdapter ? null : Array.Empty<SmbFileStat>(), SmbErrors.EndOfFile)
                : new SmbDirectoryReadResult<SmbFileStat>(entries, null);
        }
        catch (SmbPathException error) when (IsResultError(error, cancellationToken))
        {
            return new SmbDirectoryReadResult<SmbFileStat>(null, error);
        }
    }

    /// <inheritdoc cref="ReadDirectoryAsync"/>
    public async Task<IReadOnlyList<string>> ReadDirectoryNamesAsync(int count = 0,
        CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(_share.Context, cancellationToken);
        return await ReadDirectoryNamesCoreAsync(count, scope.Context, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Reads up to count names and returns the names and any error together.
    /// A nonpositive count reads all remaining names.</summary>
    /// <remarks>End of directory for a positive count and failed queries return null entries with the error.
    /// A successful read always returns a list, which can be empty for a nonpositive count.
    /// Per-call cancellation and disposal throw.</remarks>
    public async Task<SmbDirectoryReadResult<string>> ReadDirectoryNamesWithResultAsync(int count = 0,
        CancellationToken cancellationToken = default)
    {
        var result = await ReadDirectoryWithResultAsync(count, cancellationToken)
            .ConfigureAwait(false);
        return result is { Error: null, Entries: { } entries }
            ? new SmbDirectoryReadResult<string>(DirectoryNames(entries), null)
            : new SmbDirectoryReadResult<string>(null, result.Error);
    }

    /// <summary>Closes the remote handle.</summary>
    /// <remarks>An outstanding sequential operation can complete after this method returns.</remarks>
    /// <exception cref="SmbPathException">The close failed or the handle is already closed.</exception>
    public Task CloseAsync(CancellationToken cancellationToken = default) =>
        CloseWithPathAsync(explicitClose: true, cancellationToken);

    public override async ValueTask DisposeAsync()
    {
        await CloseWithPathAsync(explicitClose: false).ConfigureAwait(false);
        GC.SuppressFinalize(this);
    }

    internal async ValueTask<int> ReadAtWithContextAsync(Memory<byte> buffer, long offset, OperationCancellation cancellation,
        bool rawErrors = false)
    {
        var (count, _) = await ReadAtCoreAsync(offset, buffer.Length, buffer, null, cancellation, rawErrors: rawErrors)
            .ConfigureAwait(false);
        return count;
    }

    internal async ValueTask<int> WriteCoreAsync(ReadOnlyMemory<byte> buffer, OperationCancellation cancellation,
        CancellationToken? requestToken = null, bool allowClosed = false, bool retryEmptyWrite = false)
    {
        await AcquireAsync("write", requestToken is { } token ? token : cancellation).ConfigureAwait(false);
        try
        {
            var count = await WriteAtCoreAsync(buffer, FilePosition, cancellation, allowClosed, retryEmptyWrite).ConfigureAwait(false);
            FilePosition = unchecked(FilePosition + count);
            return count;
        }
        catch (SmbPathException)
        {
            // go-smb2 applies the write's -1 result to the sequential position on error.
            FilePosition = unchecked(FilePosition - 1);
            throw;
        }
        finally
        {
            _sequential.Release();
        }
    }

    internal async Task<long> SeekCoreAsync(long offset, SeekOrigin origin, bool requireOpen,
        OperationCancellation cancellation)
    {
        ObjectDisposedException.ThrowIf(_state == HandleState.Disposed, this);
        await AcquireAsync("seek", cancellation).ConfigureAwait(false);
        try
        {
            if (requireOpen)
                EnsureOpen();
            else
                ObjectDisposedException.ThrowIf(_state == HandleState.Disposed, this);

            var newPosition = origin switch
            {
                SeekOrigin.Begin => offset,
                SeekOrigin.Current => FilePosition + offset,
                SeekOrigin.End => await GetLengthAsync(cancellation, allowClosed: !requireOpen).ConfigureAwait(false) + offset,
                _ when requireOpen => throw new ArgumentOutOfRangeException(nameof(origin)),
                _ => throw new SmbFileErrors.InvalidRange(nameof(origin)),
            };
            FilePosition = newPosition;
            return newPosition;
        }
        catch (Exception exception) when (SmbShare.IsOperationError(exception) ||
            (!requireOpen && exception is ArgumentOutOfRangeException { ParamName: nameof(origin) }))
        {
            throw new SmbPathException("seek", Name, exception);
        }
        finally
        {
            _sequential.Release();
        }
    }

    internal async Task<IReadOnlyList<SmbFileStat>> ReadDirectoryCoreAsync(int count, OperationCancellation cancellation,
        CancellationToken? requestToken = null) =>
        await ReadDirectoryEntriesAsync(count, cancellation, requestToken).ConfigureAwait(false)
        ?? throw new EndOfStreamException("No more directory entries.");

    internal async Task<IReadOnlyList<string>> ReadDirectoryNamesCoreAsync(int count, OperationCancellation cancellation,
        CancellationToken? requestToken = null)
    {
        var entries = await ReadDirectoryCoreAsync(count, cancellation, requestToken).ConfigureAwait(false);
        return DirectoryNames(entries);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
            CloseWithPathAsync(explicitClose: false).GetAwaiter().GetResult();
        base.Dispose(disposing);
    }

    internal async Task<bool> CloseHandleAsync(OperationCancellation cancellation = default, bool disposing = false)
    {
        if (!disposing && _state != HandleState.Open)
            return false;

        // Disposal and internal cleanup wait for operations that hold the sequential position.
        await WaitForCloseGateAsync(_sequential, cancellation).ConfigureAwait(false);
        try
        {
            return await CloseRemoteHandleAsync(cancellation, disposing).ConfigureAwait(false);
        }
        finally
        {
            _sequential.Release();
        }
    }

    internal async Task TryCloseAsync(OperationCancellation cancellation = default)
    {
        try
        {
            await CloseHandleAsync(cancellation).ConfigureAwait(false);
        }
        catch (Exception exception) when (SmbShare.IsOperationError(exception))
        {
        }
    }

    internal Task<IReadOnlyList<SmbFileStat>> QueryDirectoryAsync(string pattern, OperationCancellation token)
    {
        EnsureOpen();
        return QueryDirectoryPageAsync(pattern, token);
    }

    internal async Task<(ReadOnlyMemory<byte> Output, uint Status)> IoctlAsync(uint control,
        ReadOnlyMemory<byte> input, int maxOutput, OperationCancellation token, bool admitOverflow = false,
        bool allowClosed = false)
    {
        var fileId = GetFileId(allowClosed);
        var payload = Math.Max(input.Length, maxOutput);
        CheckTransactSize(payload);

        var packet = ClientRequestWire.EncodeIoctl(new ClientIoctlRequest(control, fileId, 0, 0, 0, 0, 0, (uint)maxOutput, 1, input));

        return await _share.ExchangeFileAsync(CmdIoctl, packet, token, response =>
        {
            var ioctl = ClientResponseWire.DecodeIoctl(response.Accept(CmdIoctl, admitOverflow));
            return (ioctl.Output, response.Header.Status);
        }, payload, requestHandle: this).ConfigureAwait(false);
    }

    internal async Task SetInfoAsync(byte infoClass, ReadOnlyMemory<byte> data, OperationCancellation token,
        bool allowClosed = false)
    {
        var fileId = GetFileId(allowClosed);
        CheckTransactSize(data.Length);
        var packet = ClientRequestWire.EncodeSetInfo(new ClientSetInfoRequest(InfoFile, infoClass, 0, 0, 0, fileId, data));

        await _share.ExchangeFileAsync(CmdSetInfo, packet, token,
            static response => AcceptEmptyReply(CmdSetInfo, response), data.Length, requestHandle: this)
            .ConfigureAwait(false);
    }

    internal Task TruncateCoreAsync(long size, OperationCancellation token, bool allowClosed = false) =>
        SetInfoAsync(FileEndOfFileInformation, ClientMetadataWire.EncodeEndOfFile(size), token, allowClosed);

    internal async Task ChmodCoreAsync(UnixFileMode permissions, OperationCancellation token, bool allowClosed = false)
    {
        var info = await QueryInfoAsync(InfoFile, FileBasicInfoClass, 40, token, allowClosed)
            .ConfigureAwait(false);
        if (info.Length < 40)
            throw Broken("query info response");
        var attributes = U32(info.Span[32..]);
        const uint readOnly = (uint)FileAttributes.ReadOnly;
        attributes = (permissions & UnixFileMode.UserWrite) != 0 ? attributes & ~readOnly : attributes | readOnly;

        var bytes = new byte[40];
        Put32(bytes.AsSpan(32), attributes);
        await SetInfoAsync(FileBasicInfoClass, bytes, token, allowClosed).ConfigureAwait(false);
    }

    internal async Task<SmbFileSystemInfo> StatFileSystemCoreAsync(OperationCancellation token, bool allowClosed = false)
    {
        var info = await QueryInfoAsync(InfoFilesystem, FileFsFullSizeInformation, 32, token, allowClosed)
            .ConfigureAwait(false);
        if (info.Length < 32)
            throw Broken("query info response");
        var bytes = info.Span;
        return new SmbFileSystemInfo(U32(bytes[28..]), U32(bytes[24..]), U64(bytes), U64(bytes[16..]), U64(bytes[8..]));
    }

    internal async ValueTask<bool> ReadFileWindowAsync(ArrayBufferWriter<byte> output, long length,
        OperationCancellation cancellation)
    {
        var (_, endOfFile) = await ReadAtCoreAsync(output.WrittenCount, length, default, output, cancellation)
            .ConfigureAwait(false);
        return endOfFile;
    }

    // go-smb2 samples the handle after acquiring credit for the request.
    internal void ClearClosedFileId(ushort command, Span<byte> body)
    {
        if (_state == HandleState.Open)
            return;
        var offset = command switch
        {
            CmdRead or CmdWrite => ClientRequestWire.DataFileIdOffset,
            CmdQueryDirectory => ClientRequestWire.DirectoryFileIdOffset,
            CmdIoctl => ClientRequestWire.IoctlFileIdOffset,
            CmdQueryInfo => ClientRequestWire.QueryInfoFileIdOffset,
            CmdSetInfo => ClientRequestWire.SetInfoFileIdOffset,
            _ => throw new InvalidOperationException("Unexpected command for a deferred file ID."),
        };
        body.Slice(offset, 16).Clear();
    }

    private async ValueTask<(int Count, bool EndOfFile)> ReadCoreAsync(Memory<byte> buffer,
        OperationCancellation cancellation, CancellationToken? requestToken = null, bool allowClosed = false)
    {
        await AcquireAsync("read", requestToken is { } token ? token : cancellation).ConfigureAwait(false);
        try
        {
            var result = await ReadAtCoreAsync(FilePosition, buffer.Length, buffer, null, cancellation, allowClosed)
                .ConfigureAwait(false);
            FilePosition = unchecked(FilePosition + result.Count);
            return result;
        }
        catch (ArgumentOutOfRangeException error) when (FilePosition < 0)
        {
            // The reference read returns -1 for a negative starting offset.
            FilePosition = unchecked(FilePosition - 1);
            throw new SmbPathException("read", Name, error);
        }
        finally
        {
            _sequential.Release();
        }
    }

    private async ValueTask<int> WriteAtCoreAsync(ReadOnlyMemory<byte> buffer, long offset,
        OperationCancellation cancellation, bool allowClosed = false, bool retryEmptyWrite = false)
    {
        if (offset < 0)
        {
            if (allowClosed)
                ObjectDisposedException.ThrowIf(_state == HandleState.Disposed, this);
            throw new SmbPathException("write", Name,
                new SmbFileErrors.InvalidRange(nameof(offset), offset));
        }

        try
        {
            var fileId = GetFileId(allowClosed);
            var sent = 0;
            while (sent < buffer.Length)
            {
                var amount = Math.Min(buffer.Length - sent, MaxWriteSize);
                if (amount == 0)
                    throw new SmbInternalException("the server does not support writing file data");

                // Only the starting offset is validated. Later chunks can use the high bit of the wire offset.
                var packet = ClientRequestWire.EncodeWritePrefix(
                    new ClientWriteRequest(0, (uint)amount, unchecked((ulong)(offset + sent)), fileId, 0, 0, 0, 0, 0, default, default), default);
                var count = await _share.ExchangeFileAsync(CmdWrite, packet, cancellation,
                    static response => ClientResponseWire.DecodeWrite(response.Accept(CmdWrite).Span).Count, amount,
                    writeBuffer: buffer.Slice(sent, amount), requestHandle: this)
                    .ConfigureAwait(false);
                // The Go-style APIs retry a successful zero-byte write at the same offset.
                if (count > U32(packet.Body()[4..]) || (count == 0 && !retryEmptyWrite))
                    throw Broken("write response");
                sent += (int)count;
            }
            return sent;
        }
        catch (Exception exception) when (SmbShare.IsOperationError(exception))
        {
            throw new SmbPathException("write", Name, exception);
        }
    }

    private async Task<long> SeekWithScopeAsync(long offset, SeekOrigin origin, bool requireOpen,
        CancellationToken cancellationToken)
    {
        using var scope = new CancellationScope(origin == SeekOrigin.End ? _share.Context : default, cancellationToken);
        return await SeekCoreAsync(offset, origin, requireOpen, scope.Context).ConfigureAwait(false);
    }

    private async Task SyncWithScopeAsync(bool allowClosed, CancellationToken cancellationToken)
    {
        using var scope = new CancellationScope(_share.Context, cancellationToken);
        try
        {
            var fileId = GetFileId(allowClosed);
            await _share.ExchangeFileAsync(CmdFlush, ClientRequestWire.EncodeFlush(fileId), scope.Context,
                static response => AcceptEmptyReply(CmdFlush, response))
                .ConfigureAwait(false);
        }
        catch (Exception exception) when (SmbShare.IsOperationError(exception))
        {
            throw new SmbPathException("sync", Name, exception);
        }
    }

    private async Task TruncateWithScopeAsync(long size, bool allowClosed, CancellationToken cancellationToken)
    {
        using var scope = new CancellationScope(_share.Context, cancellationToken);
        if (size < 0 && allowClosed)
            throw new SmbFileErrors.InvalidRange(nameof(size), size);
        ArgumentOutOfRangeException.ThrowIfNegative(size);
        try
        {
            await TruncateCoreAsync(size, scope.Context, allowClosed).ConfigureAwait(false);
        }
        catch (Exception exception) when (SmbShare.IsOperationError(exception))
        {
            throw new SmbPathException("truncate", Name, exception);
        }
    }

    private async Task<IReadOnlyList<SmbFileStat>?> ReadDirectoryEntriesAsync(int count, OperationCancellation cancellation,
        CancellationToken? requestToken)
    {
        // Only a per-call cancellation can interrupt a public read that can finish from local state.
        var localCancellation = requestToken is { } token ? token : cancellation;
        await AcquireAsync("readdir", localCancellation).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(_state == HandleState.Disposed, this);
            while (!_noMoreFiles && (count <= 0 || count > _directoryEntries.Count))
            {
                CheckCancellation("readdir", cancellation);

                try
                {
                    foreach (var entry in await QueryDirectoryPageAsync("*", cancellation).ConfigureAwait(false))
                        _directoryEntries.Enqueue(entry);
                }
                catch (SmbResponseException exception) when (exception.Status == StatusNoMoreFiles)
                {
                    _noMoreFiles = true;
                }
                catch (Exception exception) when (SmbShare.IsOperationError(exception))
                {
                    throw new SmbPathException("readdir", Name, exception);
                }
            }

            CheckCancellation("readdir", localCancellation);
            if (count > 0 && _directoryEntries.Count == 0)
                return null;
            var amount = count <= 0 ? _directoryEntries.Count : Math.Min(count, _directoryEntries.Count);
            var result = new SmbFileStat[amount];
            for (var i = 0; i < result.Length; i++)
                result[i] = _directoryEntries.Dequeue();
            return result;
        }
        finally
        {
            _sequential.Release();
        }
    }

    private static string[] DirectoryNames(IReadOnlyList<SmbFileStat> entries) =>
        entries.Select(static entry => entry.Name).ToArray();

    private void CheckCancellation(string operation, OperationCancellation cancellation)
    {
        if (cancellation.Token.IsCancellationRequested)
            throw new SmbPathException(operation, Name,
                cancellation.CreateException(new OperationCanceledException(cancellation.Token)));
    }

    private async Task CloseWithPathAsync(bool explicitClose, CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(explicitClose ? _share.Context : default, cancellationToken);
        bool didClose;
        try
        {
            didClose = explicitClose
                ? await CloseRemoteHandleAsync(scope.Context).ConfigureAwait(false)
                : await CloseHandleAsync(scope.Context, disposing: true).ConfigureAwait(false);
        }
        catch (Exception exception) when (SmbShare.IsOperationError(exception))
        {
            if (!explicitClose && OwnedSession is { } owned)
                await owned.DisposeAsync().ConfigureAwait(false);
            throw new SmbPathException("close", Name, exception);
        }

        if (OwnedSession is { } session)
            await session.DisposeAsync().ConfigureAwait(false);

        if (!didClose && explicitClose)
            throw new SmbPathException("close", Name, new SmbFileErrors.ClosedFile());
    }

    private async Task<bool> CloseRemoteHandleAsync(OperationCancellation cancellation, bool disposing = false)
    {
        if (!disposing && _state != HandleState.Open)
            return false;

        // An explicit CLOSE can complete during a sequential operation. Only a validated CLOSE changes the handle state.
        await WaitForCloseGateAsync(_closeGate, cancellation).ConfigureAwait(false);
        try
        {
            var didClose = _state == HandleState.Open;
            if (didClose)
            {
                var response = await _share.ExchangeAsync(CmdClose, ClientRequestWire.EncodeClose(0, _id), cancellation)
                    .ConfigureAwait(false);
                _ = ClientResponseWire.DecodeClose(response.Accept(CmdClose).Span);
                GC.SuppressFinalize(this);
            }

            if (disposing)
                _state = HandleState.Disposed;
            else if (didClose)
                _state = HandleState.Closed;
            return didClose;
        }
        finally
        {
            _closeGate.Release();
        }
    }

    private static async Task WaitForCloseGateAsync(SemaphoreSlim gate, OperationCancellation cancellation)
    {
        try
        {
            await gate.WaitAsync(cancellation.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException error)
        {
            throw cancellation.CreateException(error);
        }
    }

    private async Task<IReadOnlyList<SmbFileStat>> QueryDirectoryPageAsync(string pattern, OperationCancellation token)
    {
        var size = MaxTransactSize;
        var packet = ClientRequestWire.EncodeQueryDirectory(FileDirectoryInformation, 0, 0, _id,
            (uint)size, pattern);

        return await _share.ExchangeFileAsync(CmdQueryDirectory, packet, token, static response =>
        {
            var output = InfoBuffer(response.Accept(CmdQueryDirectory), "query directory response");
            return DirectoryEntries(output.Span);
        }, size, requestHandle: this).ConfigureAwait(false);
    }

    private static bool AcceptEmptyReply(ushort command, ClientResponse response)
    {
        ClientResponseWire.DecodeEmpty(command, response.Accept(command).Span);
        return true;
    }

    private async Task<long> GetLengthAsync(OperationCancellation token, bool allowClosed = false)
    {
        var info = await QueryInfoAsync(InfoFile, FileStandardInfoClass, 24, token, allowClosed)
            .ConfigureAwait(false);
        if (info.Length < 24)
            throw Broken("query info response");
        return (long)U64(info.Span[8..]);
    }

    private async Task<ReadOnlyMemory<byte>> QueryInfoAsync(byte type, byte infoClass, int size, OperationCancellation token,
        bool allowClosed = false)
    {
        var fileId = GetFileId(allowClosed);
        CheckTransactSize(size);
        var packet = ClientRequestWire.EncodeQueryInfo(new ClientQueryInfoRequest(type, infoClass, (uint)size, 0, 0, 0, 0, fileId, default));

        return await _share.ExchangeFileAsync(CmdQueryInfo, packet, token,
            static response => InfoBuffer(response.Accept(CmdQueryInfo), "query info response"), size, requestHandle: this)
            .ConfigureAwait(false);
    }

    private async ValueTask<(int Count, bool EndOfFile)> ReadAtCoreAsync(long offset, long length,
        Memory<byte> buffer, ArrayBufferWriter<byte>? output, OperationCancellation cancellation, bool allowClosed = false,
        bool rawErrors = false)
    {
        if (offset < 0)
        {
            if (allowClosed)
                ObjectDisposedException.ThrowIf(_state == HandleState.Disposed, this);
            throw new SmbFileErrors.InvalidRange(nameof(offset), offset);
        }
        try
        {
            var fileId = GetFileId(allowClosed);
            var count = 0;
            var maxReadSize = MaxReadSize;
            while (count < length)
            {
                var amount = (int)Math.Min(length - count, maxReadSize);
                if (amount == 0)
                    throw new SmbInternalException("the server does not support reading file data");

                var destination = output is null ? buffer.Slice(count, amount) : output.GetMemory(amount)[..amount];
                var packet = ClientRequestWire.EncodeRead(
                    new ClientReadRequest(0, 0, (uint)amount, unchecked((ulong)(offset + count)), fileId, 1, 0, 0, 0, 0), default);

                int readLength;
                try
                {
                    readLength = await _share.ExchangeFileAsync(CmdRead, packet, cancellation, static response =>
                    {
                        response.Accept(CmdRead);
                        return response.ReadLength;
                    }, amount, readBuffer: destination, requestHandle: this).ConfigureAwait(false);
                }
                catch (SmbResponseException error) when (error.Status == StatusEndOfFile && (!rawErrors || count != 0))
                {
                    return (count, count == 0);
                }

                count += readLength;
                output?.Advance(readLength);
                if (readLength < U32(packet.Body()[4..]))
                    break;
            }
            return (count, false);
        }
        catch (Exception exception) when (!rawErrors && SmbShare.IsOperationError(exception))
        {
            throw new SmbPathException("read", Name, exception);
        }
    }

    private void CheckTransactSize(int payloadSize)
    {
        if (MaxTransactSize < payloadSize)
            throw new SmbInternalException($"payload size {payloadSize} exceeds max transact size {MaxTransactSize}");
    }

    private WireId GetFileId(bool allowClosed)
    {
        var current = _state;
        ObjectDisposedException.ThrowIf(
            current == HandleState.Disposed || (current == HandleState.Closed && !allowClosed), this);
        // go-smb2 encodes the cleared file ID as zero after a successful close.
        return current == HandleState.Closed ? default : _id;
    }

    private void EnsureOpen() => ObjectDisposedException.ThrowIf(_state != HandleState.Open, this);

    private async Task AcquireAsync(string operation, OperationCancellation cancellation)
    {
        try
        {
            await _sequential.WaitAsync(cancellation.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException error)
        {
            throw new SmbPathException(operation, Name, cancellation.CreateException(error));
        }
    }

    private enum HandleState { Open, Closed, Disposed }
}
