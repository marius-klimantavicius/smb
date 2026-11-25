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
    private readonly long lockOrder = Interlocked.Increment(ref nextOrder);
    private readonly SmbShare share;
    private readonly WireId id;
    private readonly bool readable;
    private readonly bool writable;
    private readonly SemaphoreSlim sequential = new(1);
    private readonly Queue<SmbFileStat> directoryEntries = new();
    private bool noMoreFiles;
    private bool closed;
    private long position;

    internal SmbFile(SmbShare share, WireId id, string name, SmbFileStat stat, bool readable, bool writable)
    {
        this.share = share;
        this.id = id;
        this.readable = readable;
        this.writable = writable;
        Name = name;
        InitialStat = stat;
    }

    public string Name { get; }
    public override bool CanRead => readable && !Volatile.Read(ref closed);
    public override bool CanSeek => !Volatile.Read(ref closed);
    public override bool CanWrite => writable && !Volatile.Read(ref closed);
    public override long Length => GetLengthAsync(default).GetAwaiter().GetResult();
    public override long Position
    {
        get => Seek(0, SeekOrigin.Current);
        set => Seek(value, SeekOrigin.Begin);
    }

    internal SmbFileStat InitialStat { get; }
    internal int MaxTransactSize => share.MaximumPayload(share.Parameters.MaxTransactSize);
    private int MaxReadSize => share.MaximumPayload(share.Parameters.MaxReadSize);
    private int MaxWriteSize => share.MaximumPayload(share.Parameters.MaxWriteSize);

    public override int Read(byte[] buffer, int offset, int count) =>
        ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(share.ContextToken, cancellationToken);
        await AcquireAsync("read", scope.Token).ConfigureAwait(false);
        try
        {
            int count = await ReadAtAsync(buffer, position, scope.Token).ConfigureAwait(false);
            position = unchecked(position + count);
            return count;
        }
        catch (ArgumentOutOfRangeException error) when (position < 0)
        {
            // The reference read returns -1 for a negative starting offset.
            position = unchecked(position - 1);
            throw new SmbPathException("read", Name, error);
        }
        finally
        {
            sequential.Release();
        }
    }

    public async ValueTask<int> ReadAtAsync(Memory<byte> buffer, long offset, CancellationToken cancellationToken = default)
    {
        (int count, _) = await ReadAtCoreAsync(offset, buffer.Length, buffer, null, cancellationToken).ConfigureAwait(false);
        return count;
    }

    public override void Write(byte[] buffer, int offset, int count) =>
        WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(share.ContextToken, cancellationToken);
        await AcquireAsync("write", scope.Token).ConfigureAwait(false);
        try
        {
            int count = await WriteAtAsync(buffer, position, scope.Token).ConfigureAwait(false);
            position = unchecked(position + count);
        }
        catch (SmbPathException)
        {
            // go-smb2 applies the write's -1 result to the sequential position on error.
            position = unchecked(position - 1);
            throw;
        }
        finally
        {
            sequential.Release();
        }
    }

    public async ValueTask<int> WriteAtAsync(ReadOnlyMemory<byte> buffer, long offset,
        CancellationToken cancellationToken = default)
    {
        if (offset < 0)
            throw new SmbPathException("write", Name,
                new ArgumentOutOfRangeException(nameof(offset), offset, "The file offset must be non-negative."));

        try
        {
            EnsureOpen();
            int sent = 0;
            while (sent < buffer.Length)
            {
                int amount = Math.Min(buffer.Length - sent, MaxWriteSize);
                if (amount == 0)
                    throw new SmbInternalException("the server does not support writing file data");

                byte[] packet = ClientRequestWire.EncodeWritePrefix(
                    new(0, (uint)amount, checked((ulong)(offset + sent)), id, 0, 0, 0, 0, 0, default, default), default);
                ClientResponse response = await share.ExchangeAsync(CmdWrite, packet, cancellationToken, amount,
                    writeBuffer: buffer.Slice(sent, amount))
                    .ConfigureAwait(false);
                uint count = ClientResponseWire.DecodeWrite(response.Accept(CmdWrite).Span).Count;
                if (count == 0 || count > U32(packet.Body()[4..]))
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

    public async Task<int> WriteStringAsync(string value, CancellationToken cancellationToken = default)
    {
        byte[] encoded = Encoding.UTF8.GetBytes(value);
        await WriteAsync(encoded, cancellationToken).ConfigureAwait(false);
        return encoded.Length;
    }

    public override long Seek(long offset, SeekOrigin origin)
    {
        EnsureOpen();
        return SeekCoreAsync(offset, origin, requireOpen: true, default).GetAwaiter().GetResult();
    }

    /// <summary>Changes the file position. Begin and current seeks use the local position even after the handle is closed.</summary>
    public Task<long> SeekAsync(long offset, SeekOrigin origin, CancellationToken cancellationToken = default) =>
        SeekCoreAsync(offset, origin, requireOpen: false, cancellationToken);

    private async Task<long> SeekCoreAsync(long offset, SeekOrigin origin, bool requireOpen,
        CancellationToken cancellationToken)
    {
        bool needsOpenHandle = requireOpen || origin == SeekOrigin.End;
        using var scope = new CancellationScope(needsOpenHandle ? share.ContextToken : default, cancellationToken);
        await AcquireAsync("seek", scope.Token).ConfigureAwait(false);
        try
        {
            if (needsOpenHandle)
                EnsureOpen();
            position = origin switch
            {
                SeekOrigin.Begin => offset,
                SeekOrigin.Current => position + offset,
                SeekOrigin.End => await GetLengthAsync(scope.Token).ConfigureAwait(false) + offset,
                _ => throw new ArgumentOutOfRangeException(nameof(origin))
            };
            return position;
        }
        catch (Exception exception) when (SmbShare.IsOperationError(exception))
        {
            throw new SmbPathException("seek", Name, exception);
        }
        finally
        {
            sequential.Release();
        }
    }

    public async Task<SmbFileStat> StatAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            ReadOnlyMemory<byte> info = await QueryInfoAsync(InfoFile, FileAllInformation, MaxTransactSize,
                cancellationToken).ConfigureAwait(false);
            ClientFileAllInformation all = ClientMetadataWire.DecodeAll(info);
            ClientFileStandardInformation standard = all.Standard;
            return all.Basic.Stat(SmbPath.Base(Name), standard.EndOfFile, standard.AllocationSize);
        }
        catch (Exception exception) when (SmbShare.IsOperationError(exception))
        {
            throw new SmbPathException("stat", Name, exception);
        }
    }

    public async Task<SmbFileSystemInfo> StatFileSystemAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            return await StatFileSystemCoreAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (SmbShare.IsOperationError(exception))
        {
            throw new SmbPathException("statfs", Name, exception);
        }
    }

    public override void Flush() => FlushAsync().GetAwaiter().GetResult();

    public override async Task FlushAsync(CancellationToken cancellationToken)
    {
        try
        {
            EnsureOpen();
            ClientResponse response = await share.ExchangeAsync(CmdFlush, ClientRequestWire.EncodeFlush(id), cancellationToken)
                .ConfigureAwait(false);
            ClientResponseWire.DecodeEmpty(CmdFlush, response.Accept(CmdFlush).Span);
        }
        catch (Exception exception) when (SmbShare.IsOperationError(exception))
        {
            throw new SmbPathException("sync", Name, exception);
        }
    }

    public override void SetLength(long value) => TruncateAsync(value).GetAwaiter().GetResult();

    public async Task TruncateAsync(long size, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(size);
        try
        {
            await TruncateCoreAsync(size, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (SmbShare.IsOperationError(exception))
        {
            throw new SmbPathException("truncate", Name, exception);
        }
    }

    public async Task ChmodAsync(UnixFileMode permissions, CancellationToken cancellationToken = default)
    {
        try
        {
            await ChmodCoreAsync(permissions, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (SmbShare.IsOperationError(exception))
        {
            throw new SmbPathException("chmod", Name, exception);
        }
    }

    /// <summary>Reads up to count entries. A nonpositive count reads all remaining entries.</summary>
    /// <exception cref="EndOfStreamException">A positive count was requested and the directory has no remaining entries.</exception>
    public async Task<IReadOnlyList<SmbFileStat>> ReadDirectoryAsync(int count = 0,
        CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(share.ContextToken, cancellationToken);
        await AcquireAsync("readdir", scope.Token).ConfigureAwait(false);
        try
        {
            EnsureOpen();
            while (!noMoreFiles && (count <= 0 || count > directoryEntries.Count))
            {
                try
                {
                    foreach (SmbFileStat entry in await QueryDirectoryAsync("*", scope.Token).ConfigureAwait(false))
                        directoryEntries.Enqueue(entry);
                }
                catch (SmbResponseException exception) when (exception.Status == StatusNoMoreFiles)
                {
                    noMoreFiles = true;
                }
                catch (Exception exception) when (SmbShare.IsOperationError(exception))
                {
                    throw new SmbPathException("readdir", Name, exception);
                }
            }

            if (count > 0 && directoryEntries.Count == 0)
                throw new EndOfStreamException("No more directory entries.");
            int amount = count <= 0 ? directoryEntries.Count : Math.Min(count, directoryEntries.Count);
            var result = new SmbFileStat[amount];
            for (int i = 0; i < result.Length; i++)
                result[i] = directoryEntries.Dequeue();
            return result;
        }
        finally
        {
            sequential.Release();
        }
    }

    public async Task<IReadOnlyList<string>> ReadDirectoryNamesAsync(int count = 0,
        CancellationToken cancellationToken = default)
    {
        IReadOnlyList<SmbFileStat> entries = await ReadDirectoryAsync(count, cancellationToken).ConfigureAwait(false);
        return entries.Select(static entry => entry.Name).ToArray();
    }

    /// <summary>Closes the remote handle.</summary>
    /// <exception cref="SmbPathException">The close failed or the handle is already closed.</exception>
    public Task CloseAsync(CancellationToken cancellationToken = default) =>
        CloseWithPathAsync(explicitClose: true, cancellationToken);

    protected override void Dispose(bool disposing)
    {
        if (disposing)
            CloseWithPathAsync(explicitClose: false).GetAwaiter().GetResult();
        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        await CloseWithPathAsync(explicitClose: false).ConfigureAwait(false);
        GC.SuppressFinalize(this);
    }

    private async Task CloseWithPathAsync(bool explicitClose, CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(explicitClose ? share.ContextToken : default, cancellationToken);
        bool didClose;
        try
        {
            didClose = await CloseHandleAsync(scope.Token).ConfigureAwait(false);
        }
        catch (Exception exception) when (SmbShare.IsOperationError(exception))
        {
            throw new SmbPathException("close", Name, exception);
        }

        if (!didClose && explicitClose)
            throw new SmbPathException("close", Name, new ObjectDisposedException(nameof(SmbFile)));
    }

    internal async Task<bool> CloseHandleAsync(CancellationToken token = default)
    {
        if (Volatile.Read(ref closed))
            return false;

        try
        {
            await sequential.WaitAsync(token).ConfigureAwait(false);
        }
        catch (OperationCanceledException error)
        {
            throw new SmbContextException(error);
        }

        try
        {
            if (Volatile.Read(ref closed))
                return false;

            ClientResponse response = await share.ExchangeAsync(CmdClose, ClientRequestWire.EncodeClose(0, id), token,
                useShareContext: false)
                .ConfigureAwait(false);
            _ = ClientResponseWire.DecodeClose(response.Accept(CmdClose).Span);
            Volatile.Write(ref closed, true);
            return true;
        }
        finally
        {
            sequential.Release();
        }
    }

    internal async Task TryCloseAsync()
    {
        try
        {
            await CloseHandleAsync().ConfigureAwait(false);
        }
        catch (Exception exception) when (SmbShare.IsOperationError(exception))
        {
        }
    }

    internal async Task<IReadOnlyList<SmbFileStat>> QueryDirectoryAsync(string pattern, CancellationToken token)
    {
        EnsureOpen();
        byte[] packet = ClientRequestWire.EncodeQueryDirectory(FileDirectoryInformation, 0, 0, id,
            (uint)MaxTransactSize, pattern);

        ClientResponse response = await share.ExchangeAsync(CmdQueryDirectory, packet, token, MaxTransactSize)
            .ConfigureAwait(false);
        ReadOnlyMemory<byte> output = InfoBuffer(response.Accept(CmdQueryDirectory), "query directory response");
        return DirectoryEntries(output.Span);
    }

    internal async Task<(ReadOnlyMemory<byte> Output, uint Status)> IoctlAsync(uint control,
        ReadOnlyMemory<byte> input, int maxOutput, CancellationToken token, bool admitOverflow = false)
    {
        EnsureOpen();
        int payload = Math.Max(input.Length, maxOutput);
        CheckTransactSize(payload);

        byte[] packet = ClientRequestWire.EncodeIoctl(new(control, id, 0, 0, 0, 0, 0, (uint)maxOutput, 1, input));

        ClientResponse response = await share.ExchangeAsync(CmdIoctl, packet, token, payload).ConfigureAwait(false);
        ClientIoctlResponse ioctl = ClientResponseWire.DecodeIoctl(response.Accept(CmdIoctl, admitOverflow));
        return (ioctl.Output, response.Header.Status);
    }

    internal async Task SetInfoAsync(byte infoClass, ReadOnlyMemory<byte> data, CancellationToken token,
        bool useShareContext = true)
    {
        EnsureOpen();
        CheckTransactSize(data.Length);
        byte[] packet = ClientRequestWire.EncodeSetInfo(new(InfoFile, infoClass, 0, 0, 0, id, data));

        ClientResponse response = await share.ExchangeAsync(CmdSetInfo, packet, token, data.Length,
            useShareContext: useShareContext)
            .ConfigureAwait(false);
        ClientResponseWire.DecodeEmpty(CmdSetInfo, response.Accept(CmdSetInfo).Span);
    }

    internal Task TruncateCoreAsync(long size, CancellationToken token) =>
        SetInfoAsync(FileEndOfFileInformation, ClientMetadataWire.EncodeEndOfFile(size), token);

    internal async Task ChmodCoreAsync(UnixFileMode permissions, CancellationToken token)
    {
        ReadOnlyMemory<byte> info = await QueryInfoAsync(InfoFile, FileBasicInfoClass, 40, token).ConfigureAwait(false);
        if (info.Length < 40)
            throw Broken("query info response");
        uint attributes = U32(info.Span[32..]);
        const uint readOnly = (uint)FileAttributes.ReadOnly;
        attributes = (permissions & UnixFileMode.UserWrite) != 0 ? attributes & ~readOnly : attributes | readOnly;

        var bytes = new byte[40];
        Put32(bytes.AsSpan(32), attributes);
        await SetInfoAsync(FileBasicInfoClass, bytes, token).ConfigureAwait(false);
    }

    internal async Task<SmbFileSystemInfo> StatFileSystemCoreAsync(CancellationToken token)
    {
        ReadOnlyMemory<byte> info = await QueryInfoAsync(InfoFilesystem, FileFsFullSizeInformation, 32, token)
            .ConfigureAwait(false);
        if (info.Length < 32)
            throw Broken("query info response");
        ReadOnlySpan<byte> bytes = info.Span;
        return new(U32(bytes[28..]), U32(bytes[24..]), U64(bytes), U64(bytes[16..]), U64(bytes[8..]));
    }

    private async Task<long> GetLengthAsync(CancellationToken token)
    {
        ReadOnlyMemory<byte> info = await QueryInfoAsync(InfoFile, FileStandardInfoClass, 24, token)
            .ConfigureAwait(false);
        if (info.Length < 24)
            throw Broken("query info response");
        return (long)U64(info.Span[8..]);
    }

    private async Task<ReadOnlyMemory<byte>> QueryInfoAsync(byte type, byte infoClass, int size, CancellationToken token)
    {
        EnsureOpen();
        CheckTransactSize(size);
        byte[] packet = ClientRequestWire.EncodeQueryInfo(new(type, infoClass, (uint)size, 0, 0, 0, 0, id, default));

        ClientResponse response = await share.ExchangeAsync(CmdQueryInfo, packet, token, size)
            .ConfigureAwait(false);
        return InfoBuffer(response.Accept(CmdQueryInfo), "query info response");
    }

    internal async ValueTask<bool> ReadFileWindowAsync(ArrayBufferWriter<byte> output, long length,
        CancellationToken cancellationToken)
    {
        (_, bool endOfFile) = await ReadAtCoreAsync(output.WrittenCount, length, default, output, cancellationToken)
            .ConfigureAwait(false);
        return endOfFile;
    }

    private async ValueTask<(int Count, bool EndOfFile)> ReadAtCoreAsync(long offset, long length,
        Memory<byte> buffer, ArrayBufferWriter<byte>? output, CancellationToken cancellationToken)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        try
        {
            EnsureOpen();
            int count = 0;
            int maxReadSize = MaxReadSize;
            while (count < length)
            {
                int amount = (int)Math.Min(length - count, maxReadSize);
                if (amount == 0)
                    throw new SmbInternalException("the server does not support reading file data");

                Memory<byte> destination = output is null ? buffer.Slice(count, amount) : output.GetMemory(amount)[..amount];
                byte[] packet = ClientRequestWire.EncodeRead(
                    new(0, 0, (uint)amount, checked((ulong)(offset + count)), id, 1, 0, 0, 0, 0), default);

                ClientResponse response = await share.ExchangeAsync(CmdRead, packet, cancellationToken, amount,
                    readBuffer: destination).ConfigureAwait(false);
                try
                {
                    response.Accept(CmdRead);
                }
                catch (SmbResponseException error) when (error.Status == StatusEndOfFile)
                {
                    return (count, count == 0);
                }

                count += response.ReadLength;
                output?.Advance(response.ReadLength);
                if (response.ReadLength < U32(packet.Body()[4..]))
                    break;
            }
            return (count, false);
        }
        catch (Exception exception) when (SmbShare.IsOperationError(exception))
        {
            throw new SmbPathException("read", Name, exception);
        }
    }

    private void CheckTransactSize(int payloadSize)
    {
        if (MaxTransactSize < payloadSize)
            throw new SmbInternalException($"payload size {payloadSize} exceeds max transact size {MaxTransactSize}");
    }

    private void EnsureOpen() => ObjectDisposedException.ThrowIf(Volatile.Read(ref closed), this);

    private async Task AcquireAsync(string operation, CancellationToken token)
    {
        try
        {
            await sequential.WaitAsync(token).ConfigureAwait(false);
        }
        catch (OperationCanceledException error)
        {
            throw new SmbPathException(operation, Name, new SmbContextException(error));
        }
    }
}
