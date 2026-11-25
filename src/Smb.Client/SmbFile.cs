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
            position += count;
            return count;
        }
        finally
        {
            sequential.Release();
        }
    }

    public async ValueTask<int> ReadAtAsync(Memory<byte> buffer, long offset, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        try
        {
            EnsureOpen();
            return await ReadCoreAsync(buffer, offset, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (SmbShare.IsOperationError(exception))
        {
            throw new SmbPathException("read", Name, exception);
        }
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
            position += count;
        }
        finally
        {
            sequential.Release();
        }
    }

    public async ValueTask<int> WriteAtAsync(ReadOnlyMemory<byte> buffer, long offset,
        CancellationToken cancellationToken = default)
    {
        try
        {
            ArgumentOutOfRangeException.ThrowIfNegative(offset);
            EnsureOpen();
            int sent = 0;
            while (sent < buffer.Length)
            {
                int amount = Math.Min(buffer.Length - sent, MaxWriteSize);
                if (amount == 0)
                    throw new SmbInternalException("the server does not support writing file data");

                byte[] packet = WithId(49, 48, 16, id);
                Put16(packet.Body()[2..], HeaderSize + 48);
                Put32(packet.Body()[4..], (uint)amount);
                Put64(packet.Body()[8..], checked((ulong)(offset + sent)));
                ClientResponse response = await share.ExchangeAsync(CmdWrite, packet, cancellationToken, amount,
                    writeBuffer: buffer.Slice(sent, amount))
                    .ConfigureAwait(false);
                ReadOnlyMemory<byte> body = response.Accept(CmdWrite);
                Check(body.Span, 16, 17, "write response");
                uint count = U32(body.Span[4..]);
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

    public override long Seek(long offset, SeekOrigin origin) => SeekAsync(offset, origin).GetAwaiter().GetResult();

    public async Task<long> SeekAsync(long offset, SeekOrigin origin, CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(share.ContextToken, cancellationToken);
        await AcquireAsync("seek", scope.Token).ConfigureAwait(false);
        try
        {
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
            if (info.Length < 96)
                throw Broken("query info response");

            ReadOnlySpan<byte> bytes = info.Span;
            return SmbFileStat.FromTimeFields(SmbPath.Base(Name), (long)U64(bytes[48..]),
                (long)U64(bytes[40..]), U32(bytes[32..]), bytes);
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
            ClientResponse response = await share.ExchangeAsync(CmdFlush, WithId(24, 24, 8, id), cancellationToken)
                .ConfigureAwait(false);
            Check(response.Accept(CmdFlush).Span, 4, 4, "flush response");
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
            }

            int amount = count <= 0 ? directoryEntries.Count : Math.Min(count, directoryEntries.Count);
            var result = new SmbFileStat[amount];
            for (int i = 0; i < result.Length; i++)
                result[i] = directoryEntries.Dequeue();
            return result;
        }
        catch (Exception exception) when (SmbShare.IsOperationError(exception))
        {
            throw new SmbPathException("readdir", Name, exception);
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

    public async Task CloseAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            await CloseHandleAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (SmbShare.IsOperationError(exception))
        {
            throw new SmbPathException("close", Name, exception);
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
            CloseAsync().GetAwaiter().GetResult();
        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        await CloseAsync().ConfigureAwait(false);
        GC.SuppressFinalize(this);
    }

    internal async Task CloseHandleAsync(CancellationToken token)
    {
        using var scope = new CancellationScope(share.ContextToken, token);
        try
        {
            await sequential.WaitAsync(scope.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException error)
        {
            throw new SmbContextException(error);
        }

        try
        {
            if (Volatile.Read(ref closed))
                return;

            ClientResponse response = await share.ExchangeAsync(CmdClose, WithId(24, 24, 8, id), scope.Token)
                .ConfigureAwait(false);
            Check(response.Accept(CmdClose).Span, 60, 60, "close response");
            Volatile.Write(ref closed, true);
        }
        finally
        {
            sequential.Release();
        }
    }

    internal async Task TryCloseAsync(CancellationToken token = default)
    {
        try
        {
            await CloseHandleAsync(token).ConfigureAwait(false);
        }
        catch (Exception exception) when (SmbShare.IsOperationError(exception))
        {
        }
    }

    internal async Task<IReadOnlyList<SmbFileStat>> QueryDirectoryAsync(string pattern, CancellationToken token)
    {
        EnsureOpen();
        byte[] name = Utf16(pattern);
        byte[] packet = WithId(33, 32 + Math.Max(1, name.Length), 8, id);
        packet.Body()[2] = FileDirectoryInformation;
        Put16(packet.Body()[24..], HeaderSize + 32);
        Put16(packet.Body()[26..], checked((ushort)name.Length));
        Put32(packet.Body()[28..], (uint)MaxTransactSize);
        name.CopyTo(packet.Body()[32..]);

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

        byte[] packet = WithId(57, 56 + Math.Max(1, input.Length), 8, id);
        Put32(packet.Body()[4..], control);
        if (!input.IsEmpty)
        {
            Put32(packet.Body()[24..], HeaderSize + 56);
            Put32(packet.Body()[28..], (uint)input.Length);
            input.Span.CopyTo(packet.Body()[56..]);
        }
        Put32(packet.Body()[44..], (uint)maxOutput);
        Put32(packet.Body()[48..], 1);

        ClientResponse response = await share.ExchangeAsync(CmdIoctl, packet, token, payload).ConfigureAwait(false);
        ReadOnlyMemory<byte> body = response.Accept(CmdIoctl, admitOverflow);
        const string format = "ioctl response";
        Check(body.Span, 48, 49, format);
        _ = Buffer(body, U32(body.Span[24..]), U32(body.Span[28..]), 48, format);
        return (Buffer(body, U32(body.Span[32..]), U32(body.Span[36..]), 48, format), response.Header.Status);
    }

    internal async Task SetInfoAsync(byte infoClass, ReadOnlyMemory<byte> data, CancellationToken token)
    {
        EnsureOpen();
        CheckTransactSize(data.Length);
        byte[] packet = WithId(33, 32 + Math.Max(1, data.Length), 16, id);
        packet.Body()[2] = InfoFile;
        packet.Body()[3] = infoClass;
        if (!data.IsEmpty)
        {
            Put32(packet.Body()[4..], (uint)data.Length);
            Put16(packet.Body()[8..], HeaderSize + 32);
            data.Span.CopyTo(packet.Body()[32..]);
        }

        ClientResponse response = await share.ExchangeAsync(CmdSetInfo, packet, token, data.Length)
            .ConfigureAwait(false);
        Check(response.Accept(CmdSetInfo).Span, 2, 2, "set info response");
    }

    internal Task TruncateCoreAsync(long size, CancellationToken token)
    {
        var bytes = new byte[8];
        Put64(bytes, (ulong)size);
        return SetInfoAsync(FileEndOfFileInformation, bytes, token);
    }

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
        byte[] packet = WithId(41, 41, 24, id);
        packet.Body()[2] = type;
        packet.Body()[3] = infoClass;
        Put32(packet.Body()[4..], (uint)size);

        ClientResponse response = await share.ExchangeAsync(CmdQueryInfo, packet, token, size)
            .ConfigureAwait(false);
        return InfoBuffer(response.Accept(CmdQueryInfo), "query info response");
    }

    private async ValueTask<int> ReadCoreAsync(Memory<byte> buffer, long offset, CancellationToken token)
    {
        int count = 0;
        while (count < buffer.Length)
        {
            int amount = Math.Min(buffer.Length - count, MaxReadSize);
            if (amount == 0)
                throw new SmbInternalException("the server does not support reading file data");

            byte[] packet = WithId(49, 49, 16, id);
            Put32(packet.Body()[4..], (uint)amount);
            Put64(packet.Body()[8..], checked((ulong)(offset + count)));
            Put32(packet.Body()[32..], 1);

            ClientResponse response = await share.ExchangeAsync(CmdRead, packet, token, amount,
                readBuffer: buffer.Slice(count, amount)).ConfigureAwait(false);
            try
            {
                response.Accept(CmdRead);
            }
            catch (SmbResponseException error) when (error.Status == StatusEndOfFile)
            {
                return count;
            }

            count += response.ReadLength;
            if (response.ReadLength < U32(packet.Body()[4..]))
                break;
        }
        return count;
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
