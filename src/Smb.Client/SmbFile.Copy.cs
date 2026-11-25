using System.Buffers;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

namespace Smb.Client;

public sealed partial class SmbFile
{
    /// <summary>Copies data from a stream. SMB files on the same share use server-side copy when supported.</summary>
    public async Task<long> ReadFromAsync(Stream source, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        int size = MaxWriteSize;
        if (source is SmbFile file && ReferenceEquals(file.share, share) && !ReferenceEquals(file, this))
        {
            long? copied = await file.CopyOnServerAsync(this, cancellationToken).ConfigureAwait(false);
            if (copied.HasValue)
                return copied.Value;
            size = Math.Min(MaxReadSize, size);
        }
        return await CopyStreamAsync(source, this, size, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Copies data to a stream. SMB files on the same share use server-side copy when supported.</summary>
    public async Task<long> WriteToAsync(Stream destination, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(destination);
        int size = MaxReadSize;
        if (destination is SmbFile file && ReferenceEquals(file.share, share) && !ReferenceEquals(file, this))
        {
            long? copied = await CopyOnServerAsync(file, cancellationToken).ConfigureAwait(false);
            if (copied.HasValue)
                return copied.Value;
            size = Math.Min(MaxWriteSize, size);
        }
        return await CopyStreamAsync(this, destination, size, cancellationToken).ConfigureAwait(false);
    }

    public override async Task CopyToAsync(Stream destination, int bufferSize, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(destination);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(bufferSize);
        if (destination is SmbFile file && ReferenceEquals(file.share, share) && !ReferenceEquals(file, this))
        {
            long? copied = await CopyOnServerAsync(file, cancellationToken).ConfigureAwait(false);
            if (copied.HasValue)
                return;
        }
        await CopyStreamAsync(this, destination, bufferSize, cancellationToken).ConfigureAwait(false);
    }

    private async Task<long?> CopyOnServerAsync(SmbFile destination, CancellationToken token)
    {
        using var scope = new CancellationScope(share.ContextToken, token);
        SmbFile first = lockOrder < destination.lockOrder ? this : destination;
        SmbFile second = ReferenceEquals(first, this) ? destination : this;
        try
        {
            await first.sequential.WaitAsync(scope.Token).ConfigureAwait(false);
            try
            {
                await second.sequential.WaitAsync(scope.Token).ConfigureAwait(false);
                try
                {
                    return await CopyOnServerCoreAsync(destination, scope.Token).ConfigureAwait(false);
                }
                finally
                {
                    second.sequential.Release();
                }
            }
            finally
            {
                first.sequential.Release();
            }
        }
        catch (Exception exception) when (SmbShare.IsOperationError(exception))
        {
            throw new SmbLinkException("copy", Name, destination.Name,
                exception is OperationCanceledException and not SmbContextException
                    ? new SmbContextException((OperationCanceledException)exception)
                    : exception);
        }
    }

    private async Task<long?> CopyOnServerCoreAsync(SmbFile destination, CancellationToken token)
    {
        ReadOnlyMemory<byte> key;
        try
        {
            (key, _) = await IoctlAsync(FSCTLSrvRequestResumeKey, default, 32, token).ConfigureAwait(false);
        }
        catch (SmbResponseException exception) when (exception.Status == StatusNotSupported)
        {
            return null;
        }
        if (key.Length < 28 || U32(key.Span[24..]) > key.Length - 28)
            throw Broken("srv request resume key response");

        long sourceOffset = position;
        long targetOffset = destination.position;
        long remaining = await GetLengthAsync(token).ConfigureAwait(false);
        position = remaining;

        long total = 0;
        const int chunk = 1024 * 1024;
        const int batch = 16 * chunk;
        do
        {
            int length = (int)Math.Min(remaining, batch);
            int count = (length + chunk - 1) / chunk;
            var input = new byte[32 + 24 * count];
            key.Span[..24].CopyTo(input);
            Put32(input.AsSpan(24), (uint)count);
            for (int i = 0; i < count; i++)
            {
                Span<byte> fields = input.AsSpan(32 + 24 * i, 24);
                long offset = i * (long)chunk;
                Put64(fields, unchecked((ulong)(sourceOffset + offset)));
                Put64(fields[8..], unchecked((ulong)(targetOffset + offset)));
                Put32(fields[16..], (uint)Math.Min(length - offset, chunk));
            }

            (ReadOnlyMemory<byte> result, _) = await destination.IoctlAsync(FSCTLSrvCopychunk, input, 24, token)
                .ConfigureAwait(false);
            if (result.Length < 12)
                throw Broken("srv copy chunk response");
            total += U32(result.Span[8..]);
            remaining -= length;
        }
        while (remaining > 0);

        return total;
    }

    private static async Task<long> CopyStreamAsync(Stream source, Stream destination, int bufferSize,
        CancellationToken token)
    {
        if (ReferenceEquals(source, destination))
            throw new ArgumentException("A file cannot copy data to the same open handle.", nameof(destination));
        if (bufferSize == 0)
            throw new SmbInternalException("the server does not support transferring file data");

        byte[] buffer = ArrayPool<byte>.Shared.Rent(bufferSize);
        try
        {
            long copied = 0;
            while (true)
            {
                int count = await source.ReadAsync(buffer.AsMemory(0, bufferSize), token).ConfigureAwait(false);
                if (count == 0)
                    return copied;
                await destination.WriteAsync(buffer.AsMemory(0, count), token).ConfigureAwait(false);
                copied += count;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }
}
