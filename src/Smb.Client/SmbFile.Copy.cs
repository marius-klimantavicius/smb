using System.Buffers;
using static Smb.Wire.WireConstants;

namespace Smb.Client;

public sealed partial class SmbFile
{
    /// <summary>Copies data from a stream. SMB files on the same share use server-side copy when supported.</summary>
    public async Task<long> ReadFromAsync(Stream source, CancellationToken cancellationToken = default) =>
        (await ReadFromWithResultAsync(source, cancellationToken).ConfigureAwait(false)).GetBytesCopiedOrThrow();

    /// <summary>Copies data from a stream and reports the count with any I/O error.</summary>
    /// <remarks>Argument validation and cancellation throw exceptions. Same-share SMB files use server-side copy when supported.</remarks>
    public async Task<SmbCopyResult> ReadFromWithResultAsync(Stream source, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        return await CopyAsync(source, this, MaxWriteSize, standalone: true, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Copies data to a stream. SMB files on the same share use server-side copy when supported.</summary>
    public async Task<long> WriteToAsync(Stream destination, CancellationToken cancellationToken = default) =>
        (await WriteToWithResultAsync(destination, cancellationToken).ConfigureAwait(false)).GetBytesCopiedOrThrow();

    /// <summary>Copies data to a stream and reports the count with any I/O error.</summary>
    /// <remarks>Argument validation and cancellation throw exceptions. Same-share SMB files use server-side copy when supported.</remarks>
    public async Task<SmbCopyResult> WriteToWithResultAsync(Stream destination, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(destination);
        return await CopyAsync(this, destination, MaxReadSize, standalone: true, cancellationToken).ConfigureAwait(false);
    }

    public override async Task CopyToAsync(Stream destination, int bufferSize, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(destination);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(bufferSize);
        if (ReferenceEquals(this, destination))
            throw new ArgumentException("A file cannot copy data to the same open handle.", nameof(destination));

        (await CopyAsync(this, destination, bufferSize, standalone: false, cancellationToken).ConfigureAwait(false))
            .GetBytesCopiedOrThrow();
    }

    private static async Task<SmbCopyResult> CopyAsync(Stream source, Stream destination, int bufferSize,
        bool standalone, CancellationToken cancellationToken)
    {
        SmbFile? sourceFile = source as SmbFile;
        SmbFile? destinationFile = destination as SmbFile;
        OperationCancellation sourceContext = sourceFile?.share.Context ?? default;
        OperationCancellation destinationContext = destinationFile?.share.Context ?? default;
        using var sourceScope = new CancellationScope(sourceContext, cancellationToken);
        using var scope = new CancellationScope(destinationContext == sourceContext ? default : destinationContext,
            sourceScope.Context);

        if (sourceFile is not null && destinationFile is not null && ReferenceEquals(sourceFile.share, destinationFile.share))
        {
            SmbCopyResult? copied = await sourceFile.CopyOnServerAsync(destinationFile, scope.Context, allowClosed: standalone)
                .ConfigureAwait(false);
            if (copied.HasValue)
                return copied.Value;
            if (standalone)
                bufferSize = Math.Min(sourceFile.MaxReadSize, destinationFile.MaxWriteSize);
        }
        OperationCancellation streamContext = scope.Context.Signal is null ? cancellationToken : scope.Context;
        return await CopyStreamAsync(source, destination, bufferSize, streamContext, standalone).ConfigureAwait(false);
    }

    private async Task<SmbCopyResult?> CopyOnServerAsync(SmbFile destination, OperationCancellation cancellation, bool allowClosed)
    {
        SmbFile first = lockOrder < destination.lockOrder ? this : destination;
        SmbFile second = ReferenceEquals(first, this) ? destination : this;
        bool separateHandles = !ReferenceEquals(first, second);
        try
        {
            await first.sequential.WaitAsync(cancellation.Token).ConfigureAwait(false);
            try
            {
                if (separateHandles)
                    await second.sequential.WaitAsync(cancellation.Token).ConfigureAwait(false);
                try
                {
                    long? copied = await CopyOnServerCoreAsync(destination, cancellation, allowClosed).ConfigureAwait(false);
                    return copied is long count ? new SmbCopyResult(count, null) : null;
                }
                finally
                {
                    if (separateHandles)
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
            var error = new SmbLinkException("copy", Name, destination.Name,
                exception is OperationCanceledException and not SmbContextException
                    ? cancellation.CreateException((OperationCanceledException)exception)
                    : exception);
            if (SmbShare.CausedBy<OperationCanceledException>(error))
                throw error;
            return new SmbCopyResult(-1, error);
        }
    }

    private async Task<long?> CopyOnServerCoreAsync(SmbFile destination, OperationCancellation token, bool allowClosed)
    {
        ReadOnlyMemory<byte> key;
        try
        {
            (key, _) = await IoctlAsync(FSCTLSrvRequestResumeKey, default, 32, token, allowClosed: allowClosed)
                .ConfigureAwait(false);
        }
        catch (SmbResponseException exception) when (exception.Status == StatusNotSupported)
        {
            return null;
        }
        ClientCopyResumeKey sourceKey = ClientCopyWire.DecodeResumeKey(key);

        long sourceOffset = position;
        long remaining = await GetLengthAsync(token, allowClosed).ConfigureAwait(false);
        position = remaining;
        // Go reads the target position after seeking the source to EOF, including when they alias.
        long targetOffset = destination.position;

        long total = 0;
        const int chunk = 1024 * 1024;
        const int batch = 16 * chunk;
        do
        {
            int length = (int)Math.Min(remaining, batch);
            int count = (length + chunk - 1) / chunk;
            var chunks = new ClientCopyChunk[count];
            for (int i = 0; i < count; i++)
            {
                long offset = i * (long)chunk;
                chunks[i] = new(unchecked(sourceOffset + offset), unchecked(targetOffset + offset),
                    (uint)Math.Min(length - offset, chunk));
            }

            byte[] input = ClientCopyWire.EncodeCopy(sourceKey.Key.Span, chunks);
            (ReadOnlyMemory<byte> result, _) = await destination.IoctlAsync(FSCTLSrvCopychunk, input, 24, token, allowClosed: allowClosed)
                .ConfigureAwait(false);
            total += ClientCopyWire.DecodeCopy(result.Span).TotalBytesWritten;
            remaining -= length;
        }
        while (remaining > 0);

        return total;
    }

    private static async Task<SmbCopyResult> CopyStreamAsync(Stream source, Stream destination, int bufferSize,
        OperationCancellation cancellation, bool standalone)
    {
        if (bufferSize == 0)
            throw new SmbInternalException("the server does not support transferring file data");

        SmbFile? sourceFile = source as SmbFile;
        SmbFile? destinationFile = destination as SmbFile;
        bool hasCombinedContext = cancellation.Signal is not null;
        bool useFileContext = standalone && !hasCombinedContext;
        using var readScope = new CancellationScope(useFileContext ? sourceFile?.share.Context ?? default : default, cancellation);
        using var writeScope = new CancellationScope(useFileContext ? destinationFile?.share.Context ?? default : default, cancellation);
        CancellationToken? requestToken = hasCombinedContext ? null : cancellation.Token;

        byte[] buffer = ArrayPool<byte>.Shared.Rent(bufferSize);
        long copied = 0;
        try
        {
            while (true)
            {
                Memory<byte> window = buffer.AsMemory(0, bufferSize);
                int count;
                if (sourceFile is not null && (standalone || hasCombinedContext))
                {
                    var read = await sourceFile.ReadCoreAsync(window, readScope.Context, requestToken, allowClosed: standalone)
                        .ConfigureAwait(false);
                    if (standalone && read.Count == 0 && !read.EndOfFile)
                        continue;
                    count = read.Count;
                }
                else
                    count = await source.ReadAsync(window, cancellation.Token).ConfigureAwait(false);
                if (count == 0)
                    return new SmbCopyResult(copied, null);
                if (destinationFile is not null && (standalone || hasCombinedContext))
                    await destinationFile.WriteCoreAsync(window[..count], writeScope.Context, requestToken,
                        allowClosed: standalone, retryEmptyWrite: standalone)
                        .ConfigureAwait(false);
                else
                    await destination.WriteAsync(window[..count], cancellation.Token).ConfigureAwait(false);
                copied += count;
            }
        }
        catch (OperationCanceledException error) when (error is not SmbContextException &&
            cancellation.Signal is not null && cancellation.Token.IsCancellationRequested)
        {
            throw cancellation.CreateException(error);
        }
        catch (Exception exception) when (SmbShare.IsOperationError(exception) &&
            !SmbShare.CausedBy<OperationCanceledException>(exception))
        {
            return new SmbCopyResult(copied, exception);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }
}
