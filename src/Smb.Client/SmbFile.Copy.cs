using System.Buffers;
using static Smb.Wire.WireConstants;

namespace Smb.Client;

public sealed partial class SmbFile
{
    /// <summary>Copies data from a stream. SMB files on the same share use server-side copy when supported.</summary>
    public async Task<long> ReadFromAsync(Stream source, CancellationToken cancellationToken = default) =>
        (await ReadFromWithResultAsync(source, cancellationToken).ConfigureAwait(false)).GetBytesCopiedOrThrow();

    /// <summary>Copies data from a stream and reports the count with any I/O error.</summary>
    /// <remarks>Same-share SMB files use server-side copy when supported.
    /// Cancellation of an SMB file's opening share context is reported in the result.
    /// Argument validation and per-call cancellation throw exceptions.</remarks>
    public async Task<SmbCopyResult> ReadFromWithResultAsync(Stream source, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        return await CopyAsync(source, this, MaxWriteSize, standalone: true, cancellationToken, sourceIsArgument: true)
            .ConfigureAwait(false);
    }

    /// <summary>Copies from a reader that can return bytes and an error in the same call.</summary>
    /// <remarks>The reader may use the buffer only during the call. It must report a count between zero and
    /// the buffer length, or -1 with an error to report no bytes. A zero count with no error retries.
    /// Returning <see cref="SmbErrors.EndOfFile"/> ends the copy successfully after any reported bytes are written.
    /// Other reader errors are returned to the caller.
    /// A write error takes precedence over a read error from the same iteration. Per-call cancellation throws.</remarks>
    public async Task<SmbCopyResult> ReadFromCountedAsync(
        Func<Memory<byte>, CancellationToken, ValueTask<SmbReadResult>> read,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(read);
        return await CopyBufferedAsync(null, this, MaxWriteSize, cancellationToken, standalone: true,
            readWithResult: read).ConfigureAwait(false);
    }

    /// <summary>Copies data to a stream. SMB files on the same share use server-side copy when supported.</summary>
    public async Task<long> WriteToAsync(Stream destination, CancellationToken cancellationToken = default) =>
        (await WriteToWithResultAsync(destination, cancellationToken).ConfigureAwait(false)).GetBytesCopiedOrThrow();

    /// <summary>Copies data to a stream and reports the count with any I/O error.</summary>
    /// <remarks>Same-share SMB files use server-side copy when supported.
    /// Cancellation of an SMB file's opening share context is reported in the result.
    /// Argument validation and per-call cancellation throw exceptions.</remarks>
    public async Task<SmbCopyResult> WriteToWithResultAsync(Stream destination, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(destination);
        return await CopyAsync(this, destination, MaxReadSize, standalone: true, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Copies to a writer that can report bytes accepted and an error in the same call.</summary>
    /// <remarks>The writer may use the buffer only during the call. It must report a count between zero and the
    /// buffer length, or -1 with an error to report no bytes. The copy includes accepted bytes when the writer
    /// reports an error. A short write with no error ends the copy with <see cref="SmbErrors.ShortWrite"/>.
    /// Per-call cancellation throws.</remarks>
    public async Task<SmbCopyResult> WriteToCountedAsync(
        Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask<SmbWriteResult>> write,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(write);
        return await CopyBufferedAsync(this, null, MaxReadSize, cancellationToken, standalone: true,
            writeWithResult: write).ConfigureAwait(false);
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
        bool standalone, CancellationToken cancellationToken, bool sourceIsArgument = false)
    {
        SmbFile? sourceFile = source as SmbFile;
        SmbFile? destinationFile = destination as SmbFile;
        // Standalone buffered copies apply the share context separately to each handle's I/O.
        OperationCancellation sourceContext = standalone ? default : sourceFile?.share.Context ?? default;
        OperationCancellation destinationContext = standalone ? default : destinationFile?.share.Context ?? default;
        using var sourceScope = new CancellationScope(sourceContext, cancellationToken);
        using var streamScope = new CancellationScope(destinationContext == sourceContext ? default : destinationContext,
            sourceScope.Context);

        // The Go adapter embeds *File. Its promoted copy methods use the handle as the receiver,
        // and a *File assertion on the other operand excludes the adapter.
        SmbFile? argumentFile = sourceIsArgument ? sourceFile : destinationFile;
        if (sourceFile is not null && destinationFile is not null &&
            argumentFile is { OpenedThroughDirectoryAdapter: false } &&
            ReferenceEquals(sourceFile.share, destinationFile.share))
        {
            using var serverScope = new CancellationScope(standalone ? sourceFile.share.Context : default, streamScope.Context);
            SmbCopyResult? copied = await sourceFile.CopyOnServerAsync(destinationFile, serverScope.Context, standalone,
                cancellationToken)
                .ConfigureAwait(false);
            if (copied.HasValue)
                return copied.Value;
            if (standalone)
                bufferSize = Math.Min(sourceFile.MaxReadSize, destinationFile.MaxWriteSize);
        }
        OperationCancellation streamContext = streamScope.Context.Signal is null ? cancellationToken : streamScope.Context;
        return await CopyBufferedAsync(source, destination, bufferSize, streamContext, standalone).ConfigureAwait(false);
    }

    private async Task<SmbCopyResult?> CopyOnServerAsync(SmbFile destination, OperationCancellation cancellation,
        bool standalone, CancellationToken requestToken)
    {
        // Standalone copies serialize the source and take a snapshot of the destination position.
        // Stream copies hold both handles for the full operation.
        bool lockDestination = !standalone && !ReferenceEquals(this, destination);
        SmbFile first = lockDestination && destination.lockOrder < lockOrder ? destination : this;
        SmbFile second = ReferenceEquals(first, this) ? destination : this;
        OperationCancellation lockCancellation = standalone ? requestToken : cancellation;
        try
        {
            await first.sequential.WaitAsync(lockCancellation.Token).ConfigureAwait(false);
            try
            {
                if (lockDestination)
                    await second.sequential.WaitAsync(lockCancellation.Token).ConfigureAwait(false);
                try
                {
                    long? copied = await CopyOnServerCoreAsync(destination, cancellation, allowClosed: standalone)
                        .ConfigureAwait(false);
                    return copied is long count ? new SmbCopyResult(count, null) : null;
                }
                finally
                {
                    if (lockDestination)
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
                    ? lockCancellation.CreateException((OperationCanceledException)exception)
                    : exception);
            if ((!standalone || requestToken.IsCancellationRequested) && SmbShare.CausedBy<OperationCanceledException>(error))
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

        long sourceOffset = FilePosition;
        long remaining = await GetLengthAsync(token, allowClosed).ConfigureAwait(false);
        FilePosition = remaining;
        // Go reads the target position after seeking the source to EOF, including when they alias.
        long targetOffset = destination.FilePosition;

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

    private static async Task<SmbCopyResult> CopyBufferedAsync(Stream? source, Stream? destination, int bufferSize,
        OperationCancellation cancellation, bool standalone,
        Func<Memory<byte>, CancellationToken, ValueTask<SmbReadResult>>? readWithResult = null,
        Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask<SmbWriteResult>>? writeWithResult = null)
    {
        if (bufferSize == 0)
            throw new SmbInternalException("the server does not support transferring file data");

        SmbFile? sourceFile = source as SmbFile;
        SmbFile? destinationFile = destination as SmbFile;
        // Stream copies with a deadline already carry both handles' contexts.
        bool combinedDeadline = !standalone && cancellation.Signal is not null;
        using var readScope = new CancellationScope(combinedDeadline ? default : sourceFile?.share.Context ?? default, cancellation);
        using var writeScope = new CancellationScope(combinedDeadline ? default : destinationFile?.share.Context ?? default, cancellation);
        CancellationToken? requestToken = combinedDeadline ? null : cancellation.Token;

        byte[] buffer = ArrayPool<byte>.Shared.Rent(bufferSize);
        long copied = 0;
        try
        {
            while (true)
            {
                Memory<byte> window = buffer.AsMemory(0, bufferSize);
                int count;
                Exception? readError = null;
                if (sourceFile is not null)
                {
                    var read = await sourceFile.ReadCoreAsync(window, readScope.Context, requestToken, allowClosed: standalone)
                        .ConfigureAwait(false);
                    count = read.Count;
                    if (count == 0)
                    {
                        if (read.EndOfFile)
                            return new SmbCopyResult(copied, null);
                        continue;
                    }
                }
                else if (readWithResult is not null)
                {
                    cancellation.Token.ThrowIfCancellationRequested();
                    SmbReadResult read = await readWithResult(window, cancellation.Token).ConfigureAwait(false);
                    cancellation.Token.ThrowIfCancellationRequested();
                    count = GetCallbackCount(read.BytesRead, window.Length, read.Error);
                    readError = read.Error;
                }
                else
                {
                    count = await source!.ReadAsync(window, cancellation.Token).ConfigureAwait(false);
                    if (count == 0)
                        return new SmbCopyResult(copied, null);
                }

                if (count == 0)
                {
                    if (readError is null)
                        continue;
                }
                else if (destinationFile is not null)
                {
                    await destinationFile.WriteCoreAsync(window[..count], writeScope.Context, requestToken,
                        allowClosed: standalone, retryEmptyWrite: standalone)
                        .ConfigureAwait(false);
                    copied += count;
                }
                else if (writeWithResult is not null)
                {
                    cancellation.Token.ThrowIfCancellationRequested();
                    SmbWriteResult write = await writeWithResult(window[..count], cancellation.Token).ConfigureAwait(false);
                    cancellation.Token.ThrowIfCancellationRequested();
                    int accepted = GetCallbackCount(write.BytesWritten, count, write.Error);
                    copied += accepted;
                    if (write.Error is not null)
                        return new SmbCopyResult(copied, write.Error);
                    if (accepted != count)
                        return new SmbCopyResult(copied, SmbErrors.ShortWrite);
                }
                else
                {
                    await destination!.WriteAsync(window[..count], cancellation.Token).ConfigureAwait(false);
                    copied += count;
                }

                if (readError is not null)
                    return new SmbCopyResult(copied, ReferenceEquals(readError, SmbErrors.EndOfFile) ? null : readError);
            }
        }
        catch (OperationCanceledException error) when (error is not SmbContextException &&
            cancellation.Signal is not null && cancellation.Token.IsCancellationRequested)
        {
            throw cancellation.CreateException(error);
        }
        catch (Exception exception) when (SmbShare.IsOperationError(exception) &&
            (!SmbShare.CausedBy<OperationCanceledException>(exception) ||
                (standalone && !cancellation.Token.IsCancellationRequested)))
        {
            return new SmbCopyResult(copied, exception);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static int GetCallbackCount(int count, int bufferLength, Exception? error)
    {
        if (count == -1 && error is not null)
            return 0;
        if (count < 0 || count > bufferLength)
            throw new ArgumentOutOfRangeException(nameof(count), count,
                "The callback must report a byte count within the supplied buffer.");
        return count;
    }
}
