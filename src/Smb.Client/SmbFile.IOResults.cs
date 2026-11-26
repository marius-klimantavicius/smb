using System.Text;

namespace Smb.Client;

public sealed partial class SmbFile
{
    /// <summary>Reads at the current position and returns the byte count and error.</summary>
    /// <remarks>The position advances by the reported count, including -1 for a negative starting position.
    /// Per-call cancellation and disposal throw exceptions.</remarks>
    public async ValueTask<SmbReadResult> ReadWithResultAsync(Memory<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(share.Context, cancellationToken);
        try
        {
            (int count, bool endOfFile) = await ReadCoreAsync(buffer, scope.Context, cancellationToken, allowClosed: true)
                .ConfigureAwait(false);
            return ReadResult(count, endOfFile);
        }
        catch (SmbPathException error) when (IsResultError(error, cancellationToken))
        {
            return new(error.InnerException is ArgumentOutOfRangeException { ParamName: "offset" } ? -1 : 0, error);
        }
    }

    /// <summary>Reads at the specified offset and returns the byte count and error without moving the file position.</summary>
    /// <remarks>A negative offset is reported as an <see cref="ArgumentOutOfRangeException"/> in the result.
    /// Per-call cancellation and disposal throw exceptions.</remarks>
    public async ValueTask<SmbReadResult> ReadAtWithResultAsync(Memory<byte> buffer, long offset,
        CancellationToken cancellationToken = default)
    {
        CheckCancellation("read", cancellationToken);
        using var scope = new CancellationScope(share.Context, cancellationToken);
        try
        {
            (int count, bool endOfFile) = await ReadAtCoreAsync(offset, buffer.Length, buffer, null, scope.Context,
                allowClosed: true).ConfigureAwait(false);
            return ReadResult(count, endOfFile);
        }
        catch (ArgumentOutOfRangeException error) when (error.ParamName == nameof(offset))
        {
            return new(-1, error);
        }
        catch (SmbPathException error) when (IsResultError(error, cancellationToken))
        {
            return new(0, error);
        }
    }

    /// <summary>Writes at the current position and returns the byte count and error.</summary>
    /// <remarks>The position advances by the reported count, including -1 on I/O failure.
    /// Per-call cancellation and disposal throw exceptions.</remarks>
    public async ValueTask<SmbWriteResult> WriteWithResultAsync(ReadOnlyMemory<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(share.Context, cancellationToken);
        try
        {
            return new(await WriteCoreAsync(buffer, scope.Context, cancellationToken, allowClosed: true, retryEmptyWrite: true)
                .ConfigureAwait(false), null);
        }
        catch (SmbPathException error) when (IsResultError(error, cancellationToken))
        {
            return new(-1, error);
        }
    }

    /// <summary>Writes at the specified offset and returns the byte count and error without moving the file position.</summary>
    /// <remarks>Per-call cancellation and disposal throw exceptions.</remarks>
    public async ValueTask<SmbWriteResult> WriteAtWithResultAsync(ReadOnlyMemory<byte> buffer, long offset,
        CancellationToken cancellationToken = default)
    {
        CheckCancellation("write", cancellationToken);
        using var scope = new CancellationScope(share.Context, cancellationToken);
        try
        {
            return new(await WriteAtCoreAsync(buffer, offset, scope.Context, allowClosed: true, retryEmptyWrite: true)
                .ConfigureAwait(false), null);
        }
        catch (SmbPathException error) when (IsResultError(error, cancellationToken))
        {
            return new(-1, error);
        }
    }

    /// <summary>Writes a UTF-8 string at the current position and returns the byte count and error.</summary>
    /// <remarks>Per-call cancellation and disposal throw exceptions.</remarks>
    public ValueTask<SmbWriteResult> WriteStringWithResultAsync(string value,
        CancellationToken cancellationToken = default) =>
        WriteWithResultAsync(Encoding.UTF8.GetBytes(value), cancellationToken);

    private static SmbReadResult ReadResult(int count, bool endOfFile) =>
        new(count, endOfFile ? new EndOfStreamException() : null);

    private static bool IsResultError(SmbPathException error, CancellationToken requestToken) =>
        !requestToken.IsCancellationRequested || !SmbShare.CausedBy<OperationCanceledException>(error);
}
