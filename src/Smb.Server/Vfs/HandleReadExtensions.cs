namespace Smb.Server.Vfs;

public static class HandleReadExtensions
{
    /// <summary>The shared EOF error for handles that report the end of a read through IReadResultHandle.</summary>
    public static EndOfStreamException EndOfFile { get; } = new EndOfStreamException("EOF");

    /// <summary>Reads once and returns the reported byte count alongside the file error, if any.</summary>
    /// <remarks>A plain IHandle can signal a successful short read. An IReadResultHandle
    /// can explicitly report EOF with data. Direct cancellation exceptions propagate.</remarks>
    public static (int BytesRead, Exception? Error) ReadWithError(this IHandle handle, long offset,
        Span<byte> buffer, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(handle);
        try
        {
            if (handle is IReadResultHandle reader)
            {
                var result = reader.ReadWithResult(offset, buffer, cancellationToken);
                return (result.BytesRead, result.IsEndOfFile ? EndOfFile : null);
            }
            return (handle.Read(offset, buffer, cancellationToken), null);
        }
        catch (Exception error) when (BackendErrors.TryGetIoResult(error, out var count, out var cause))
        {
            return (count, cause);
        }
    }
}
