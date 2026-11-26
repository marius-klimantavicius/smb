namespace Smb.Server.Vfs;

/// <summary>The count reported by a single positional write and its error, if any.</summary>
public readonly record struct HandleWriteResult(int BytesWritten, Exception? Error);

public static class HandleWriteExtensions
{
    /// <summary>Writes once and returns the backend's byte count alongside any file error.</summary>
    /// <remarks>Ordinary file errors carry a zero count. A backend can supply a count and cause
    /// together through <see cref="HandleIoException"/>. Direct cancellation exceptions propagate.</remarks>
    public static HandleWriteResult WriteWithResult(this IHandle handle, long offset, ReadOnlySpan<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(handle);
        try
        {
            return new(handle.Write(offset, buffer, cancellationToken), null);
        }
        catch (HandleIoException error)
        {
            return new(error.BytesTransferred, error.InnerException);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException
            or ObjectDisposedException or ArgumentOutOfRangeException)
        {
            return new(0, error);
        }
    }
}
