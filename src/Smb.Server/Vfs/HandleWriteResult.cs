namespace Smb.Server.Vfs;

/// <summary>The count reported by a single positional write and its error, if any.</summary>
public readonly record struct HandleWriteResult
{
    public int BytesWritten { get; init; }
    public Exception? Error { get; init; }

    public HandleWriteResult(int BytesWritten, Exception? Error)
    {
        this.BytesWritten = BytesWritten;
        this.Error = Error;
    }

    public void Deconstruct(out int BytesWritten, out Exception? Error)
    {
        BytesWritten = this.BytesWritten;
        Error = this.Error;
    }
}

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
            return new HandleWriteResult(handle.Write(offset, buffer, cancellationToken), null);
        }
        catch (Exception error) when (BackendErrors.TryGetIoResult(error, out var count, out var cause))
        {
            return new HandleWriteResult(count, cause);
        }
    }
}
