namespace Smb.Server.Vfs;

/// <summary>The count reported by a single positional write and its error, if any.</summary>
public readonly record struct HandleWriteResult
{
    public int BytesWritten { get; init; }
    public Exception? Error { get; init; }

    public HandleWriteResult(int bytesWritten, Exception? error)
    {
        BytesWritten = bytesWritten;
        Error = error;
    }
}