namespace Smb.Client;

/// <summary>The byte count and error from a write.</summary>
public readonly record struct SmbWriteResult
{
    /// <summary>The reported count. A standalone SMB file write reports -1 on failure,
    /// even if an earlier chunk was written.</summary>
    public int BytesWritten { get; init; }

    /// <summary>The write error, or <see langword="null"/> on success.</summary>
    public Exception? Error { get; init; }

    /// <summary>The byte count and error from a write.</summary>
    /// <param name="bytesWritten">The reported count. A standalone SMB file write reports -1 on failure,
    /// even if an earlier chunk was written.</param>
    /// <param name="error">The write error, or <see langword="null"/> on success.</param>
    public SmbWriteResult(int bytesWritten, Exception? error)
    {
        BytesWritten = bytesWritten;
        Error = error;
    }

    public void Deconstruct(out int bytesWritten, out Exception? error)
    {
        bytesWritten = BytesWritten;
        error = Error;
    }
}
