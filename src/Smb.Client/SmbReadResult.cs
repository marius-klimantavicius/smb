namespace Smb.Client;

/// <summary>The byte count and error from a read.</summary>
public readonly record struct SmbReadResult
{
    /// <summary>The reported count. A standalone SMB file read reports -1 for a negative
    /// starting offset and can report zero after filling part of the buffer on failure.</summary>
    public int BytesRead { get; init; }

    /// <summary>The read error, <see cref="SmbErrors.EndOfFile"/> at end of file,
    /// or <see langword="null"/> on success.</summary>
    public Exception? Error { get; init; }

    /// <summary>The byte count and error from a read.</summary>
    /// <param name="BytesRead">The reported count. A standalone SMB file read reports -1 for a negative
    /// starting offset and can report zero after filling part of the buffer on failure.</param>
    /// <param name="Error">The read error, <see cref="SmbErrors.EndOfFile"/> at end of file,
    /// or <see langword="null"/> on success.</param>
    public SmbReadResult(int BytesRead, Exception? Error)
    {
        this.BytesRead = BytesRead;
        this.Error = Error;
    }

    public void Deconstruct(out int BytesRead, out Exception? Error)
    {
        BytesRead = this.BytesRead;
        Error = this.Error;
    }
}
