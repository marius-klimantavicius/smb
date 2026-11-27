namespace Smb.Client;

/// <summary>The entries and error returned by a paged directory read.</summary>
public readonly record struct SmbDirectoryReadResult<T>
{
    /// <summary>The entries in server order, or <see langword="null"/> when the read failed.
    /// A direct metadata read returns an empty list at end of directory.</summary>
    public IReadOnlyList<T>? Entries { get; init; }

    /// <summary>The query error, <see cref="SmbErrors.EndOfFile"/> when a positive count finds no
    /// remaining entries, or <see langword="null"/> on success.</summary>
    public Exception? Error { get; init; }

    /// <summary>The entries and error returned by a paged directory read.</summary>
    /// <param name="entries">The entries in server order, or <see langword="null"/> when the read failed.
    /// A direct metadata read returns an empty list at end of directory.</param>
    /// <param name="error">The query error, <see cref="SmbErrors.EndOfFile"/> when a positive count finds no
    /// remaining entries, or <see langword="null"/> on success.</param>
    public SmbDirectoryReadResult(IReadOnlyList<T>? entries, Exception? error)
    {
        Entries = entries;
        Error = error;
    }
}
