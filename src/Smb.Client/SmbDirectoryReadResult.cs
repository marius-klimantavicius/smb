namespace Smb.Client;

/// <summary>The entries and error returned by a paged directory read.</summary>
/// <param name="Entries">The entries in server order, or <see langword="null"/> when the read failed.
/// A direct metadata read returns an empty list at end of directory.</param>
/// <param name="Error">The query error, an <see cref="EndOfStreamException"/> when a positive count finds no
/// remaining entries, or <see langword="null"/> on success.</param>
public readonly record struct SmbDirectoryReadResult<T>(IReadOnlyList<T>? Entries, Exception? Error);
