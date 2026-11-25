namespace Smb.Client;

/// <summary>The byte count and error from a standalone file read.</summary>
/// <param name="BytesRead">The reported count, or -1 for a negative starting offset.
/// A failed read can report zero after filling part of the buffer.</param>
/// <param name="Error">The read error, an <see cref="EndOfStreamException"/> for SMB end of file
/// before any bytes were read, or <see langword="null"/> on success.</param>
public readonly record struct SmbReadResult(int BytesRead, Exception? Error);
