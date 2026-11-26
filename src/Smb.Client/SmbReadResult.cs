namespace Smb.Client;

/// <summary>The byte count and error from a read.</summary>
/// <param name="BytesRead">The reported count. A standalone SMB file read reports -1 for a negative
/// starting offset and can report zero after filling part of the buffer on failure.</param>
/// <param name="Error">The read error, an <see cref="EndOfStreamException"/> at end of file,
/// or <see langword="null"/> on success.</param>
public readonly record struct SmbReadResult(int BytesRead, Exception? Error);
