namespace Smb.Client;

/// <summary>The byte count and error from a standalone file write.</summary>
/// <param name="BytesWritten">The reported count, or -1 on failure, even if an earlier chunk was written.</param>
/// <param name="Error">The write error, or <see langword="null"/> on success.</param>
public readonly record struct SmbWriteResult(int BytesWritten, Exception? Error);
