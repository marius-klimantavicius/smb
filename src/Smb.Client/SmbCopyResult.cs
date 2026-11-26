using System.Runtime.ExceptionServices;

namespace Smb.Client;

/// <summary>The byte count and I/O error from a file copy.</summary>
/// <param name="BytesCopied">Bytes reported by writes, including any prefix reported by a counted writer,
/// or -1 when a server-side copy fails.</param>
/// <param name="Error">The I/O error, including <see cref="SmbErrors.ShortWrite"/> for a short counted write,
/// or <see langword="null"/> on success.</param>
public readonly record struct SmbCopyResult(long BytesCopied, Exception? Error)
{
    internal long GetBytesCopiedOrThrow()
    {
        if (ReferenceEquals(Error, SmbErrors.ShortWrite))
            throw new IOException(SmbErrors.ShortWrite.Message);
        if (Error is not null)
            ExceptionDispatchInfo.Throw(Error);
        return BytesCopied;
    }
}
