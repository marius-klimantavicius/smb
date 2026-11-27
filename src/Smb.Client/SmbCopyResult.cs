using System.Runtime.ExceptionServices;

namespace Smb.Client;

/// <summary>The byte count and I/O error from a file copy.</summary>
public readonly record struct SmbCopyResult
{
    /// <summary>Bytes reported by writes, including any prefix reported by a counted writer,
    /// or -1 when a server-side copy fails.</summary>
    public long BytesCopied { get; init; }

    /// <summary>The I/O error, including <see cref="SmbErrors.ShortWrite"/> for a short counted write,
    /// or <see langword="null"/> on success.</summary>
    public Exception? Error { get; init; }

    /// <summary>The byte count and I/O error from a file copy.</summary>
    /// <param name="BytesCopied">Bytes reported by writes, including any prefix reported by a counted writer,
    /// or -1 when a server-side copy fails.</param>
    /// <param name="Error">The I/O error, including <see cref="SmbErrors.ShortWrite"/> for a short counted write,
    /// or <see langword="null"/> on success.</param>
    public SmbCopyResult(long BytesCopied, Exception? Error)
    {
        this.BytesCopied = BytesCopied;
        this.Error = Error;
    }

    public void Deconstruct(out long BytesCopied, out Exception? Error)
    {
        BytesCopied = this.BytesCopied;
        Error = this.Error;
    }

    internal long GetBytesCopiedOrThrow()
    {
        if (ReferenceEquals(Error, SmbErrors.ShortWrite))
            throw new IOException(SmbErrors.ShortWrite.Message);
        if (Error is not null)
            ExceptionDispatchInfo.Throw(Error);
        return BytesCopied;
    }
}
