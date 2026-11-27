namespace Smb.Server.Vfs;

/// <summary>Reports the number of bytes transferred by a handle operation alongside its error.</summary>
public sealed class HandleIoException : IOException
{
    /// <summary>Bytes copied into the read buffer or accepted by the writer before the error.</summary>
    public int BytesTransferred { get; }

    public HandleIoException(int bytesTransferred, Exception cause)
        : base((cause ?? throw new ArgumentNullException(nameof(cause))).Message, cause)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(bytesTransferred);
        BytesTransferred = bytesTransferred;
    }
}
