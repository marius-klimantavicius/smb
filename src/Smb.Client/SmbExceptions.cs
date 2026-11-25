namespace Smb.Client;

public sealed class SmbTransportException(Exception cause)
    : IOException($"connection error: {cause.Message}", cause);

public sealed class SmbInternalException(string message) : IOException($"internal error: {message}");

public sealed class SmbInvalidResponseException(string message, Exception? cause = null)
    : IOException($"invalid response error: {message}", cause);

/// <summary>A remote SMB status and any error data returned with it.</summary>
public sealed class SmbResponseException(uint status, IReadOnlyList<ReadOnlyMemory<byte>>? errorData = null)
    : IOException($"response error: {SmbStatus.GetMessage(status)}")
{
    public uint Status { get; } = status;
    public IReadOnlyList<ReadOnlyMemory<byte>> ErrorData { get; } = errorData ?? [];
}

public sealed class SmbAlreadyExistsException(uint status) : IOException("file already exists")
{
    public uint Status { get; } = status;
}

public sealed class SmbContextException : OperationCanceledException
{
    public SmbContextException(OperationCanceledException cause)
        : base(cause.Message, cause, cause.CancellationToken)
    {
        IsTimeout = cause.InnerException is TimeoutException;
    }

    internal SmbContextException(OperationCanceledException cause, bool isTimeout)
        : base(isTimeout ? "context deadline exceeded" : "context canceled", cause, cause.CancellationToken)
    {
        IsTimeout = isTimeout;
    }

    public bool IsTimeout { get; }
}

public sealed class SmbPathException(string operation, string path, Exception cause)
    : IOException($"{operation} {path}: {cause.Message}", cause)
{
    public string Operation { get; } = operation;
    public string Path { get; } = path;

    /// <summary>Bytes from completed reads before a whole-file read failed. Empty when no such bytes are available.</summary>
    public ReadOnlyMemory<byte> PartialData { get; internal set; }
}

public sealed class SmbLinkException(string operation, string oldPath, string newPath, Exception cause)
    : IOException($"{operation} {oldPath} {newPath}: {cause.Message}", cause)
{
    public string Operation { get; } = operation;
    public string OldPath { get; } = oldPath;
    public string NewPath { get; } = newPath;
}
