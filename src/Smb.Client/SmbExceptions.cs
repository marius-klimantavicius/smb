namespace Smb.Client;

/// <summary>Shared errors for comparison with SMB operation results.</summary>
public static class SmbErrors
{
    /// <summary>The EOF error returned by SMB file and directory result methods.</summary>
    /// <remarks>Use reference equality to compare a returned error with this instance.</remarks>
    public static EndOfStreamException EndOfFile { get; } = new EndOfStreamException("EOF");

    /// <summary>The transport cause when a frame header or payload ends after a partial read.</summary>
    public static EndOfStreamException UnexpectedEndOfFile { get; } = new EndOfStreamException("unexpected EOF");

    /// <summary>The error returned when a counted writer accepts fewer bytes than requested and reports no error.</summary>
    /// <remarks>Use reference equality to compare a returned error with this instance.</remarks>
    public static IOException ShortWrite { get; } = new IOException("short write");

    /// <summary>The syntax error returned when matching encounters a malformed shell pattern.</summary>
    /// <remarks>Use reference equality to compare a returned error with this instance.</remarks>
    public static SmbBadPatternException BadPattern { get; } = new SmbBadPatternException();
}

public sealed class SmbTransportException(Exception? cause = null)
    : IOException(null, cause)
{
    public SmbTransportException() : this(null) { }

    /// <summary>The current transport error. InnerException retains the constructor argument.</summary>
    public Exception? Cause { get; set; } = cause;
    public override string Message => $"connection error: {Cause?.Message ?? "<nil>"}";
}

public sealed class SmbInternalException(string message) : IOException
{
    public SmbInternalException() : this(string.Empty) { }

    /// <summary>The unprefixed error text.</summary>
    public string RawMessage { get; set; } = message;
    public override string Message => $"internal error: {RawMessage}";
}

public sealed class SmbInvalidResponseException(string message, Exception? cause = null)
    : IOException(null, cause)
{
    public SmbInvalidResponseException() : this(string.Empty) { }

    /// <summary>The unprefixed error text.</summary>
    public string RawMessage { get; set; } = message;
    public override string Message => $"invalid response error: {RawMessage}";
}

/// <summary>A remote SMB status and any error data returned with it.</summary>
public sealed class SmbResponseException(uint status, IReadOnlyList<ReadOnlyMemory<byte>>? errorData = null)
    : IOException
{
    public SmbResponseException() : this(0) { }

    /// <summary>The raw NTSTATUS code.</summary>
    public uint Status { get; set; } = status;
    public IReadOnlyList<ReadOnlyMemory<byte>> ErrorData { get; } = errorData ?? [];
    public override string Message => $"response error: {SmbStatus.GetMessage(Status)}";

    internal bool IsLocalTreeDisposal { get; init; }
}

public sealed class SmbAlreadyExistsException(uint status) : IOException("file already exists")
{
    public uint Status { get; } = status;
}

public sealed class SmbContextException : OperationCanceledException
{
    /// <summary>The context.Canceled cause reported when an SMB context is canceled.</summary>
    public static OperationCanceledException Canceled { get; } = new OperationCanceledException("context canceled");

    /// <summary>The context.DeadlineExceeded cause reported when an SMB deadline expires.</summary>
    public static TimeoutException DeadlineExceeded { get; } = new TimeoutException("context deadline exceeded");

    public SmbContextException() { }

    public SmbContextException(OperationCanceledException cause)
        : base(null, cause, cause.CancellationToken)
    {
        Cause = cause;
    }

    internal SmbContextException(OperationCanceledException cause, bool isTimeout)
        : base(null, cause, cause.CancellationToken)
    {
        Cause = isTimeout ? DeadlineExceeded : Canceled;
    }

    /// <summary>The current context error. The original cancellation token and inner exception are retained.</summary>
    public Exception? Cause { get; set; }

    public bool IsTimeout => ReferenceEquals(Cause, DeadlineExceeded) ||
        (ReferenceEquals(Cause, InnerException) && InnerException is OperationCanceledException { InnerException: TimeoutException });

    public override string Message => Cause?.Message ??
        throw new InvalidOperationException("The SMB context error has no cause.");
}

public sealed class SmbPathException(string operation, string path, Exception cause)
    : IOException(null, cause ?? throw new ArgumentNullException(nameof(cause)))
{
    public string Operation { get; } = operation;
    public string Path { get; } = path;
    public override string Message => $"{Operation} {Path}: {InnerException!.Message}";

    /// <summary>Reports whether the path operation timed out.</summary>
    public bool IsTimeout => SmbFileErrors.IsTimeout(this);

    /// <summary>Bytes from completed reads before a whole-file read failed. Empty when no such bytes are available.</summary>
    public ReadOnlyMemory<byte> PartialData { get; internal set; }
}

public sealed class SmbLinkException(string operation, string oldPath, string newPath, Exception cause)
    : IOException(null, cause ?? throw new ArgumentNullException(nameof(cause)))
{
    public string Operation { get; } = operation;
    public string OldPath { get; } = oldPath;
    public string NewPath { get; } = newPath;
    public override string Message => $"{Operation} {OldPath} {NewPath}: {InnerException!.Message}";
}
