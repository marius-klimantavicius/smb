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

public sealed class SmbTransportException
    : IOException
{
    /// <summary>The current transport error. InnerException retains the constructor argument.</summary>
    public Exception? Cause { get; set; }
    public override string Message => $"connection error: {Cause?.Message ?? "<nil>"}";

    public SmbTransportException(Exception? cause = null)
        : base(null, cause)
    {
        Cause = cause;
    }

    public SmbTransportException() : this(null) { }
}

public sealed class SmbInternalException : IOException
{
    /// <summary>The unprefixed error text.</summary>
    public string RawMessage { get; set; }
    public override string Message => $"internal error: {RawMessage}";

    public SmbInternalException(string message)
    {
        RawMessage = message;
    }

    public SmbInternalException() : this(string.Empty) { }
}

public sealed class SmbInvalidResponseException
    : IOException
{
    /// <summary>The unprefixed error text.</summary>
    public string RawMessage { get; set; }
    public override string Message => $"invalid response error: {RawMessage}";

    public SmbInvalidResponseException(string message, Exception? cause = null)
        : base(null, cause)
    {
        RawMessage = message;
    }

    public SmbInvalidResponseException() : this(string.Empty) { }
}

/// <summary>A remote SMB status and any error data returned with it.</summary>
public sealed class SmbResponseException
    : IOException
{
    /// <summary>The raw NTSTATUS code.</summary>
    public uint Status { get; set; }
    public IReadOnlyList<ReadOnlyMemory<byte>> ErrorData { get; }
    public override string Message => $"response error: {SmbStatus.GetMessage(Status)}";

    internal bool IsLocalTreeDisposal { get; init; }

    public SmbResponseException(uint status, IReadOnlyList<ReadOnlyMemory<byte>>? errorData = null)
    {
        Status = status;
        ErrorData = errorData ?? [];
    }

    public SmbResponseException() : this(0) { }
}

public sealed class SmbAlreadyExistsException : IOException
{
    public uint Status { get; }

    public SmbAlreadyExistsException(uint status) : base("file already exists")
    {
        Status = status;
    }
}

public sealed class SmbContextException : OperationCanceledException
{
    /// <summary>The context.Canceled cause reported when an SMB context is canceled.</summary>
    public static OperationCanceledException Canceled { get; } = new OperationCanceledException("context canceled");

    /// <summary>The context.DeadlineExceeded cause reported when an SMB deadline expires.</summary>
    public static TimeoutException DeadlineExceeded { get; } = new TimeoutException("context deadline exceeded");

    /// <summary>The current context error. The original cancellation token and inner exception are retained.</summary>
    public Exception? Cause { get; set; }

    public bool IsTimeout => ReferenceEquals(Cause, DeadlineExceeded) ||
        (ReferenceEquals(Cause, InnerException) && InnerException is OperationCanceledException { InnerException: TimeoutException });

    public override string Message => Cause?.Message ??
        throw new InvalidOperationException("The SMB context error has no cause.");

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
}

public sealed class SmbPathException
    : IOException
{
    public string Operation { get; }
    public string Path { get; }
    public override string Message => $"{Operation} {Path}: {InnerException!.Message}";

    /// <summary>Reports whether the path operation timed out.</summary>
    public bool IsTimeout => SmbFileErrors.IsTimeout(this);

    /// <summary>Bytes from completed reads before a whole-file read failed. Empty when no such bytes are available.</summary>
    public ReadOnlyMemory<byte> PartialData { get; internal set; }

    public SmbPathException(string operation, string path, Exception cause)
        : base(null, cause ?? throw new ArgumentNullException(nameof(cause)))
    {
        Operation = operation;
        Path = path;
    }
}

public sealed class SmbLinkException
    : IOException
{
    public string Operation { get; }
    public string OldPath { get; }
    public string NewPath { get; }
    public override string Message => $"{Operation} {OldPath} {NewPath}: {InnerException!.Message}";

    public SmbLinkException(string operation, string oldPath, string newPath, Exception cause)
        : base(null, cause ?? throw new ArgumentNullException(nameof(cause)))
    {
        Operation = operation;
        OldPath = oldPath;
        NewPath = newPath;
    }
}
