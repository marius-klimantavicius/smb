using System.Net.Sockets;

namespace Smb.Client;

/// <summary>Recognizes errors returned by the standalone file and share APIs.</summary>
public static class SmbFileErrors
{
    private const string InvalidArgumentMessage = "invalid argument";

    /// <summary>Recognizes an existing-file error as Go's os.IsExist does.</summary>
    public static bool IsExist(Exception? error) => UnderlyingFileError(error) is SmbAlreadyExistsException;

    /// <summary>Recognizes a missing file or directory as Go's os.IsNotExist does.</summary>
    public static bool IsNotExist(Exception? error) => UnderlyingFileError(error) is FileNotFoundException or DirectoryNotFoundException;

    /// <summary>Recognizes a filesystem permission error as Go's os.IsPermission does.</summary>
    public static bool IsPermission(Exception? error) => UnderlyingFileError(error) is UnauthorizedAccessException;

    /// <summary>Recognizes a timeout returned by a file or share operation, as Go's os.IsTimeout does.</summary>
    public static bool IsTimeout(Exception? error)
    {
        error = UnderlyingFileError(error);
        // Go's PathError forwards Timeout to its cause, including another PathError.
        while (error is SmbPathException path)
            error = path.InnerException;
        return error is SmbContextException { IsTimeout: true } or TimeoutException
            or SocketException { SocketErrorCode: SocketError.TimedOut or SocketError.WouldBlock };
    }

    /// <summary>Returns true for the go-smb2 equivalent of os.ErrInvalid, including path and link wrappers.</summary>
    public static bool IsInvalidArgument(Exception? error)
    {
        while (error is SmbPathException or SmbLinkException)
            error = error.InnerException;
        return error is InvalidRange or InvalidTarget or ClosedFile;
    }

    private static Exception? UnderlyingFileError(Exception? error) =>
        error is SmbPathException or SmbLinkException ? error.InnerException : error;

    internal sealed class InvalidRange
        : ArgumentOutOfRangeException
    {
        public override string Message => InvalidArgumentMessage;

        public InvalidRange(string parameter, object? value = null)
            : base(parameter, value, InvalidArgumentMessage) { }
    }

    internal sealed class InvalidTarget : ArgumentException
    {
        public override string Message => InvalidArgumentMessage;

        public InvalidTarget(string parameter) : base(InvalidArgumentMessage, parameter) { }
    }

    internal sealed class ClosedFile : ObjectDisposedException
    {
        public override string Message => InvalidArgumentMessage;

        public ClosedFile() : base(nameof(SmbFile), InvalidArgumentMessage) { }
    }
}
