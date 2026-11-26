namespace Smb.Client;

/// <summary>Recognizes errors returned by the standalone file and share APIs.</summary>
public static class SmbFileErrors
{
    private const string InvalidArgumentMessage = "invalid argument";

    /// <summary>Returns true for the go-smb2 equivalent of os.ErrInvalid, including path and link wrappers.</summary>
    public static bool IsInvalidArgument(Exception? error)
    {
        while (error is SmbPathException or SmbLinkException)
            error = error.InnerException;
        return error is InvalidRange or InvalidTarget or ClosedFile;
    }

    internal sealed class InvalidRange(string parameter, object? value = null)
        : ArgumentOutOfRangeException(parameter, value, InvalidArgumentMessage)
    {
        public override string Message => InvalidArgumentMessage;
    }

    internal sealed class InvalidTarget(string parameter) : ArgumentException(InvalidArgumentMessage, parameter)
    {
        public override string Message => InvalidArgumentMessage;
    }

    internal sealed class ClosedFile() : ObjectDisposedException(nameof(SmbFile), InvalidArgumentMessage)
    {
        public override string Message => InvalidArgumentMessage;
    }
}
