namespace Smb.Server.Vfs;

/// <summary>Reports an operation that required an open local filesystem handle after it was closed.</summary>
public sealed class LocalHandleClosedException : ObjectDisposedException
{
    internal LocalHandleClosedException(string objectName, string operation, string path, int? nativeErrorCode)
        : base(objectName)
    {
        Operation = operation;
        Path = path;
        NativeErrorCode = nativeErrorCode;
    }

    /// <summary>The filesystem operation, such as <c>read</c>, <c>truncate</c>, or Windows <c>GetFileType</c> for stat.</summary>
    public string Operation { get; }

    /// <summary>The absolute local path from the opening request, retained across rename and close.</summary>
    public string Path { get; }

    /// <summary>Win32 error 6 for the Windows stat case, or null when the reason is disposal alone.</summary>
    public int? NativeErrorCode { get; }
}
