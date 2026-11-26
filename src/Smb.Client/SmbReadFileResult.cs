using System.Runtime.ExceptionServices;

namespace Smb.Client;

/// <summary>The contents and path error from a whole-file read.</summary>
/// <param name="Data">A caller-owned array containing the bytes from completed read windows.
/// This is <see langword="null"/> when opening failed and can be empty after a successful open.</param>
/// <param name="Error">The open or read error, or <see langword="null"/> on success.</param>
public readonly record struct SmbReadFileResult(byte[]? Data, SmbPathException? Error)
{
    internal byte[] GetDataOrThrow()
    {
        if (Error is not null)
        {
            if (Data is { Length: > 0 })
                Error.PartialData = Data;
            ExceptionDispatchInfo.Throw(Error);
        }
        return Data!;
    }
}
