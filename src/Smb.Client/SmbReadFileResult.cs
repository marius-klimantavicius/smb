using System.Runtime.ExceptionServices;

namespace Smb.Client;

/// <summary>The contents and path error from a whole-file read.</summary>
public readonly record struct SmbReadFileResult
{
    /// <summary>A caller-owned array containing the bytes from completed read windows.
    /// This is <see langword="null"/> when opening failed and can be empty after a successful open.</summary>
    public byte[]? Data { get; init; }

    /// <summary>The open or read error, or <see langword="null"/> on success.</summary>
    public SmbPathException? Error { get; init; }

    /// <summary>The contents and path error from a whole-file read.</summary>
    /// <param name="Data">A caller-owned array containing the bytes from completed read windows.
    /// This is <see langword="null"/> when opening failed and can be empty after a successful open.</param>
    /// <param name="Error">The open or read error, or <see langword="null"/> on success.</param>
    public SmbReadFileResult(byte[]? Data, SmbPathException? Error)
    {
        this.Data = Data;
        this.Error = Error;
    }

    public void Deconstruct(out byte[]? Data, out SmbPathException? Error)
    {
        Data = this.Data;
        Error = this.Error;
    }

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
