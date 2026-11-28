namespace Smb.Server.Vfs;

/// <summary>The byte count and whether end of file was observed during the same read.</summary>
public readonly record struct HandleReadResult
{
    public int BytesRead { get; init; }
    public bool IsEndOfFile { get; init; }

    public HandleReadResult(int bytesRead, bool isEndOfFile)
    {
        BytesRead = bytesRead;
        IsEndOfFile = isEndOfFile;
    }
}