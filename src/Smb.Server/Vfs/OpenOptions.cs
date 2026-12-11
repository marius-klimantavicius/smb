namespace Smb.Server.Vfs;

public sealed record OpenOptions
{
    public string Path { get; init; }
    public uint Disposition { get; init; }
    public bool CreateDir { get; init; }
    public bool Append { get; init; }

    internal FileShare? ShareAccess { get; init; }
    internal uint DesiredAccess { get; init; }
    internal bool WriteDataRequested { get; init; }

    public OpenOptions(string path, uint disposition, bool createDir = false, bool append = false)
    {
        Path = path;
        Disposition = disposition;
        CreateDir = createDir;
        Append = append;
    }

    /// <summary>Creates options with an empty path and the supersede disposition.</summary>
    public OpenOptions() : this(string.Empty, CreateDisposition.Supersede) { }

    public OpenOptions(string path, CreateDisposition disposition, bool createDir = false, bool append = false)
        : this(path, (uint)disposition, createDir, append)
    {
    }
}