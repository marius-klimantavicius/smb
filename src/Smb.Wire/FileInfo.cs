namespace Smb.Wire;

public struct FileInfo
{
    public string? Name { get; set; }
    public ulong EndOfFile { get; set; }
    public ulong AllocationSize { get; set; }
    public uint FileAttributes { get; set; }
    public ulong CreationTime { get; set; }
    public ulong LastAccessTime { get; set; }
    public ulong LastWriteTime { get; set; }
    public ulong ChangeTime { get; set; }
}