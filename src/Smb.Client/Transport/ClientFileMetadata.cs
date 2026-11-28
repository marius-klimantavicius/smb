namespace Smb.Client;

internal readonly record struct ClientFileMetadata
{
    public ClientFiletime CreationTime { get; init; }
    public ClientFiletime LastAccessTime { get; init; }
    public ClientFiletime LastWriteTime { get; init; }
    public ClientFiletime ChangeTime { get; init; }
    public long AllocationSize { get; init; }
    public long EndOfFile { get; init; }
    public uint FileAttributes { get; init; }

    public ClientFileMetadata(ClientFiletime creationTime, ClientFiletime lastAccessTime, ClientFiletime lastWriteTime, ClientFiletime changeTime, long allocationSize, long endOfFile, uint fileAttributes)
    {
        CreationTime = creationTime;
        LastAccessTime = lastAccessTime;
        LastWriteTime = lastWriteTime;
        ChangeTime = changeTime;
        AllocationSize = allocationSize;
        EndOfFile = endOfFile;
        FileAttributes = fileAttributes;
    }

    internal SmbFileStat Stat(string name, SmbFileStat.TimestampZone? zone = null) =>
        new ClientFileBasicInformation(CreationTime, LastAccessTime, LastWriteTime, ChangeTime, FileAttributes).Stat(name, EndOfFile, AllocationSize, zone);
}