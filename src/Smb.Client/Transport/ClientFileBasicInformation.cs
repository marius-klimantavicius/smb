namespace Smb.Client;

internal readonly record struct ClientFileBasicInformation
{
    public ClientFiletime CreationTime { get; init; }
    public ClientFiletime LastAccessTime { get; init; }
    public ClientFiletime LastWriteTime { get; init; }
    public ClientFiletime ChangeTime { get; init; }
    public uint FileAttributes { get; init; }

    public ClientFileBasicInformation(ClientFiletime creationTime, ClientFiletime lastAccessTime, ClientFiletime lastWriteTime, ClientFiletime changeTime, uint fileAttributes)
    {
        CreationTime = creationTime;
        LastAccessTime = lastAccessTime;
        LastWriteTime = lastWriteTime;
        ChangeTime = changeTime;
        FileAttributes = fileAttributes;
    }

    internal SmbFileStat Stat(string name, long size, long allocation, SmbFileStat.TimestampZone? zone = null) => new SmbFileStat(name, size, allocation, (FileAttributes)FileAttributes, CreationTime.Nanoseconds, LastAccessTime.Nanoseconds, LastWriteTime.Nanoseconds, ChangeTime.Nanoseconds, zone ?? SmbFileStat.TimestampZone.Capture());
}