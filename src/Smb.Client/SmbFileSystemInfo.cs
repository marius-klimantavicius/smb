namespace Smb.Client;

public sealed record SmbFileSystemInfo : ISmbFileSystemInfo
{
    public ulong BlockSize { get; init; }
    public ulong FragmentSize { get; init; }
    public ulong TotalBlockCount { get; init; }
    public ulong FreeBlockCount { get; init; }
    public ulong AvailableBlockCount { get; init; }

    public SmbFileSystemInfo(ulong blockSize, ulong fragmentSize, ulong totalBlockCount, ulong freeBlockCount, ulong availableBlockCount)
    {
        BlockSize = blockSize;
        FragmentSize = fragmentSize;
        TotalBlockCount = totalBlockCount;
        FreeBlockCount = freeBlockCount;
        AvailableBlockCount = availableBlockCount;
    }
}