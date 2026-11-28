namespace Smb.Client;

internal readonly record struct ClientFileStandardInformation
{
    public long AllocationSize { get; init; }
    public long EndOfFile { get; init; }
    public uint NumberOfLinks { get; init; }
    public byte DeletePending { get; init; }
    public byte Directory { get; init; }

    public ClientFileStandardInformation(long allocationSize, long endOfFile, uint numberOfLinks, byte deletePending, byte directory)
    {
        AllocationSize = allocationSize;
        EndOfFile = endOfFile;
        NumberOfLinks = numberOfLinks;
        DeletePending = deletePending;
        Directory = directory;
    }
}