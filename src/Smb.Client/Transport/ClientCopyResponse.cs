namespace Smb.Client;

internal readonly record struct ClientCopyResponse
{
    public uint ChunksWritten { get; init; }
    public uint ChunksBytesWritten { get; init; }
    public uint TotalBytesWritten { get; init; }

    public ClientCopyResponse(uint chunksWritten, uint chunksBytesWritten, uint totalBytesWritten)
    {
        ChunksWritten = chunksWritten;
        ChunksBytesWritten = chunksBytesWritten;
        TotalBytesWritten = totalBytesWritten;
    }
}