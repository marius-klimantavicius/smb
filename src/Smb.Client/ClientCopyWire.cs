using static Smb.Client.ClientMetadataWire;
using static Smb.Client.ClientWire;

namespace Smb.Client;

internal static class ClientCopyWire
{
    internal static ClientCopyResumeKey DecodeResumeKey(ReadOnlyMemory<byte> bytes)
    {
        const string format = "srv request resume key response";
        Need(bytes.Span, 28, format);

        var length = U32(bytes.Span[24..]);
        if (length > bytes.Length - 28)
            throw Broken(format);

        return new ClientCopyResumeKey(bytes[..24], bytes.Slice(28, (int)length));
    }

    internal static byte[] EncodeCopy(ReadOnlySpan<byte> key, ReadOnlySpan<ClientCopyChunk> chunks)
    {
        var bytes = new byte[32 + 24 * chunks.Length];
        key.CopyTo(bytes.AsSpan(0, 24));
        Put32(bytes.AsSpan(24), (uint)chunks.Length);
        for (var i = 0; i < chunks.Length; i++)
            chunks[i].Encode(bytes.AsSpan(32 + 24 * i, 24));

        return bytes;
    }

    internal static ClientCopyResponse DecodeCopy(ReadOnlySpan<byte> bytes)
    {
        Need(bytes, 12, "srv copy chunk response");
        return new ClientCopyResponse(U32(bytes), U32(bytes[4..]), U32(bytes[8..]));
    }
}

internal readonly record struct ClientCopyResumeKey
{
    public ReadOnlyMemory<byte> Key { get; init; }
    public ReadOnlyMemory<byte> Context { get; init; }

    public ClientCopyResumeKey(ReadOnlyMemory<byte> key, ReadOnlyMemory<byte> context)
    {
        Key = key;
        Context = context;
    }
}

internal readonly record struct ClientCopyChunk
{
    public long SourceOffset { get; init; }
    public long TargetOffset { get; init; }
    public uint Length { get; init; }

    public ClientCopyChunk(long sourceOffset, long targetOffset, uint length)
    {
        SourceOffset = sourceOffset;
        TargetOffset = targetOffset;
        Length = length;
    }

    internal void Encode(Span<byte> bytes)
    {
        Put64(bytes, unchecked((ulong)SourceOffset));
        Put64(bytes[8..], unchecked((ulong)TargetOffset));
        Put32(bytes[16..], Length);
    }
}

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
