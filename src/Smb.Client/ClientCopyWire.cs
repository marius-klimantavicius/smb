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

    public ClientCopyResumeKey(ReadOnlyMemory<byte> Key, ReadOnlyMemory<byte> Context)
    {
        this.Key = Key;
        this.Context = Context;
    }

    public void Deconstruct(out ReadOnlyMemory<byte> Key, out ReadOnlyMemory<byte> Context)
    {
        Key = this.Key;
        Context = this.Context;
    }
}

internal readonly record struct ClientCopyChunk
{
    public long SourceOffset { get; init; }
    public long TargetOffset { get; init; }
    public uint Length { get; init; }

    public ClientCopyChunk(long SourceOffset, long TargetOffset, uint Length)
    {
        this.SourceOffset = SourceOffset;
        this.TargetOffset = TargetOffset;
        this.Length = Length;
    }

    public void Deconstruct(out long SourceOffset, out long TargetOffset, out uint Length)
    {
        SourceOffset = this.SourceOffset;
        TargetOffset = this.TargetOffset;
        Length = this.Length;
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

    public ClientCopyResponse(uint ChunksWritten, uint ChunksBytesWritten, uint TotalBytesWritten)
    {
        this.ChunksWritten = ChunksWritten;
        this.ChunksBytesWritten = ChunksBytesWritten;
        this.TotalBytesWritten = TotalBytesWritten;
    }

    public void Deconstruct(out uint ChunksWritten, out uint ChunksBytesWritten, out uint TotalBytesWritten)
    {
        ChunksWritten = this.ChunksWritten;
        ChunksBytesWritten = this.ChunksBytesWritten;
        TotalBytesWritten = this.TotalBytesWritten;
    }
}
