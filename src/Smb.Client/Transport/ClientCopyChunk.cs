namespace Smb.Client;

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
        ClientWire.Put64(bytes, unchecked((ulong)SourceOffset));
        ClientWire.Put64(bytes[8..], unchecked((ulong)TargetOffset));
        ClientWire.Put32(bytes[16..], Length);
    }
}