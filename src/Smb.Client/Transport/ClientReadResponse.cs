namespace Smb.Client;

internal readonly record struct ClientReadResponse
{
    public byte Offset { get; init; }
    public uint Length { get; init; }
    public uint Remaining { get; init; }
    public ReadOnlyMemory<byte> Data { get; init; }

    public ClientReadResponse(byte offset, uint length, uint remaining, ReadOnlyMemory<byte> data)
    {
        Offset = offset;
        Length = length;
        Remaining = remaining;
        Data = data;
    }
}