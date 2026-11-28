namespace Smb.Client;

internal readonly record struct ClientErrorResponse
{
    public byte ContextCount { get; init; }
    public uint ByteCount { get; init; }
    public ReadOnlyMemory<byte> Data { get; init; }

    public ClientErrorResponse(byte contextCount, uint byteCount, ReadOnlyMemory<byte> data)
    {
        ContextCount = contextCount;
        ByteCount = byteCount;
        Data = data;
    }
}