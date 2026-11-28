namespace Smb.Client;

internal readonly record struct ClientErrorContext
{
    public uint Id { get; init; }
    public ReadOnlyMemory<byte> Data { get; init; }

    internal int Next => 8 + ClientWire.Align8(Data.Length);

    public ClientErrorContext(uint id, ReadOnlyMemory<byte> data)
    {
        Id = id;
        Data = data;
    }
}