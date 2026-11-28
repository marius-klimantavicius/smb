namespace Smb.Client;

internal readonly record struct ClientNegotiateContext
{
    public ushort Type { get; init; }
    public ReadOnlyMemory<byte> Data { get; init; }

    internal int Next => ClientWire.Align8(8 + Data.Length);

    public ClientNegotiateContext(ushort type, ReadOnlyMemory<byte> data)
    {
        Type = type;
        Data = data;
    }
}