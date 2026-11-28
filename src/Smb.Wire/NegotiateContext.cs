namespace Smb.Wire;

public readonly record struct NegotiateContext
{
    public ushort Type { get; init; }
    public ReadOnlyMemory<byte> Data { get; init; }

    public NegotiateContext(ushort type, ReadOnlyMemory<byte> data)
    {
        Type = type;
        Data = data;
    }
}