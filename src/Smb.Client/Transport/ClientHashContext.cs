namespace Smb.Client;

internal readonly record struct ClientHashContext
{
    public ushort[] Algorithms { get; init; }
    public ReadOnlyMemory<byte> Salt { get; init; }

    public ClientHashContext(ushort[] algorithms, ReadOnlyMemory<byte> salt)
    {
        Algorithms = algorithms;
        Salt = salt;
    }
}