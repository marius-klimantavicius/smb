namespace Smb.Client;

internal readonly record struct ClientSessionSetupResponse
{
    public ushort Flags { get; init; }
    public ushort SecurityBufferOffset { get; init; }
    public ushort SecurityBufferLength { get; init; }
    public ReadOnlyMemory<byte> Token { get; init; }

    public ClientSessionSetupResponse(ushort flags, ushort securityBufferOffset, ushort securityBufferLength, ReadOnlyMemory<byte> token)
    {
        Flags = flags;
        SecurityBufferOffset = securityBufferOffset;
        SecurityBufferLength = securityBufferLength;
        Token = token;
    }
}