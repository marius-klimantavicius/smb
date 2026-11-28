using Smb.Wire;

namespace Smb.Client;

internal readonly record struct ClientNegotiateResponse
{
    public ushort SecurityMode { get; init; }
    public ushort Dialect { get; init; }
    public ushort ContextCount { get; init; }
    public WireId ServerGuid { get; init; }
    public uint Capabilities { get; init; }
    public uint MaxTransactSize { get; init; }
    public uint MaxReadSize { get; init; }
    public uint MaxWriteSize { get; init; }
    public ClientFiletime SystemTime { get; init; }
    public ClientFiletime ServerStartTime { get; init; }
    public ushort SecurityBufferOffset { get; init; }
    public ushort SecurityBufferLength { get; init; }
    public uint NegotiateContextOffset { get; init; }
    public ReadOnlyMemory<byte> SecurityBuffer { get; init; }
    public ReadOnlyMemory<byte> Contexts { get; init; }

    public ClientNegotiateResponse(
        ushort securityMode,
        ushort dialect,
        ushort contextCount,
        WireId serverGuid,
        uint capabilities,
        uint maxTransactSize,
        uint maxReadSize,
        uint maxWriteSize,
        ClientFiletime systemTime,
        ClientFiletime serverStartTime,
        ushort securityBufferOffset,
        ushort securityBufferLength,
        uint negotiateContextOffset,
        ReadOnlyMemory<byte> securityBuffer,
        ReadOnlyMemory<byte> contexts)
    {
        SecurityMode = securityMode;
        Dialect = dialect;
        ContextCount = contextCount;
        ServerGuid = serverGuid;
        Capabilities = capabilities;
        MaxTransactSize = maxTransactSize;
        MaxReadSize = maxReadSize;
        MaxWriteSize = maxWriteSize;
        SystemTime = systemTime;
        ServerStartTime = serverStartTime;
        SecurityBufferOffset = securityBufferOffset;
        SecurityBufferLength = securityBufferLength;
        NegotiateContextOffset = negotiateContextOffset;
        SecurityBuffer = securityBuffer;
        Contexts = contexts;
    }
}