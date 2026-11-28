using Smb.Wire;

namespace Smb.Client;

internal readonly record struct ClientNegotiateRequest
{
    public ushort SecurityMode { get; init; }
    public uint Capabilities { get; init; }
    public WireId ClientGuid { get; init; }
    public ReadOnlyMemory<byte> ClientStartTime { get; init; }
    public ushort[] Dialects { get; init; }
    public uint ContextOffset { get; init; }
    public ushort ContextCount { get; init; }
    public ReadOnlyMemory<byte> Contexts { get; init; }

    public ClientNegotiateRequest(ushort securityMode, uint capabilities, WireId clientGuid, ReadOnlyMemory<byte> clientStartTime, ushort[] dialects, uint contextOffset, ushort contextCount, ReadOnlyMemory<byte> contexts)
    {
        SecurityMode = securityMode;
        Capabilities = capabilities;
        ClientGuid = clientGuid;
        ClientStartTime = clientStartTime;
        Dialects = dialects;
        ContextOffset = contextOffset;
        ContextCount = contextCount;
        Contexts = contexts;
    }
}