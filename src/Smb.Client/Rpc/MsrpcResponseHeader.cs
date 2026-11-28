namespace Smb.Client;

internal readonly record struct MsrpcResponseHeader
{
    public MsrpcHeader Header { get; init; }
    public uint AllocHint { get; init; }
    public ushort ContextId { get; init; }
    public byte CancelCount { get; init; }

    public MsrpcResponseHeader(MsrpcHeader header, uint allocHint, ushort contextId, byte cancelCount)
    {
        Header = header;
        AllocHint = allocHint;
        ContextId = contextId;
        CancelCount = cancelCount;
    }
}