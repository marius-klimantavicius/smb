namespace Smb.Client;

internal readonly record struct MsrpcBindAck
{
    public MsrpcHeader Header { get; init; }
    public ushort MaxXmitFrag { get; init; }
    public ushort MaxRecvFrag { get; init; }
    public uint AssociationGroupId { get; init; }

    public MsrpcBindAck(MsrpcHeader header, ushort maxXmitFrag, ushort maxRecvFrag, uint associationGroupId)
    {
        Header = header;
        MaxXmitFrag = maxXmitFrag;
        MaxRecvFrag = maxRecvFrag;
        AssociationGroupId = associationGroupId;
    }
}