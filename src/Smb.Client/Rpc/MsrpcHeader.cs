namespace Smb.Client;

internal readonly record struct MsrpcHeader
{
    public byte Version { get; init; }
    public byte VersionMinor { get; init; }
    public byte PacketType { get; init; }
    public byte PacketFlags { get; init; }
    public uint DataRepresentation { get; init; }
    public ushort FragmentLength { get; init; }
    public ushort AuthLength { get; init; }
    public uint CallId { get; init; }

    internal bool First => (PacketFlags & Msrpc.FirstFragment) != 0;
    internal bool Last => (PacketFlags & Msrpc.LastFragment) != 0;

    public MsrpcHeader(byte version, byte versionMinor, byte packetType, byte packetFlags, uint dataRepresentation, ushort fragmentLength, ushort authLength, uint callId)
    {
        Version = version;
        VersionMinor = versionMinor;
        PacketType = packetType;
        PacketFlags = packetFlags;
        DataRepresentation = dataRepresentation;
        FragmentLength = fragmentLength;
        AuthLength = authLength;
        CallId = callId;
    }
}