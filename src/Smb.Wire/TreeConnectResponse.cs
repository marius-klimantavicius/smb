    using System.Buffers;

namespace Smb.Wire;

public sealed class TreeConnectResponse
{
    public byte ShareType { get; set; }
    public uint ShareFlags { get; set; }
    public uint Capabilities { get; set; }
    public uint MaximalAccess { get; set; }

    public void Append(ArrayBufferWriter<byte> destination)
    {
        // Append each field in the reference order so earlier fields remain in retained storage if we grow.
        WireEncoding.Put16(destination.GetSpan(2), 16);
        destination.Advance(2);
        WireEncoding.Put16(destination.GetSpan(2), ShareType);
        destination.Advance(2);
        WireEncoding.Put32(destination.GetSpan(4), ShareFlags);
        destination.Advance(4);
        WireEncoding.Put32(destination.GetSpan(4), Capabilities);
        destination.Advance(4);
        WireEncoding.Put32(destination.GetSpan(4), MaximalAccess);
        destination.Advance(4);
    }
}