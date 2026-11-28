using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;

namespace Smb.Wire;

public sealed class ReadRequest
{
    public uint Length { get; set; }
    public ulong Offset { get; set; }
    public WireId FileId { get; set; }

    public void Parse(ReadOnlyMemory<byte> message)
    {
        var bytes = message.Span;
        if (bytes.Length < WireConstants.HeaderSize + 49)
            ThrowShortRequest();

        var b = bytes[WireConstants.HeaderSize..];
        var structureSize = WireEncoding.U16(b[0..2]);
        if (structureSize != 49)
            ThrowBadStructureSize(structureSize);

        Length = WireEncoding.U32(b[4..8]);
        Offset = WireEncoding.U64(b[8..16]);
        FileId = new WireId(b[16..32]);

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowShortRequest() => throw new WireFormatException($"wire: read needs {WireConstants.HeaderSize + 49} bytes");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowBadStructureSize(ushort size) => throw new WireFormatException($"wire: read StructureSize = {size}, want 49");
    }
}