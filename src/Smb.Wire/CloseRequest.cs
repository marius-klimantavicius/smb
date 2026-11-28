using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;

namespace Smb.Wire;

public sealed class CloseRequest
{
    public ushort Flags { get; set; }
    public WireId FileId { get; set; }

    public void Parse(ReadOnlyMemory<byte> message)
    {
        var bytes = message.Span;
        if (bytes.Length < WireConstants.HeaderSize + 24)
            ThrowShortRequest();

        var b = bytes[WireConstants.HeaderSize..];
        var structureSize = WireEncoding.U16(b[0..2]);
        if (structureSize != 24)
            ThrowBadStructureSize(structureSize);

        Flags = WireEncoding.U16(b[2..4]);
        FileId = new WireId(b[8..24]);

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowShortRequest() => throw new WireFormatException($"wire: close needs {WireConstants.HeaderSize + 24} bytes");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowBadStructureSize(ushort structureSize) => throw new WireFormatException($"wire: close StructureSize = {structureSize}, want 24");
    }
}