using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;

namespace Smb.Wire;

public sealed class QueryInfoRequest
{
    public byte InfoType { get; set; }
    public byte FileInfoClass { get; set; }
    public uint OutputBufferLength { get; set; }
    public uint AdditionalInfo { get; set; }
    public uint Flags { get; set; }
    public WireId FileId { get; set; }

    public void Parse(ReadOnlyMemory<byte> message)
    {
        var bytes = message.Span;
        const int fixedSize = 40;
        if (bytes.Length < WireConstants.HeaderSize + fixedSize)
            ThrowShortRequest();

        var b = bytes[WireConstants.HeaderSize..];
        var structureSize = WireEncoding.U16(b[0..2]);
        if (structureSize != 41)
            ThrowBadStructureSize(structureSize);

        ThrowIfInputBufferMissing(b);

        InfoType = b[2];
        FileInfoClass = b[3];
        OutputBufferLength = WireEncoding.U32(b[4..8]);
        AdditionalInfo = WireEncoding.U32(b[16..20]);
        Flags = WireEncoding.U32(b[20..24]);
        FileId = new WireId(b[24..40]);

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        static void ThrowIfInputBufferMissing(ReadOnlySpan<byte> body)
        {
            if (body.Length == fixedSize && WireEncoding.U32(body[12..16]) != 0)
                ThrowMissingInputBuffer();
        }

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowShortRequest() => throw new WireFormatException($"wire: query_info needs {WireConstants.HeaderSize + fixedSize} bytes");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowBadStructureSize(ushort structureSize) => throw new WireFormatException($"wire: query_info StructureSize = {structureSize}, want 41");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowMissingInputBuffer() => throw new WireFormatException("wire: query_info input buffer missing");
    }
}