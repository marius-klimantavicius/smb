using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;

namespace Smb.Wire;

public sealed class WriteRequest
{
    public uint Length { get; set; }
    public ulong Offset { get; set; }
    public WireId FileId { get; set; }
    public ReadOnlyMemory<byte> Data { get; set; }

    public void Parse(ReadOnlyMemory<byte> message) => Data = message[ParseFields(message.Span)];

    /// <summary>Parses the request and returns its payload as writable memory in the supplied packet.</summary>
    public Memory<byte> ParseWithDataView(Memory<byte> message)
    {
        var payload = message[ParseFields(message.Span)];
        Data = payload;
        return payload;
    }

    private Range ParseFields(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < WireConstants.HeaderSize + 49)
            ThrowShortRequest();

        var b = bytes[WireConstants.HeaderSize..];
        var structureSize = WireEncoding.U16(b[0..2]);
        if (structureSize != 49)
            ThrowBadStructureSize(structureSize);

        var dataOffset = (int)WireEncoding.U16(b[2..4]);
        Length = WireEncoding.U32(b[4..8]);
        Offset = WireEncoding.U64(b[8..16]);
        FileId = new WireId(b[16..32]);
        if (dataOffset + Length > bytes.Length)
            ThrowDataOutOfRange();

        return dataOffset..(dataOffset + (int)Length);

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowShortRequest() => throw new WireFormatException($"wire: write needs {WireConstants.HeaderSize + 49} bytes");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowBadStructureSize(ushort size) => throw new WireFormatException($"wire: write StructureSize = {size}, want 49");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowDataOutOfRange() => throw new WireFormatException("wire: write data out of range");
    }
}