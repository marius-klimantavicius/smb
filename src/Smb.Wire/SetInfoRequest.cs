using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;

namespace Smb.Wire;

public sealed class SetInfoRequest
{
    public byte InfoType { get; set; }
    public byte FileInfoClass { get; set; }
    public ReadOnlyMemory<byte> Buffer { get; set; }
    public WireId FileId { get; set; }

    public void Parse(ReadOnlyMemory<byte> message) => Buffer = message[ParseFields(message.Span)];

    /// <summary>Parses the full request and returns its information buffer as writable memory in the supplied packet.</summary>
    /// <remarks>
    /// An empty buffer still starts at the declared offset. The returned view stays with the supplied packet
    /// when this request is parsed again. Keep the packet storage available while using the view.
    /// </remarks>
    public Memory<byte> ParseWithBufferView(Memory<byte> message)
    {
        var buffer = message[ParseFields(message.Span)];
        Buffer = buffer;
        return buffer;
    }

    private Range ParseFields(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < WireConstants.HeaderSize + 33)
            ThrowShortRequest();

        var b = bytes[WireConstants.HeaderSize..];
        var structureSize = WireEncoding.U16(b[0..2]);
        if (structureSize != 33)
            ThrowBadStructureSize(structureSize);

        InfoType = b[2];
        FileInfoClass = b[3];

        var bufferLength = (long)WireEncoding.U32(b[4..8]);
        var bufferOffset = (int)WireEncoding.U16(b[8..10]);
        if (bufferOffset + bufferLength > bytes.Length)
            ThrowBufferOutOfRange();

        FileId = new WireId(b[16..32]);
        return bufferOffset..(bufferOffset + (int)bufferLength);

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowShortRequest() => throw new WireFormatException($"wire: set_info needs {WireConstants.HeaderSize + 33} bytes");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowBadStructureSize(ushort structureSize) => throw new WireFormatException($"wire: set_info StructureSize = {structureSize}, want 33");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowBufferOutOfRange() => throw new WireFormatException("wire: set_info buffer out of range");
    }
}