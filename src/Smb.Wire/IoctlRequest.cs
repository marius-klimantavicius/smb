using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using static Smb.Wire.WireConstants;
using static Smb.Wire.WireEncoding;

namespace Smb.Wire;

public sealed class IoctlRequest
{
    public uint CtlCode { get; set; }
    public WireId FileId { get; set; }
    public ReadOnlyMemory<byte> Input { get; set; }
    public uint MaxOutputResponse { get; set; }
    public uint Flags { get; set; }

    public void Parse(ReadOnlyMemory<byte> message)
    {
        if (ParseFields(message.Span) is Range range)
            Input = message[range];
    }

    /// <summary>Parses the full request and returns its input as writable memory in the supplied packet.</summary>
    /// <returns>The declared input slice, or null if the input is omitted or out of range.</returns>
    /// <remarks>
    /// Omitted or out-of-range input leaves <see cref="Input"/> unchanged. A returned input slice stays with
    /// the supplied packet when this request is parsed again. Keep the packet storage available while using the view.
    /// </remarks>
    public Memory<byte>? ParseWithInputView(Memory<byte> message)
    {
        if (ParseFields(message.Span) is not Range range)
            return null;

        var input = message[range];
        Input = input;
        return input;
    }

    private Range? ParseFields(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < HeaderSize + 57)
            ThrowShortRequest();

        var b = bytes[HeaderSize..];
        var structureSize = U16(b[0..2]);
        if (structureSize != 57)
            ThrowBadStructureSize(structureSize);

        CtlCode = U32(b[4..8]);
        FileId = new WireId(b[8..24]);

        var inputOffset = (long)U32(b[24..28]);
        var inputLength = (long)U32(b[28..32]);
        MaxOutputResponse = U32(b[40..44]);
        Flags = U32(b[44..48]);
        if (inputLength > 0 && inputOffset + inputLength <= bytes.Length)
            return (int)inputOffset..(int)(inputOffset + inputLength);

        return null;

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowShortRequest() => throw new WireFormatException($"wire: ioctl needs {HeaderSize + 57} bytes");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowBadStructureSize(ushort structureSize) => throw new WireFormatException($"wire: ioctl StructureSize = {structureSize}, want 57");
    }
}