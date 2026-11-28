using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;

namespace Smb.Wire;

public sealed class CreateRequest
{
    public byte RequestedOplockLevel { get; set; }
    public uint DesiredAccess { get; set; }
    public uint FileAttributes { get; set; }
    public uint ShareAccess { get; set; }
    public uint CreateDisposition { get; set; }
    public uint CreateOptions { get; set; }
    public ReadOnlyMemory<byte> Name { get; set; }

    public void Parse(ReadOnlyMemory<byte> message) => Name = message[ParseFields(message.Span)];

    /// <summary>Parses a CREATE request and returns its encoded name in the caller's writable packet.</summary>
    public Memory<byte> ParseWithNameView(Memory<byte> message)
    {
        var name = message[ParseFields(message.Span)];
        Name = name;
        return name;
    }

    private Range ParseFields(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < WireConstants.HeaderSize + 57)
            ThrowShortRequest(bytes.Length);

        var body = bytes[WireConstants.HeaderSize..];
        var structureSize = WireEncoding.U16(body[..2]);
        if (structureSize != 57)
            ThrowBadStructureSize(structureSize);

        RequestedOplockLevel = body[3];
        DesiredAccess = WireEncoding.U32(body[24..28]);
        FileAttributes = WireEncoding.U32(body[28..32]);
        ShareAccess = WireEncoding.U32(body[32..36]);
        CreateDisposition = WireEncoding.U32(body[36..40]);
        CreateOptions = WireEncoding.U32(body[40..44]);

        var nameOffset = (int)WireEncoding.U16(body[44..46]);
        var nameLength = (int)WireEncoding.U16(body[46..48]);
        if (nameOffset + nameLength > bytes.Length)
            ThrowNameOutOfRange();

        return nameOffset..(nameOffset + nameLength);

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowShortRequest(int length) => throw new WireFormatException($"wire: create needs {WireConstants.HeaderSize + 57} bytes, got {length}");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowBadStructureSize(ushort structureSize) => throw new WireFormatException($"wire: create StructureSize = {structureSize}, want 57");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowNameOutOfRange() => throw new WireFormatException("wire: create name out of range");
    }
}