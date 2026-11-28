using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;

namespace Smb.Wire;

public sealed class QueryDirectoryRequest
{
    public byte FileInformationClass { get; set; }
    public byte Flags { get; set; }
    public uint FileIndex { get; set; }
    public WireId FileId { get; set; }
    public ReadOnlyMemory<byte> FileName { get; set; }
    public uint OutputBufferLength { get; set; }

    public void Parse(ReadOnlyMemory<byte> message)
    {
        if (ParseFields(message.Span) is Range range)
            FileName = message[range];
    }

    /// <summary>Parses the request and returns the search pattern in the caller's writable packet.</summary>
    /// <remarks>Returns null when this request supplies no usable pattern. FileName then retains its previous value.</remarks>
    public Memory<byte>? ParseWithFileNameView(Memory<byte> message)
    {
        if (ParseFields(message.Span) is not Range range)
            return null;

        var name = message[range];
        FileName = name;
        return name;
    }

    private Range? ParseFields(ReadOnlySpan<byte> bytes)
    {
        const int fixedSize = WireConstants.HeaderSize + 32;
        if (bytes.Length < fixedSize)
            ThrowShortRequest();

        var b = bytes[WireConstants.HeaderSize..];
        var structureSize = WireEncoding.U16(b[0..2]);
        if (structureSize != 33)
            ThrowBadStructureSize(structureSize);

        FileInformationClass = b[2];
        Flags = b[3];
        FileIndex = WireEncoding.U32(b[4..8]);
        FileId = new WireId(b[8..24]);

        var nameOffset = (int)WireEncoding.U16(b[24..26]);
        var nameLength = (int)WireEncoding.U16(b[26..28]);
        OutputBufferLength = WireEncoding.U32(b[28..32]);
        if (nameLength != 0 && bytes.Length == fixedSize)
            ThrowMissingSearchPattern();

        if (nameLength > 0 && nameOffset + nameLength <= bytes.Length)
            return nameOffset..(nameOffset + nameLength);

        return null;

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowShortRequest() => throw new WireFormatException($"wire: query_directory needs {fixedSize} bytes");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowBadStructureSize(ushort structureSize) => throw new WireFormatException($"wire: query_directory StructureSize = {structureSize}, want 33");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowMissingSearchPattern() => throw new WireFormatException("wire: query_directory search pattern is missing");
    }
}