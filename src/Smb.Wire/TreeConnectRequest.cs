using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;

namespace Smb.Wire;

public sealed class TreeConnectRequest
{
    public ushort Flags { get; set; }
    public ReadOnlyMemory<byte> Path { get; set; }

    public void Parse(ReadOnlyMemory<byte> message) => Path = message[ParseFields(message.Span)];

    /// <summary>Parses the request and returns its encoded share path in the caller's writable packet.</summary>
    public Memory<byte> ParseWithPathView(Memory<byte> message)
    {
        var field = message[ParseFields(message.Span)];
        Path = field;
        return field;
    }

    private Range ParseFields(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < WireConstants.HeaderSize + 8)
            ThrowShortRequest(bytes.Length);

        var body = bytes[WireConstants.HeaderSize..];
        var structureSize = WireEncoding.U16(body[..2]);
        if (structureSize != 9)
            ThrowBadStructureSize(structureSize);

        Flags = WireEncoding.U16(body[2..4]);

        var pathOffset = (int)WireEncoding.U16(body[4..6]);
        var pathLength = (int)WireEncoding.U16(body[6..8]);
        if (pathOffset + pathLength > bytes.Length)
            ThrowPathOutOfRange();

        return pathOffset..(pathOffset + pathLength);

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowShortRequest(int length) => throw new WireFormatException($"wire: tree_connect needs {WireConstants.HeaderSize + 8} bytes, got {length}");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowBadStructureSize(ushort structureSize) => throw new WireFormatException($"wire: tree_connect StructureSize = {structureSize}, want 9");

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowPathOutOfRange() => throw new WireFormatException("wire: tree_connect path out of range");
    }
}