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
            throw new WireFormatException($"wire: tree_connect needs {WireConstants.HeaderSize + 8} bytes, got {bytes.Length}");

        var body = bytes[WireConstants.HeaderSize..];
        var structureSize = WireEncoding.U16(body[..2]);
        if (structureSize != 9)
            throw new WireFormatException($"wire: tree_connect StructureSize = {structureSize}, want 9");

        Flags = WireEncoding.U16(body[2..4]);

        var pathOffset = (int)WireEncoding.U16(body[4..6]);
        var pathLength = (int)WireEncoding.U16(body[6..8]);
        if (pathOffset + pathLength > bytes.Length)
            throw new WireFormatException("wire: tree_connect path out of range");

        return pathOffset..(pathOffset + pathLength);
    }
}