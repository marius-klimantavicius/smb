namespace Smb.Wire;

public sealed class CloseRequest
{
    public ushort Flags { get; set; }
    public WireId FileId { get; set; }

    public void Parse(ReadOnlyMemory<byte> message)
    {
        var bytes = message.Span;
        if (bytes.Length < WireConstants.HeaderSize + 24)
            throw new WireFormatException($"wire: close needs {WireConstants.HeaderSize + 24} bytes");

        var b = bytes[WireConstants.HeaderSize..];
        var structureSize = WireEncoding.U16(b[0..2]);
        if (structureSize != 24)
            throw new WireFormatException($"wire: close StructureSize = {structureSize}, want 24");

        Flags = WireEncoding.U16(b[2..4]);
        FileId = new WireId(b[8..24]);
    }
}