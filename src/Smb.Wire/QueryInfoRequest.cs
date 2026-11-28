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
            throw new WireFormatException($"wire: query_info needs {WireConstants.HeaderSize + fixedSize} bytes");

        var b = bytes[WireConstants.HeaderSize..];
        var structureSize = WireEncoding.U16(b[0..2]);
        if (structureSize != 41)
            throw new WireFormatException($"wire: query_info StructureSize = {structureSize}, want 41");
        if (b.Length == fixedSize && WireEncoding.U32(b[12..16]) != 0)
            throw new WireFormatException("wire: query_info input buffer missing");

        InfoType = b[2];
        FileInfoClass = b[3];
        OutputBufferLength = WireEncoding.U32(b[4..8]);
        AdditionalInfo = WireEncoding.U32(b[16..20]);
        Flags = WireEncoding.U32(b[20..24]);
        FileId = new WireId(b[24..40]);
    }
}