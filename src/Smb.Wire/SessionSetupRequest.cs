namespace Smb.Wire;

public sealed class SessionSetupRequest
{
    public byte Flags { get; set; }
    public byte SecurityMode { get; set; }
    public uint Capabilities { get; set; }
    public ulong PreviousSessionId { get; set; }
    public ReadOnlyMemory<byte> SecurityBuffer { get; set; }

    public void Parse(ReadOnlyMemory<byte> message) => SecurityBuffer = message[ParseFields(message.Span)];

    /// <summary>Parses the request and returns its security buffer in the caller's writable packet.</summary>
    public Memory<byte> ParseWithSecurityBufferView(Memory<byte> message)
    {
        var field = message[ParseFields(message.Span)];
        SecurityBuffer = field;
        return field;
    }

    private Range ParseFields(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < WireConstants.HeaderSize + 24)
            throw new WireFormatException($"wire: session_setup needs {WireConstants.HeaderSize + 24} bytes, got {bytes.Length}");

        var body = bytes[WireConstants.HeaderSize..];
        var structureSize = WireEncoding.U16(body[..2]);
        if (structureSize != 25)
            throw new WireFormatException($"wire: session_setup StructureSize = {structureSize}, want 25");

        Flags = body[2];
        SecurityMode = body[3];
        Capabilities = WireEncoding.U32(body[4..8]);

        var securityOffset = (int)WireEncoding.U16(body[12..14]);
        var securityLength = (int)WireEncoding.U16(body[14..16]);
        PreviousSessionId = WireEncoding.U64(body[16..24]);
        if (securityOffset + securityLength > bytes.Length)
            throw new WireFormatException($"wire: session_setup security buffer out of range ({securityOffset}:{securityLength}, msg={bytes.Length})");

        return securityOffset..(securityOffset + securityLength);
    }
}