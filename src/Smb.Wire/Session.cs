using System.Buffers;
using static Smb.Wire.WireConstants;
using static Smb.Wire.WireEncoding;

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
        if (bytes.Length < HeaderSize + 24)
            throw new WireFormatException($"wire: session_setup needs {HeaderSize + 24} bytes, got {bytes.Length}");

        var body = bytes[HeaderSize..];
        var structureSize = U16(body[..2]);
        if (structureSize != 25)
            throw new WireFormatException($"wire: session_setup StructureSize = {structureSize}, want 25");

        Flags = body[2];
        SecurityMode = body[3];
        Capabilities = U32(body[4..8]);

        var securityOffset = (int)U16(body[12..14]);
        var securityLength = (int)U16(body[14..16]);
        PreviousSessionId = U64(body[16..24]);
        if (securityOffset + securityLength > bytes.Length)
            throw new WireFormatException($"wire: session_setup security buffer out of range ({securityOffset}:{securityLength}, msg={bytes.Length})");

        return securityOffset..(securityOffset + securityLength);
    }
}

public sealed class SessionSetupResponse
{
    public ushort SessionFlags { get; set; }
    public ReadOnlyMemory<byte> SecurityBuffer { get; set; }

    public void Append(ArrayBufferWriter<byte> destination)
    {
        const int size = 8;

        var start = destination.WrittenCount;
        var b = Reserve(destination, size + SecurityBuffer.Length);
        Put16(b[0..2], 9);
        Put16(b[2..4], SessionFlags);
        Put16(b[4..6], (ushort)(start + size));
        Put16(b[6..8], (ushort)SecurityBuffer.Length);
        SecurityBuffer.Span.CopyTo(b[size..]);
        destination.Advance(size + SecurityBuffer.Length);
    }
}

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
        if (bytes.Length < HeaderSize + 8)
            throw new WireFormatException($"wire: tree_connect needs {HeaderSize + 8} bytes, got {bytes.Length}");

        var body = bytes[HeaderSize..];
        var structureSize = U16(body[..2]);
        if (structureSize != 9)
            throw new WireFormatException($"wire: tree_connect StructureSize = {structureSize}, want 9");

        Flags = U16(body[2..4]);

        var pathOffset = (int)U16(body[4..6]);
        var pathLength = (int)U16(body[6..8]);
        if (pathOffset + pathLength > bytes.Length)
            throw new WireFormatException("wire: tree_connect path out of range");

        return pathOffset..(pathOffset + pathLength);
    }
}

public sealed class TreeConnectResponse
{
    public byte ShareType { get; set; }
    public uint ShareFlags { get; set; }
    public uint Capabilities { get; set; }
    public uint MaximalAccess { get; set; }

    public void Append(ArrayBufferWriter<byte> destination)
    {
        // Append each field in the reference order so earlier fields remain in retained storage if we grow.
        Put16(destination.GetSpan(2), 16);
        destination.Advance(2);
        Put16(destination.GetSpan(2), ShareType);
        destination.Advance(2);
        Put32(destination.GetSpan(4), ShareFlags);
        destination.Advance(4);
        Put32(destination.GetSpan(4), Capabilities);
        destination.Advance(4);
        Put32(destination.GetSpan(4), MaximalAccess);
        destination.Advance(4);
    }
}

public readonly struct LogoffResponse
{
    public void Append(ArrayBufferWriter<byte> destination) => WireResponses.AppendSimple(destination);
}

public readonly struct TreeDisconnectResponse
{
    public void Append(ArrayBufferWriter<byte> destination) => WireResponses.AppendSimple(destination);
}
