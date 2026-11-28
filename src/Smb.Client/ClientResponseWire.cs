using Smb.Wire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

namespace Smb.Client;

internal static class ClientResponseWire
{
    internal static byte[] EncodeEmpty(ushort command)
    {
        var size = command == CmdSetInfo ? (ushort)2 : (ushort)4;
        var packet = Request(size, size);
        Header.Create(command).EncodeAt(packet);
        return packet;
    }

    internal static int EmptyEncodedSize(ushort command)
    {
        // The reference reports a four-byte size for TREE_DISCONNECT although its encoder writes a full header.
        return command switch
        {
            CmdTreeDisconnect => 4,
            CmdSetInfo => HeaderSize + 2,
            CmdLogoff or CmdFlush => HeaderSize + 4,
            _ => throw new ArgumentOutOfRangeException(nameof(command)),
        };
    }

    internal static void DecodeEmpty(ushort command, ReadOnlySpan<byte> body)
    {
        var format = command switch
        {
            CmdLogoff => "logoff response",
            CmdTreeDisconnect => "tree disconnect response",
            CmdFlush => "flush response",
            CmdSetInfo => "set info response",
            _ => throw new ArgumentOutOfRangeException(nameof(command)),
        };
        var size = command == CmdSetInfo ? (ushort)2 : (ushort)4;
        Check(body, size, size, format);
    }

    internal static ClientNegotiateResponse DecodeNegotiate(ReadOnlyMemory<byte> body)
    {
        const string format = "negotiate response";
        var bytes = body.Span;
        Check(bytes, 64, 65, format);
        var securityOffset = U16(bytes[56..]);
        var securityLength = U16(bytes[58..]);
        var securityBuffer = Buffer(body, securityOffset, securityLength, 64, format);

        var dialect = U16(bytes[4..]);
        var offset = U32(bytes[60..]);
        var count = U16(bytes[6..]);
        ReadOnlyMemory<byte> contexts = default;
        if (dialect == DialectSMB311)
        {
            if ((offset & 7) != 0 || offset > HeaderSize + body.Length ||
                (count != 0 && offset < HeaderSize + 64))
                throw Broken(format);
            if (offset >= HeaderSize)
                contexts = body[((int)offset - HeaderSize)..];
        }

        return new ClientNegotiateResponse(U16(bytes[2..]), dialect, count, new WireId(bytes[8..24]), U32(bytes[24..]), U32(bytes[28..]),
            U32(bytes[32..]), U32(bytes[36..]), new ClientFiletime(U64(bytes[40..])), new ClientFiletime(U64(bytes[48..])),
            securityOffset, securityLength, offset, securityBuffer, contexts);
    }

    internal static byte[] EncodeNegotiate(ClientNegotiateResponse fields, IReadOnlyList<ReadOnlyMemory<byte>>? contexts)
    {
        var fixedEnd = 64 + fields.SecurityBuffer.Length;
        var size = ContextListLength(fixedEnd, contexts);
        var packet = Request(65, Math.Max(65, size));
        var body = packet.Body();
        Put16(body[2..], fields.SecurityMode);
        Put16(body[4..], fields.Dialect);
        Put16(body[6..], checked((ushort)(contexts?.Count ?? 0)));
        var guid = fields.ServerGuid;
        ((ReadOnlySpan<byte>)guid).CopyTo(body[8..24]);
        Put32(body[24..], fields.Capabilities);
        Put32(body[28..], fields.MaxTransactSize);
        Put32(body[32..], fields.MaxReadSize);
        Put32(body[36..], fields.MaxWriteSize);
        Put64(body[40..], fields.SystemTime.Value);
        Put64(body[48..], fields.ServerStartTime.Value);
        Put16(body[56..], HeaderSize + 64);
        Put16(body[58..], checked((ushort)fields.SecurityBuffer.Length));
        fields.SecurityBuffer.Span.CopyTo(body[64..]);
        Put32(body[60..], WriteContexts(body, fixedEnd, contexts, false));
        return packet;
    }

    internal static ClientSessionSetupResponse DecodeSessionSetup(ReadOnlyMemory<byte> body)
    {
        const string format = "session setup response";
        var bytes = body.Span;
        Check(bytes, 8, 9, format);
        var offset = U16(bytes[4..]);
        var length = U16(bytes[6..]);
        return new ClientSessionSetupResponse(U16(bytes[2..]), offset, length, Buffer(body, offset, length, 8, format));
    }

    internal static byte[] EncodeSessionSetup(ushort flags, ReadOnlySpan<byte> token)
    {
        var packet = Request(9, 8 + Math.Max(1, token.Length));
        var body = packet.Body();
        Put16(body[2..], flags);
        if (!token.IsEmpty)
        {
            Put16(body[4..], HeaderSize + 8);
            Put16(body[6..], checked((ushort)token.Length));
            token.CopyTo(body[8..]);
        }
        return packet;
    }

    internal static ClientTreeConnectResponse DecodeTreeConnect(ReadOnlySpan<byte> bytes)
    {
        Check(bytes, 16, 16, "tree connect response");
        return new ClientTreeConnectResponse(bytes[2], U32(bytes[4..]), U32(bytes[8..]), U32(bytes[12..]));
    }

    internal static ClientCreateResponse DecodeCreate(ReadOnlyMemory<byte> body)
    {
        const string format = "create response";
        var bytes = body.Span;
        Check(bytes, 88, 89, format);
        var offset = U32(bytes[80..]);
        var length = U32(bytes[84..]);
        if ((offset & 7) != 0)
            throw Broken(format);
        return new ClientCreateResponse(bytes[2], bytes[3], U32(bytes[4..]), DecodeFileMetadata(bytes), new WireId(bytes[64..80]),
            offset, length, Buffer(body, offset, length, 88, format));
    }

    internal static byte[] EncodeCreate(ClientCreateResponse fields, IReadOnlyList<ReadOnlyMemory<byte>>? contexts)
    {
        var size = ContextListLength(88, contexts);
        var packet = new byte[HeaderSize + Math.Max(89, size)];
        EncodeCreate(packet.Body(), fields, contexts);
        return packet;
    }

    internal static void EncodeCreate(Span<byte> body, ClientCreateResponse fields,
        IReadOnlyList<ReadOnlyMemory<byte>>? contexts)
    {
        Put16(body, 89);
        body[2] = fields.OplockLevel;
        body[3] = fields.Flags;
        Put32(body[4..], fields.CreateAction);
        EncodeFileMetadata(body, fields.Metadata);
        var fileId = fields.FileId;
        ((ReadOnlySpan<byte>)fileId).CopyTo(body[64..]);
        WriteCreateContexts(body, 88, 80, contexts);
    }

    internal static ClientCloseResponse DecodeClose(ReadOnlySpan<byte> bytes)
    {
        Check(bytes, 60, 60, "close response");
        return new ClientCloseResponse(U16(bytes[2..]), DecodeFileMetadata(bytes));
    }

    internal static ClientReadResponse DecodeRead(ReadOnlyMemory<byte> body)
    {
        const string format = "read response";
        var bytes = body.Span;
        Check(bytes, 16, 17, format);
        var offset = bytes[2];
        var length = U32(bytes[4..]);
        if ((ulong)offset + length > (ulong)body.Length + HeaderSize)
            throw Broken(format);
        var data = offset < HeaderSize + 16 ? default : body.Slice(offset - HeaderSize, (int)length);
        return new ClientReadResponse(offset, length, U32(bytes[8..]), data);
    }

    internal static byte[] EncodeRead(uint remaining, ReadOnlySpan<byte> data)
    {
        var packet = Request(17, 16 + Math.Max(1, data.Length));
        var body = packet.Body();
        // The reference writes a body-relative offset of sixteen.
        body[2] = 16;
        Put32(body[4..], (uint)data.Length);
        Put32(body[8..], remaining);
        data.CopyTo(body[16..]);
        return packet;
    }

    internal static ClientWriteResponse DecodeWrite(ReadOnlySpan<byte> bytes)
    {
        Check(bytes, 16, 17, "write response");
        return new ClientWriteResponse(U32(bytes[4..]), U32(bytes[8..]), U16(bytes[12..]), U16(bytes[14..]));
    }

    internal static byte[] EncodeWrite(uint count, uint remaining)
    {
        var packet = Request(17, 17);
        Put32(packet.Body()[4..], count);
        Put32(packet.Body()[8..], remaining);
        return packet;
    }

    internal static ClientIoctlResponse DecodeIoctl(ReadOnlyMemory<byte> body)
    {
        const string format = "ioctl response";
        var bytes = body.Span;
        Check(bytes, 48, 49, format);
        var inputOffset = U32(bytes[24..]);
        var inputCount = U32(bytes[28..]);
        var outputOffset = U32(bytes[32..]);
        var outputCount = U32(bytes[36..]);
        return new ClientIoctlResponse(U32(bytes[4..]), new WireId(bytes[8..24]), inputOffset, inputCount, outputOffset, outputCount,
            U32(bytes[40..]), Buffer(body, inputOffset, inputCount, 48, format),
            Buffer(body, outputOffset, outputCount, 48, format));
    }

    internal static byte[] EncodeIoctl(uint control, WireId fileId, uint flags,
        ReadOnlyMemory<byte>? input, ReadOnlyMemory<byte>? output)
    {
        var size = (input?.Length ?? 0) + (output?.Length ?? 0);
        var packet = ClientFileWire.WithId(49, 48 + (input is null && output is null ? 1 : size), 8, fileId);
        var body = packet.Body();
        Put32(body[4..], control);
        Put32(body[40..], flags);
        if (input is { } sent)
        {
            Put32(body[24..], HeaderSize + 48);
            Put32(body[28..], (uint)sent.Length);
            sent.Span.CopyTo(body[48..]);
        }

        if (output is { } received)
        {
            // The reference uses the same buffer offset for both buffers.
            Put32(body[32..], HeaderSize + 48);
            Put32(body[36..], (uint)received.Length);
            received.Span.CopyTo(body[48..]);
        }
        return packet;
    }

    internal static byte[] EncodeInfo(ReadOnlyMemory<byte>? output)
    {
        var packet = Request(9, 8 + (output?.Length ?? 1));
        if (output is { } data)
        {
            Put16(packet.Body()[2..], HeaderSize + 8);
            Put32(packet.Body()[4..], (uint)data.Length);
            data.Span.CopyTo(packet.Body()[8..]);
        }
        return packet;
    }

    private static ClientFileMetadata DecodeFileMetadata(ReadOnlySpan<byte> bytes) => new ClientFileMetadata(new ClientFiletime(U64(bytes[8..])), new ClientFiletime(U64(bytes[16..])), new ClientFiletime(U64(bytes[24..])), new ClientFiletime(U64(bytes[32..])), (long)U64(bytes[40..]), (long)U64(bytes[48..]), U32(bytes[56..]));

    private static void EncodeFileMetadata(Span<byte> bytes, ClientFileMetadata fields)
    {
        Put64(bytes[8..], fields.CreationTime.Value);
        Put64(bytes[16..], fields.LastAccessTime.Value);
        Put64(bytes[24..], fields.LastWriteTime.Value);
        Put64(bytes[32..], fields.ChangeTime.Value);
        Put64(bytes[40..], (ulong)fields.AllocationSize);
        Put64(bytes[48..], (ulong)fields.EndOfFile);
        Put32(bytes[56..], fields.FileAttributes);
    }
}

internal readonly record struct ClientNegotiateResponse
{
    public ushort SecurityMode { get; init; }
    public ushort Dialect { get; init; }
    public ushort ContextCount { get; init; }
    public WireId ServerGuid { get; init; }
    public uint Capabilities { get; init; }
    public uint MaxTransactSize { get; init; }
    public uint MaxReadSize { get; init; }
    public uint MaxWriteSize { get; init; }
    public ClientFiletime SystemTime { get; init; }
    public ClientFiletime ServerStartTime { get; init; }
    public ushort SecurityBufferOffset { get; init; }
    public ushort SecurityBufferLength { get; init; }
    public uint NegotiateContextOffset { get; init; }
    public ReadOnlyMemory<byte> SecurityBuffer { get; init; }
    public ReadOnlyMemory<byte> Contexts { get; init; }

    public ClientNegotiateResponse(
        ushort securityMode,
        ushort dialect,
        ushort contextCount,
        WireId serverGuid,
        uint capabilities,
        uint maxTransactSize,
        uint maxReadSize,
        uint maxWriteSize,
        ClientFiletime systemTime,
        ClientFiletime serverStartTime,
        ushort securityBufferOffset,
        ushort securityBufferLength,
        uint negotiateContextOffset,
        ReadOnlyMemory<byte> securityBuffer,
        ReadOnlyMemory<byte> contexts)
    {
        SecurityMode = securityMode;
        Dialect = dialect;
        ContextCount = contextCount;
        ServerGuid = serverGuid;
        Capabilities = capabilities;
        MaxTransactSize = maxTransactSize;
        MaxReadSize = maxReadSize;
        MaxWriteSize = maxWriteSize;
        SystemTime = systemTime;
        ServerStartTime = serverStartTime;
        SecurityBufferOffset = securityBufferOffset;
        SecurityBufferLength = securityBufferLength;
        NegotiateContextOffset = negotiateContextOffset;
        SecurityBuffer = securityBuffer;
        Contexts = contexts;
    }
}

internal readonly record struct ClientSessionSetupResponse
{
    public ushort Flags { get; init; }
    public ushort SecurityBufferOffset { get; init; }
    public ushort SecurityBufferLength { get; init; }
    public ReadOnlyMemory<byte> Token { get; init; }

    public ClientSessionSetupResponse(
        ushort flags,
        ushort securityBufferOffset,
        ushort securityBufferLength,
        ReadOnlyMemory<byte> token)
    {
        Flags = flags;
        SecurityBufferOffset = securityBufferOffset;
        SecurityBufferLength = securityBufferLength;
        Token = token;
    }
}

internal readonly record struct ClientTreeConnectResponse
{
    public byte ShareType { get; init; }
    public uint ShareFlags { get; init; }
    public uint Capabilities { get; init; }
    public uint MaximalAccess { get; init; }

    public ClientTreeConnectResponse(byte shareType, uint shareFlags, uint capabilities, uint maximalAccess)
    {
        ShareType = shareType;
        ShareFlags = shareFlags;
        Capabilities = capabilities;
        MaximalAccess = maximalAccess;
    }
}

internal readonly record struct ClientFileMetadata
{
    public ClientFiletime CreationTime { get; init; }
    public ClientFiletime LastAccessTime { get; init; }
    public ClientFiletime LastWriteTime { get; init; }
    public ClientFiletime ChangeTime { get; init; }
    public long AllocationSize { get; init; }
    public long EndOfFile { get; init; }
    public uint FileAttributes { get; init; }

    public ClientFileMetadata(
        ClientFiletime creationTime,
        ClientFiletime lastAccessTime,
        ClientFiletime lastWriteTime,
        ClientFiletime changeTime,
        long allocationSize,
        long endOfFile,
        uint fileAttributes)
    {
        CreationTime = creationTime;
        LastAccessTime = lastAccessTime;
        LastWriteTime = lastWriteTime;
        ChangeTime = changeTime;
        AllocationSize = allocationSize;
        EndOfFile = endOfFile;
        FileAttributes = fileAttributes;
    }

    internal SmbFileStat Stat(string name, SmbFileStat.TimestampZone? zone = null) =>
        new ClientFileBasicInformation(CreationTime, LastAccessTime, LastWriteTime, ChangeTime, FileAttributes)
            .Stat(name, EndOfFile, AllocationSize, zone);
}

internal readonly record struct ClientCreateResponse
{
    public byte OplockLevel { get; init; }
    public byte Flags { get; init; }
    public uint CreateAction { get; init; }
    public ClientFileMetadata Metadata { get; init; }
    public WireId FileId { get; init; }
    public uint CreateContextsOffset { get; init; }
    public uint CreateContextsLength { get; init; }
    public ReadOnlyMemory<byte> Contexts { get; init; }

    public ClientCreateResponse(
        byte oplockLevel,
        byte flags,
        uint createAction,
        ClientFileMetadata metadata,
        WireId fileId,
        uint createContextsOffset,
        uint createContextsLength,
        ReadOnlyMemory<byte> contexts)
    {
        OplockLevel = oplockLevel;
        Flags = flags;
        CreateAction = createAction;
        Metadata = metadata;
        FileId = fileId;
        CreateContextsOffset = createContextsOffset;
        CreateContextsLength = createContextsLength;
        Contexts = contexts;
    }
}

internal readonly record struct ClientCloseResponse
{
    public ushort Flags { get; init; }
    public ClientFileMetadata Metadata { get; init; }

    public ClientCloseResponse(ushort flags, ClientFileMetadata metadata)
    {
        Flags = flags;
        Metadata = metadata;
    }
}

internal readonly record struct ClientReadResponse
{
    public byte Offset { get; init; }
    public uint Length { get; init; }
    public uint Remaining { get; init; }
    public ReadOnlyMemory<byte> Data { get; init; }

    public ClientReadResponse(byte offset, uint length, uint remaining, ReadOnlyMemory<byte> data)
    {
        Offset = offset;
        Length = length;
        Remaining = remaining;
        Data = data;
    }
}

internal readonly record struct ClientWriteResponse
{
    public uint Count { get; init; }
    public uint Remaining { get; init; }
    public ushort ChannelInfoOffset { get; init; }
    public ushort ChannelInfoLength { get; init; }

    public ClientWriteResponse(uint count, uint remaining, ushort channelInfoOffset, ushort channelInfoLength)
    {
        Count = count;
        Remaining = remaining;
        ChannelInfoOffset = channelInfoOffset;
        ChannelInfoLength = channelInfoLength;
    }
}

internal readonly record struct ClientIoctlResponse
{
    public uint ControlCode { get; init; }
    public WireId FileId { get; init; }
    public uint InputOffset { get; init; }
    public uint InputCount { get; init; }
    public uint OutputOffset { get; init; }
    public uint OutputCount { get; init; }
    public uint Flags { get; init; }
    public ReadOnlyMemory<byte> Input { get; init; }
    public ReadOnlyMemory<byte> Output { get; init; }

    public ClientIoctlResponse(
        uint controlCode,
        WireId fileId,
        uint inputOffset,
        uint inputCount,
        uint outputOffset,
        uint outputCount,
        uint flags,
        ReadOnlyMemory<byte> input,
        ReadOnlyMemory<byte> output)
    {
        ControlCode = controlCode;
        FileId = fileId;
        InputOffset = inputOffset;
        InputCount = inputCount;
        OutputOffset = outputOffset;
        OutputCount = outputCount;
        Flags = flags;
        Input = input;
        Output = output;
    }
}
