using Smb.Wire;
using static Smb.Client.ClientMetadataWire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

namespace Smb.Client;

internal static class ClientRequestWire
{
    internal const int DataFileIdOffset = 16;
    internal const int DirectoryFileIdOffset = 8;
    internal const int IoctlFileIdOffset = 8;
    internal const int QueryInfoFileIdOffset = 24;
    internal const int SetInfoFileIdOffset = 16;

    internal static byte[] EncodeEmpty(ushort command)
    {
        if (command is not (CmdLogoff or CmdTreeDisconnect or CmdCancel))
            throw new ArgumentOutOfRangeException(nameof(command));
        var packet = Request(4, 4);
        new ClientRequestHeader(command).EncodeAt(packet);
        return packet;
    }

    internal static void DecodeEmpty(ushort command, ReadOnlySpan<byte> body)
    {
        var format = command switch
        {
            CmdLogoff => "logoff request",
            CmdTreeDisconnect => "tree disconnect request",
            CmdCancel => "cancel request",
            _ => throw new ArgumentOutOfRangeException(nameof(command)),
        };
        Check(body, 4, 4, format);
    }

    internal static byte[] EncodeFlush(WireId fileId) =>
        ClientFileWire.WithId(24, 24, 8, fileId);

    internal static WireId DecodeFlush(ReadOnlySpan<byte> body)
    {
        Check(body, 24, 24, "flush request");
        return new WireId(body[8..24]);
    }

    internal static ClientCreateRequest DecodeCreate(ReadOnlyMemory<byte> body)
    {
        const string format = "create request";
        var bytes = body.Span;
        Check(bytes, 56, 57, format);
        var nameOffset = U16(bytes[44..]);
        var nameLength = U16(bytes[46..]);
        var contextsOffset = U32(bytes[48..]);
        var contextsLength = U32(bytes[52..]);
        if (((nameOffset | contextsOffset) & 7) != 0)
            throw Broken(format);
        var name = Utf16(Buffer(body, nameOffset, nameLength, 56, format).Span);
        var contexts = Buffer(body, contextsOffset, contextsLength, 56, format);
        return new ClientCreateRequest(bytes[2], bytes[3], U32(bytes[4..]), U64(bytes[8..]),
            U32(bytes[24..]), U32(bytes[28..]), U32(bytes[32..]), U32(bytes[36..]), U32(bytes[40..]),
            nameOffset, nameLength, contextsOffset, contextsLength, name, contexts);
    }

    internal static byte[] EncodeCreate(ClientCreateRequest fields, IReadOnlyList<ReadOnlyMemory<byte>>? contexts)
    {
        var size = ContextListLength(56 + Utf16ByteCount(fields.Name), contexts);
        var packet = new byte[HeaderSize + Math.Max(57, size)];
        EncodeCreate(packet.Body(), fields, contexts);
        return packet;
    }

    internal static void EncodeCreate(Span<byte> bytes, ClientCreateRequest fields,
        IReadOnlyList<ReadOnlyMemory<byte>>? contexts)
    {
        Put16(bytes, 57);
        bytes[2] = fields.SecurityFlags;
        bytes[3] = fields.RequestedOplockLevel;
        Put32(bytes[4..], fields.ImpersonationLevel);
        Put64(bytes[8..], fields.SmbCreateFlags);
        Put32(bytes[24..], fields.DesiredAccess);
        Put32(bytes[28..], fields.FileAttributes);
        Put32(bytes[32..], fields.ShareAccess);
        Put32(bytes[36..], fields.CreateDisposition);
        Put32(bytes[40..], fields.CreateOptions);
        var nameLength = Utf16(fields.Name, bytes[56..]);
        Put16(bytes[44..], HeaderSize + 56);
        Put16(bytes[46..], checked((ushort)nameLength));
        WriteCreateContexts(bytes, 56 + nameLength, 48, contexts);
    }

    internal static byte[] EncodeRead(ClientReadRequest fields, ReadOnlySpan<byte> channelInformation)
    {
        var packet = ClientFileWire.WithId(49, 48 + Math.Max(1, channelInformation.Length), DataFileIdOffset, fields.FileId);
        var bytes = packet.Body();
        bytes[2] = fields.Padding;
        bytes[3] = fields.Flags;
        Put32(bytes[4..], fields.Length);
        Put64(bytes[8..], fields.Offset);
        Put32(bytes[32..], fields.MinimumCount);
        Put32(bytes[36..], fields.Channel);
        Put32(bytes[40..], fields.RemainingBytes);
        if (!channelInformation.IsEmpty)
        {
            Put16(bytes[44..], HeaderSize + 48);
            Put16(bytes[46..], checked((ushort)channelInformation.Length));
            channelInformation.CopyTo(bytes[48..]);
        }
        return packet;
    }

    internal static ClientReadRequest DecodeRead(ReadOnlySpan<byte> bytes)
    {
        const string format = "read request";
        Check(bytes, 48, 49, format);
        var offset = U16(bytes[44..]);
        var length = U16(bytes[46..]);
        // The reference compares the header-relative channel offset against the body length.
        Need(bytes, unchecked((ushort)(offset + length)), format);
        return new ClientReadRequest(bytes[2], bytes[3], U32(bytes[4..]), U64(bytes[8..]), new WireId(bytes[16..32]),
            U32(bytes[32..]), U32(bytes[36..]), U32(bytes[40..]), offset, length);
    }

    internal static byte[] EncodeWritePrefix(ClientWriteRequest fields, ReadOnlySpan<byte> channelInformation)
    {
        var packet = ClientFileWire.WithId(49, 48 + channelInformation.Length, DataFileIdOffset, fields.FileId);
        var bytes = packet.Body();
        Put16(bytes[2..], checked((ushort)packet.Length));
        Put32(bytes[4..], fields.Length);
        Put64(bytes[8..], fields.Offset);
        Put32(bytes[32..], fields.Channel);
        Put32(bytes[36..], fields.RemainingBytes);
        if (!channelInformation.IsEmpty)
        {
            Put16(bytes[40..], HeaderSize + 48);
            Put16(bytes[42..], checked((ushort)channelInformation.Length));
            channelInformation.CopyTo(bytes[48..]);
        }
        Put32(bytes[44..], fields.Flags);
        return packet;
    }

    internal static byte[] EncodeWrite(ClientWriteRequest fields, ReadOnlySpan<byte> channelInformation, ReadOnlySpan<byte> data)
    {
        var prefix = EncodeWritePrefix(fields with { Length = (uint)data.Length }, channelInformation);
        var packet = new byte[prefix.Length + Math.Max(data.Length, channelInformation.IsEmpty ? 1 : 0)];
        prefix.CopyTo(packet, 0);
        data.CopyTo(packet.AsSpan(prefix.Length));
        return packet;
    }

    internal static ClientWriteRequest DecodeWrite(ReadOnlyMemory<byte> body)
    {
        const string format = "write request";
        var bytes = body.Span;
        Check(bytes, 48, 49, format);
        var dataOffset = U16(bytes[2..]);
        var dataLength = U32(bytes[4..]);
        var channelOffset = U16(bytes[40..]);
        var channelLength = U16(bytes[42..]);
        var channelInformation = Buffer(body, channelOffset, channelLength, 48, format);
        var data = Buffer(body, dataOffset, dataLength, 48, format);
        return new ClientWriteRequest(dataOffset, dataLength, U64(bytes[8..]), new WireId(bytes[16..32]), U32(bytes[32..]),
            U32(bytes[36..]), channelOffset, channelLength, U32(bytes[44..]), channelInformation, data);
    }

    internal static byte[] EncodeIoctl(ClientIoctlRequest fields)
    {
        var packet = ClientFileWire.WithId(57, 56 + Math.Max(1, fields.Input.Length), IoctlFileIdOffset, fields.FileId);
        var bytes = packet.Body();
        Put32(bytes[4..], fields.ControlCode);
        if (!fields.Input.IsEmpty)
        {
            Put32(bytes[24..], HeaderSize + 56);
            Put32(bytes[28..], (uint)fields.Input.Length);
            fields.Input.Span.CopyTo(bytes[56..]);
        }
        Put32(bytes[32..], fields.MaxInputResponse);
        Put32(bytes[36..], fields.OutputOffset);
        Put32(bytes[40..], fields.OutputCount);
        Put32(bytes[44..], fields.MaxOutputResponse);
        Put32(bytes[48..], fields.Flags);
        return packet;
    }

    internal static ClientIoctlRequest DecodeIoctl(ReadOnlyMemory<byte> body)
    {
        const string format = "ioctl request";
        var bytes = body.Span;
        Check(bytes, 56, 57, format);
        var inputOffset = U32(bytes[24..]);
        var inputCount = U32(bytes[28..]);
        var input = Buffer(body, inputOffset, inputCount, 56, format);
        return new ClientIoctlRequest(U32(bytes[4..]), new WireId(bytes[8..24]), inputOffset, inputCount, U32(bytes[32..]),
            U32(bytes[36..]), U32(bytes[40..]), U32(bytes[44..]), U32(bytes[48..]), input);
    }

    internal static byte[] EncodeQueryInfo(ClientQueryInfoRequest fields)
    {
        var packet = ClientFileWire.WithId(41, 40 + Math.Max(1, fields.Input.Length), QueryInfoFileIdOffset, fields.FileId);
        var bytes = packet.Body();
        bytes[2] = fields.InfoType;
        bytes[3] = fields.FileInfoClass;
        Put32(bytes[4..], fields.OutputBufferLength);
        if (!fields.Input.IsEmpty)
        {
            Put16(bytes[8..], HeaderSize + 40);
            Put32(bytes[12..], (uint)fields.Input.Length);
            fields.Input.Span.CopyTo(bytes[40..]);
        }
        Put32(bytes[16..], fields.AdditionalInformation);
        Put32(bytes[20..], fields.Flags);
        return packet;
    }

    internal static ClientQueryInfoRequest DecodeQueryInfo(ReadOnlyMemory<byte> body)
    {
        const string format = "query info request";
        var bytes = body.Span;
        Check(bytes, 40, 41, format);
        var inputOffset = U16(bytes[8..]);
        var inputCount = U32(bytes[12..]);
        var input = Buffer(body, inputOffset, inputCount, 40, format);
        return new ClientQueryInfoRequest(bytes[2], bytes[3], U32(bytes[4..]), inputOffset, inputCount, U32(bytes[16..]), U32(bytes[20..]),
            new WireId(bytes[24..40]), input);
    }

    internal static byte[] EncodeSetInfo(ClientSetInfoRequest fields)
    {
        var packet = ClientFileWire.WithId(33, 32 + Math.Max(1, fields.Input.Length), SetInfoFileIdOffset, fields.FileId);
        var bytes = packet.Body();
        bytes[2] = fields.InfoType;
        bytes[3] = fields.FileInfoClass;
        if (!fields.Input.IsEmpty)
        {
            Put32(bytes[4..], (uint)fields.Input.Length);
            Put16(bytes[8..], HeaderSize + 32);
            fields.Input.Span.CopyTo(bytes[32..]);
        }
        Put32(bytes[12..], fields.AdditionalInformation);
        return packet;
    }

    internal static ClientSetInfoRequest DecodeSetInfo(ReadOnlyMemory<byte> body)
    {
        const string format = "set info request";
        var bytes = body.Span;
        Check(bytes, 32, 33, format);
        var inputLength = U32(bytes[4..]);
        var inputOffset = U16(bytes[8..]);
        return new ClientSetInfoRequest(bytes[2], bytes[3], inputLength, inputOffset, U32(bytes[12..]), new WireId(bytes[16..32]),
            Buffer(body, inputOffset, inputLength, 32, format));
    }

    internal static byte[] EncodeSessionSetup(byte flags, byte securityMode, uint capabilities, uint channel,
        ulong previousSessionId, ReadOnlySpan<byte> token)
    {
        var packet = Request(25, 24 + Math.Max(1, token.Length));
        var bytes = packet.Body();
        bytes[2] = flags;
        bytes[3] = securityMode;
        Put32(bytes[4..], capabilities);
        Put32(bytes[8..], channel);
        Put16(bytes[12..], HeaderSize + 24);
        Put16(bytes[14..], checked((ushort)token.Length));
        Put64(bytes[16..], previousSessionId);
        token.CopyTo(bytes[24..]);
        return packet;
    }

    internal static byte[] EncodeTreeConnect(ushort flags, string path)
    {
        var name = Utf16(path);
        var packet = Request(9, 8 + Math.Max(1, name.Length));
        Put16(packet.Body()[2..], flags);
        Put16(packet.Body()[4..], HeaderSize + 8);
        Put16(packet.Body()[6..], checked((ushort)name.Length));
        name.CopyTo(packet.Body()[8..]);
        return packet;
    }

    internal static byte[] EncodeClose(ushort flags, WireId fileId)
    {
        var packet = ClientFileWire.WithId(24, 24, 8, fileId);
        Put16(packet.Body()[2..], flags);
        return packet;
    }

    internal static byte[] EncodeQueryDirectory(byte fileInformationClass, byte flags,
        uint fileIndex, WireId fileId, uint outputBufferLength, string pattern)
    {
        var name = Utf16(pattern);
        var packet = ClientFileWire.WithId(33, 32 + Math.Max(1, name.Length), DirectoryFileIdOffset, fileId);
        var bytes = packet.Body();
        bytes[2] = fileInformationClass;
        bytes[3] = flags;
        Put32(bytes[4..], fileIndex);
        Put16(bytes[24..], HeaderSize + 32);
        Put16(bytes[26..], checked((ushort)name.Length));
        Put32(bytes[28..], outputBufferLength);
        name.CopyTo(bytes[32..]);
        return packet;
    }

    internal static ClientSessionSetupRequest DecodeSessionSetup(ReadOnlyMemory<byte> body)
    {
        const string format = "session setup request";
        var bytes = body.Span;
        Check(bytes, 24, 25, format);
        var offset = U16(bytes[12..]);
        var length = U16(bytes[14..]);
        return new ClientSessionSetupRequest(bytes[2], bytes[3], U32(bytes[4..]), U32(bytes[8..]), offset, length, U64(bytes[16..]),
            Buffer(body, offset, length, 24, format));
    }
}

internal readonly record struct ClientRequestHeader
{
    public ushort Command { get; init; }
    public ushort CreditCharge { get; init; }
    public ushort Credit { get; init; }
    public uint Flags { get; init; }
    public ulong MessageId { get; init; }
    public uint TreeId { get; init; }
    public ulong SessionId { get; init; }
    public ushort ChannelSequence { get; init; }
    public uint Status { get; init; }
    public ulong AsyncId { get; init; }

    public ClientRequestHeader(
        ushort command,
        ushort creditCharge = 0,
        ushort credit = 0,
        uint flags = 0,
        ulong messageId = 0,
        uint treeId = 0,
        ulong sessionId = 0,
        ushort channelSequence = 0,
        uint status = 0,
        ulong asyncId = 0)
    {
        Command = command;
        CreditCharge = creditCharge;
        Credit = credit;
        Flags = flags;
        MessageId = messageId;
        TreeId = treeId;
        SessionId = sessionId;
        ChannelSequence = channelSequence;
        Status = status;
        AsyncId = asyncId;
    }

    internal void EncodeAt(Span<byte> packet)
    {
        SMB2ProtocolId.CopyTo(packet[..4]);
        Put16(packet[4..6], HeaderSize);
        Put16(packet[6..8], CreditCharge);
        // The pinned request encoder gives populated fields precedence even with the async flag set.
        Put32(packet[8..12], ChannelSequence != 0 ? ChannelSequence : Status);
        Put16(packet[12..14], Command);
        Put16(packet[14..16], Credit);
        Put32(packet[16..20], Flags);
        packet[20..24].Clear();
        Put64(packet[24..32], MessageId);
        Put64(packet[32..40], TreeId != 0 ? (ulong)TreeId << 32 : AsyncId);
        Put64(packet[40..48], SessionId);
        packet[48..64].Clear();
    }
}

internal readonly record struct ClientCreateRequest
{
    public byte SecurityFlags { get; init; }
    public byte RequestedOplockLevel { get; init; }
    public uint ImpersonationLevel { get; init; }
    public ulong SmbCreateFlags { get; init; }
    public uint DesiredAccess { get; init; }
    public uint FileAttributes { get; init; }
    public uint ShareAccess { get; init; }
    public uint CreateDisposition { get; init; }
    public uint CreateOptions { get; init; }
    public ushort NameOffset { get; init; }
    public ushort NameLength { get; init; }
    public uint CreateContextsOffset { get; init; }
    public uint CreateContextsLength { get; init; }
    public string Name { get; init; }
    public ReadOnlyMemory<byte> Contexts { get; init; }

    public ClientCreateRequest(
        byte securityFlags,
        byte requestedOplockLevel,
        uint impersonationLevel,
        ulong smbCreateFlags,
        uint desiredAccess,
        uint fileAttributes,
        uint shareAccess,
        uint createDisposition,
        uint createOptions,
        ushort nameOffset,
        ushort nameLength,
        uint createContextsOffset,
        uint createContextsLength,
        string name,
        ReadOnlyMemory<byte> contexts)
    {
        SecurityFlags = securityFlags;
        RequestedOplockLevel = requestedOplockLevel;
        ImpersonationLevel = impersonationLevel;
        SmbCreateFlags = smbCreateFlags;
        DesiredAccess = desiredAccess;
        FileAttributes = fileAttributes;
        ShareAccess = shareAccess;
        CreateDisposition = createDisposition;
        CreateOptions = createOptions;
        NameOffset = nameOffset;
        NameLength = nameLength;
        CreateContextsOffset = createContextsOffset;
        CreateContextsLength = createContextsLength;
        Name = name;
        Contexts = contexts;
    }
}

internal readonly record struct ClientReadRequest
{
    public byte Padding { get; init; }
    public byte Flags { get; init; }
    public uint Length { get; init; }
    public ulong Offset { get; init; }
    public WireId FileId { get; init; }
    public uint MinimumCount { get; init; }
    public uint Channel { get; init; }
    public uint RemainingBytes { get; init; }
    public ushort ChannelInfoOffset { get; init; }
    public ushort ChannelInfoLength { get; init; }

    public ClientReadRequest(
        byte padding,
        byte flags,
        uint length,
        ulong offset,
        WireId fileId,
        uint minimumCount,
        uint channel,
        uint remainingBytes,
        ushort channelInfoOffset,
        ushort channelInfoLength)
    {
        Padding = padding;
        Flags = flags;
        Length = length;
        Offset = offset;
        FileId = fileId;
        MinimumCount = minimumCount;
        Channel = channel;
        RemainingBytes = remainingBytes;
        ChannelInfoOffset = channelInfoOffset;
        ChannelInfoLength = channelInfoLength;
    }
}

internal readonly record struct ClientWriteRequest
{
    public ushort DataOffset { get; init; }
    public uint Length { get; init; }
    public ulong Offset { get; init; }
    public WireId FileId { get; init; }
    public uint Channel { get; init; }
    public uint RemainingBytes { get; init; }
    public ushort ChannelInfoOffset { get; init; }
    public ushort ChannelInfoLength { get; init; }
    public uint Flags { get; init; }
    public ReadOnlyMemory<byte> ChannelInformation { get; init; }
    public ReadOnlyMemory<byte> Data { get; init; }

    public ClientWriteRequest(
        ushort dataOffset,
        uint length,
        ulong offset,
        WireId fileId,
        uint channel,
        uint remainingBytes,
        ushort channelInfoOffset,
        ushort channelInfoLength,
        uint flags,
        ReadOnlyMemory<byte> channelInformation,
        ReadOnlyMemory<byte> data)
    {
        DataOffset = dataOffset;
        Length = length;
        Offset = offset;
        FileId = fileId;
        Channel = channel;
        RemainingBytes = remainingBytes;
        ChannelInfoOffset = channelInfoOffset;
        ChannelInfoLength = channelInfoLength;
        Flags = flags;
        ChannelInformation = channelInformation;
        Data = data;
    }
}

internal readonly record struct ClientIoctlRequest
{
    public uint ControlCode { get; init; }
    public WireId FileId { get; init; }
    public uint InputOffset { get; init; }
    public uint InputCount { get; init; }
    public uint MaxInputResponse { get; init; }
    public uint OutputOffset { get; init; }
    public uint OutputCount { get; init; }
    public uint MaxOutputResponse { get; init; }
    public uint Flags { get; init; }
    public ReadOnlyMemory<byte> Input { get; init; }

    public ClientIoctlRequest(
        uint controlCode,
        WireId fileId,
        uint inputOffset,
        uint inputCount,
        uint maxInputResponse,
        uint outputOffset,
        uint outputCount,
        uint maxOutputResponse,
        uint flags,
        ReadOnlyMemory<byte> input)
    {
        ControlCode = controlCode;
        FileId = fileId;
        InputOffset = inputOffset;
        InputCount = inputCount;
        MaxInputResponse = maxInputResponse;
        OutputOffset = outputOffset;
        OutputCount = outputCount;
        MaxOutputResponse = maxOutputResponse;
        Flags = flags;
        Input = input;
    }
}

internal readonly record struct ClientQueryInfoRequest
{
    public byte InfoType { get; init; }
    public byte FileInfoClass { get; init; }
    public uint OutputBufferLength { get; init; }
    public ushort InputBufferOffset { get; init; }
    public uint InputBufferLength { get; init; }
    public uint AdditionalInformation { get; init; }
    public uint Flags { get; init; }
    public WireId FileId { get; init; }
    public ReadOnlyMemory<byte> Input { get; init; }

    public ClientQueryInfoRequest(
        byte infoType,
        byte fileInfoClass,
        uint outputBufferLength,
        ushort inputBufferOffset,
        uint inputBufferLength,
        uint additionalInformation,
        uint flags,
        WireId fileId,
        ReadOnlyMemory<byte> input)
    {
        InfoType = infoType;
        FileInfoClass = fileInfoClass;
        OutputBufferLength = outputBufferLength;
        InputBufferOffset = inputBufferOffset;
        InputBufferLength = inputBufferLength;
        AdditionalInformation = additionalInformation;
        Flags = flags;
        FileId = fileId;
        Input = input;
    }
}

internal readonly record struct ClientSetInfoRequest
{
    public byte InfoType { get; init; }
    public byte FileInfoClass { get; init; }
    public uint BufferLength { get; init; }
    public ushort BufferOffset { get; init; }
    public uint AdditionalInformation { get; init; }
    public WireId FileId { get; init; }
    public ReadOnlyMemory<byte> Input { get; init; }

    public ClientSetInfoRequest(
        byte infoType,
        byte fileInfoClass,
        uint bufferLength,
        ushort bufferOffset,
        uint additionalInformation,
        WireId fileId,
        ReadOnlyMemory<byte> input)
    {
        InfoType = infoType;
        FileInfoClass = fileInfoClass;
        BufferLength = bufferLength;
        BufferOffset = bufferOffset;
        AdditionalInformation = additionalInformation;
        FileId = fileId;
        Input = input;
    }
}

internal readonly record struct ClientSessionSetupRequest
{
    public byte Flags { get; init; }
    public byte SecurityMode { get; init; }
    public uint Capabilities { get; init; }
    public uint Channel { get; init; }
    public ushort SecurityBufferOffset { get; init; }
    public ushort SecurityBufferLength { get; init; }
    public ulong PreviousSessionId { get; init; }
    public ReadOnlyMemory<byte> SecurityBuffer { get; init; }

    public ClientSessionSetupRequest(
        byte flags,
        byte securityMode,
        uint capabilities,
        uint channel,
        ushort securityBufferOffset,
        ushort securityBufferLength,
        ulong previousSessionId,
        ReadOnlyMemory<byte> securityBuffer)
    {
        Flags = flags;
        SecurityMode = securityMode;
        Capabilities = capabilities;
        Channel = channel;
        SecurityBufferOffset = securityBufferOffset;
        SecurityBufferLength = securityBufferLength;
        PreviousSessionId = previousSessionId;
        SecurityBuffer = securityBuffer;
    }
}
