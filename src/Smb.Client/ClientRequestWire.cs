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
            _ => throw new ArgumentOutOfRangeException(nameof(command))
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
        ushort Command,
        ushort CreditCharge = 0,
        ushort Credit = 0,
        uint Flags = 0,
        ulong MessageId = 0,
        uint TreeId = 0,
        ulong SessionId = 0,
        ushort ChannelSequence = 0,
        uint Status = 0,
        ulong AsyncId = 0)
    {
        this.Command = Command;
        this.CreditCharge = CreditCharge;
        this.Credit = Credit;
        this.Flags = Flags;
        this.MessageId = MessageId;
        this.TreeId = TreeId;
        this.SessionId = SessionId;
        this.ChannelSequence = ChannelSequence;
        this.Status = Status;
        this.AsyncId = AsyncId;
    }

    public void Deconstruct(
        out ushort Command,
        out ushort CreditCharge,
        out ushort Credit,
        out uint Flags,
        out ulong MessageId,
        out uint TreeId,
        out ulong SessionId,
        out ushort ChannelSequence,
        out uint Status,
        out ulong AsyncId)
    {
        Command = this.Command;
        CreditCharge = this.CreditCharge;
        Credit = this.Credit;
        Flags = this.Flags;
        MessageId = this.MessageId;
        TreeId = this.TreeId;
        SessionId = this.SessionId;
        ChannelSequence = this.ChannelSequence;
        Status = this.Status;
        AsyncId = this.AsyncId;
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
        byte SecurityFlags,
        byte RequestedOplockLevel,
        uint ImpersonationLevel,
        ulong SmbCreateFlags,
        uint DesiredAccess,
        uint FileAttributes,
        uint ShareAccess,
        uint CreateDisposition,
        uint CreateOptions,
        ushort NameOffset,
        ushort NameLength,
        uint CreateContextsOffset,
        uint CreateContextsLength,
        string Name,
        ReadOnlyMemory<byte> Contexts)
    {
        this.SecurityFlags = SecurityFlags;
        this.RequestedOplockLevel = RequestedOplockLevel;
        this.ImpersonationLevel = ImpersonationLevel;
        this.SmbCreateFlags = SmbCreateFlags;
        this.DesiredAccess = DesiredAccess;
        this.FileAttributes = FileAttributes;
        this.ShareAccess = ShareAccess;
        this.CreateDisposition = CreateDisposition;
        this.CreateOptions = CreateOptions;
        this.NameOffset = NameOffset;
        this.NameLength = NameLength;
        this.CreateContextsOffset = CreateContextsOffset;
        this.CreateContextsLength = CreateContextsLength;
        this.Name = Name;
        this.Contexts = Contexts;
    }

    public void Deconstruct(
        out byte SecurityFlags,
        out byte RequestedOplockLevel,
        out uint ImpersonationLevel,
        out ulong SmbCreateFlags,
        out uint DesiredAccess,
        out uint FileAttributes,
        out uint ShareAccess,
        out uint CreateDisposition,
        out uint CreateOptions,
        out ushort NameOffset,
        out ushort NameLength,
        out uint CreateContextsOffset,
        out uint CreateContextsLength,
        out string Name,
        out ReadOnlyMemory<byte> Contexts)
    {
        SecurityFlags = this.SecurityFlags;
        RequestedOplockLevel = this.RequestedOplockLevel;
        ImpersonationLevel = this.ImpersonationLevel;
        SmbCreateFlags = this.SmbCreateFlags;
        DesiredAccess = this.DesiredAccess;
        FileAttributes = this.FileAttributes;
        ShareAccess = this.ShareAccess;
        CreateDisposition = this.CreateDisposition;
        CreateOptions = this.CreateOptions;
        NameOffset = this.NameOffset;
        NameLength = this.NameLength;
        CreateContextsOffset = this.CreateContextsOffset;
        CreateContextsLength = this.CreateContextsLength;
        Name = this.Name;
        Contexts = this.Contexts;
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
        byte Padding,
        byte Flags,
        uint Length,
        ulong Offset,
        WireId FileId,
        uint MinimumCount,
        uint Channel,
        uint RemainingBytes,
        ushort ChannelInfoOffset,
        ushort ChannelInfoLength)
    {
        this.Padding = Padding;
        this.Flags = Flags;
        this.Length = Length;
        this.Offset = Offset;
        this.FileId = FileId;
        this.MinimumCount = MinimumCount;
        this.Channel = Channel;
        this.RemainingBytes = RemainingBytes;
        this.ChannelInfoOffset = ChannelInfoOffset;
        this.ChannelInfoLength = ChannelInfoLength;
    }

    public void Deconstruct(
        out byte Padding,
        out byte Flags,
        out uint Length,
        out ulong Offset,
        out WireId FileId,
        out uint MinimumCount,
        out uint Channel,
        out uint RemainingBytes,
        out ushort ChannelInfoOffset,
        out ushort ChannelInfoLength)
    {
        Padding = this.Padding;
        Flags = this.Flags;
        Length = this.Length;
        Offset = this.Offset;
        FileId = this.FileId;
        MinimumCount = this.MinimumCount;
        Channel = this.Channel;
        RemainingBytes = this.RemainingBytes;
        ChannelInfoOffset = this.ChannelInfoOffset;
        ChannelInfoLength = this.ChannelInfoLength;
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
        ushort DataOffset,
        uint Length,
        ulong Offset,
        WireId FileId,
        uint Channel,
        uint RemainingBytes,
        ushort ChannelInfoOffset,
        ushort ChannelInfoLength,
        uint Flags,
        ReadOnlyMemory<byte> ChannelInformation,
        ReadOnlyMemory<byte> Data)
    {
        this.DataOffset = DataOffset;
        this.Length = Length;
        this.Offset = Offset;
        this.FileId = FileId;
        this.Channel = Channel;
        this.RemainingBytes = RemainingBytes;
        this.ChannelInfoOffset = ChannelInfoOffset;
        this.ChannelInfoLength = ChannelInfoLength;
        this.Flags = Flags;
        this.ChannelInformation = ChannelInformation;
        this.Data = Data;
    }

    public void Deconstruct(
        out ushort DataOffset,
        out uint Length,
        out ulong Offset,
        out WireId FileId,
        out uint Channel,
        out uint RemainingBytes,
        out ushort ChannelInfoOffset,
        out ushort ChannelInfoLength,
        out uint Flags,
        out ReadOnlyMemory<byte> ChannelInformation,
        out ReadOnlyMemory<byte> Data)
    {
        DataOffset = this.DataOffset;
        Length = this.Length;
        Offset = this.Offset;
        FileId = this.FileId;
        Channel = this.Channel;
        RemainingBytes = this.RemainingBytes;
        ChannelInfoOffset = this.ChannelInfoOffset;
        ChannelInfoLength = this.ChannelInfoLength;
        Flags = this.Flags;
        ChannelInformation = this.ChannelInformation;
        Data = this.Data;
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
        uint ControlCode,
        WireId FileId,
        uint InputOffset,
        uint InputCount,
        uint MaxInputResponse,
        uint OutputOffset,
        uint OutputCount,
        uint MaxOutputResponse,
        uint Flags,
        ReadOnlyMemory<byte> Input)
    {
        this.ControlCode = ControlCode;
        this.FileId = FileId;
        this.InputOffset = InputOffset;
        this.InputCount = InputCount;
        this.MaxInputResponse = MaxInputResponse;
        this.OutputOffset = OutputOffset;
        this.OutputCount = OutputCount;
        this.MaxOutputResponse = MaxOutputResponse;
        this.Flags = Flags;
        this.Input = Input;
    }

    public void Deconstruct(
        out uint ControlCode,
        out WireId FileId,
        out uint InputOffset,
        out uint InputCount,
        out uint MaxInputResponse,
        out uint OutputOffset,
        out uint OutputCount,
        out uint MaxOutputResponse,
        out uint Flags,
        out ReadOnlyMemory<byte> Input)
    {
        ControlCode = this.ControlCode;
        FileId = this.FileId;
        InputOffset = this.InputOffset;
        InputCount = this.InputCount;
        MaxInputResponse = this.MaxInputResponse;
        OutputOffset = this.OutputOffset;
        OutputCount = this.OutputCount;
        MaxOutputResponse = this.MaxOutputResponse;
        Flags = this.Flags;
        Input = this.Input;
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
        byte InfoType,
        byte FileInfoClass,
        uint OutputBufferLength,
        ushort InputBufferOffset,
        uint InputBufferLength,
        uint AdditionalInformation,
        uint Flags,
        WireId FileId,
        ReadOnlyMemory<byte> Input)
    {
        this.InfoType = InfoType;
        this.FileInfoClass = FileInfoClass;
        this.OutputBufferLength = OutputBufferLength;
        this.InputBufferOffset = InputBufferOffset;
        this.InputBufferLength = InputBufferLength;
        this.AdditionalInformation = AdditionalInformation;
        this.Flags = Flags;
        this.FileId = FileId;
        this.Input = Input;
    }

    public void Deconstruct(
        out byte InfoType,
        out byte FileInfoClass,
        out uint OutputBufferLength,
        out ushort InputBufferOffset,
        out uint InputBufferLength,
        out uint AdditionalInformation,
        out uint Flags,
        out WireId FileId,
        out ReadOnlyMemory<byte> Input)
    {
        InfoType = this.InfoType;
        FileInfoClass = this.FileInfoClass;
        OutputBufferLength = this.OutputBufferLength;
        InputBufferOffset = this.InputBufferOffset;
        InputBufferLength = this.InputBufferLength;
        AdditionalInformation = this.AdditionalInformation;
        Flags = this.Flags;
        FileId = this.FileId;
        Input = this.Input;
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
        byte InfoType,
        byte FileInfoClass,
        uint BufferLength,
        ushort BufferOffset,
        uint AdditionalInformation,
        WireId FileId,
        ReadOnlyMemory<byte> Input)
    {
        this.InfoType = InfoType;
        this.FileInfoClass = FileInfoClass;
        this.BufferLength = BufferLength;
        this.BufferOffset = BufferOffset;
        this.AdditionalInformation = AdditionalInformation;
        this.FileId = FileId;
        this.Input = Input;
    }

    public void Deconstruct(
        out byte InfoType,
        out byte FileInfoClass,
        out uint BufferLength,
        out ushort BufferOffset,
        out uint AdditionalInformation,
        out WireId FileId,
        out ReadOnlyMemory<byte> Input)
    {
        InfoType = this.InfoType;
        FileInfoClass = this.FileInfoClass;
        BufferLength = this.BufferLength;
        BufferOffset = this.BufferOffset;
        AdditionalInformation = this.AdditionalInformation;
        FileId = this.FileId;
        Input = this.Input;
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
        byte Flags,
        byte SecurityMode,
        uint Capabilities,
        uint Channel,
        ushort SecurityBufferOffset,
        ushort SecurityBufferLength,
        ulong PreviousSessionId,
        ReadOnlyMemory<byte> SecurityBuffer)
    {
        this.Flags = Flags;
        this.SecurityMode = SecurityMode;
        this.Capabilities = Capabilities;
        this.Channel = Channel;
        this.SecurityBufferOffset = SecurityBufferOffset;
        this.SecurityBufferLength = SecurityBufferLength;
        this.PreviousSessionId = PreviousSessionId;
        this.SecurityBuffer = SecurityBuffer;
    }

    public void Deconstruct(
        out byte Flags,
        out byte SecurityMode,
        out uint Capabilities,
        out uint Channel,
        out ushort SecurityBufferOffset,
        out ushort SecurityBufferLength,
        out ulong PreviousSessionId,
        out ReadOnlyMemory<byte> SecurityBuffer)
    {
        Flags = this.Flags;
        SecurityMode = this.SecurityMode;
        Capabilities = this.Capabilities;
        Channel = this.Channel;
        SecurityBufferOffset = this.SecurityBufferOffset;
        SecurityBufferLength = this.SecurityBufferLength;
        PreviousSessionId = this.PreviousSessionId;
        SecurityBuffer = this.SecurityBuffer;
    }
}
