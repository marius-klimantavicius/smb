using Smb.Wire;
using static Smb.Client.ClientMetadataWire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

namespace Smb.Client;

internal static class ClientRequestWire
{
    internal static byte[] EncodeEmpty(ushort command)
    {
        if (command is not (CmdLogoff or CmdTreeDisconnect or CmdCancel))
            throw new ArgumentOutOfRangeException(nameof(command));
        byte[] packet = Request(4, 4);
        new ClientRequestHeader(command).EncodeAt(packet);
        return packet;
    }

    internal static void DecodeEmpty(ushort command, ReadOnlySpan<byte> body)
    {
        string format = command switch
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
        return new(body[8..24]);
    }

    internal static ClientCreateRequest DecodeCreate(ReadOnlyMemory<byte> body)
    {
        const string format = "create request";
        ReadOnlySpan<byte> bytes = body.Span;
        Check(bytes, 56, 57, format);
        ushort nameOffset = U16(bytes[44..]);
        ushort nameLength = U16(bytes[46..]);
        uint contextsOffset = U32(bytes[48..]);
        uint contextsLength = U32(bytes[52..]);
        if (((nameOffset | contextsOffset) & 7) != 0)
            throw Broken(format);
        string name = Utf16(Buffer(body, nameOffset, nameLength, 56, format).Span);
        ReadOnlyMemory<byte> contexts = Buffer(body, contextsOffset, contextsLength, 56, format);
        return new(bytes[2], bytes[3], U32(bytes[4..]), U64(bytes[8..]),
            U32(bytes[24..]), U32(bytes[28..]), U32(bytes[32..]), U32(bytes[36..]), U32(bytes[40..]),
            nameOffset, nameLength, contextsOffset, contextsLength, name, contexts);
    }

    internal static byte[] EncodeCreate(ClientCreateRequest fields, IReadOnlyList<ReadOnlyMemory<byte>>? contexts)
    {
        int size = ContextListLength(56 + Utf16ByteCount(fields.Name), contexts);
        byte[] packet = new byte[HeaderSize + Math.Max(57, size)];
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
        int nameLength = Utf16(fields.Name, bytes[56..]);
        Put16(bytes[44..], HeaderSize + 56);
        Put16(bytes[46..], checked((ushort)nameLength));
        WriteCreateContexts(bytes, 56 + nameLength, 48, contexts);
    }

    internal const int DataFileIdOffset = 16;
    internal const int DirectoryFileIdOffset = 8;
    internal const int IoctlFileIdOffset = 8;
    internal const int QueryInfoFileIdOffset = 24;
    internal const int SetInfoFileIdOffset = 16;

    internal static byte[] EncodeRead(ClientReadRequest fields, ReadOnlySpan<byte> channelInformation)
    {
        byte[] packet = ClientFileWire.WithId(49, 48 + Math.Max(1, channelInformation.Length), DataFileIdOffset, fields.FileId);
        Span<byte> bytes = packet.Body();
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
        ushort offset = U16(bytes[44..]);
        ushort length = U16(bytes[46..]);
        // The reference compares the header-relative channel offset against the body length.
        Need(bytes, unchecked((ushort)(offset + length)), format);
        return new(bytes[2], bytes[3], U32(bytes[4..]), U64(bytes[8..]), new(bytes[16..32]),
            U32(bytes[32..]), U32(bytes[36..]), U32(bytes[40..]), offset, length);
    }

    internal static byte[] EncodeWritePrefix(ClientWriteRequest fields, ReadOnlySpan<byte> channelInformation)
    {
        byte[] packet = ClientFileWire.WithId(49, 48 + channelInformation.Length, DataFileIdOffset, fields.FileId);
        Span<byte> bytes = packet.Body();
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
        byte[] prefix = EncodeWritePrefix(fields with { Length = (uint)data.Length }, channelInformation);
        var packet = new byte[prefix.Length + Math.Max(data.Length, channelInformation.IsEmpty ? 1 : 0)];
        prefix.CopyTo(packet, 0);
        data.CopyTo(packet.AsSpan(prefix.Length));
        return packet;
    }

    internal static ClientWriteRequest DecodeWrite(ReadOnlyMemory<byte> body)
    {
        const string format = "write request";
        ReadOnlySpan<byte> bytes = body.Span;
        Check(bytes, 48, 49, format);
        ushort dataOffset = U16(bytes[2..]);
        uint dataLength = U32(bytes[4..]);
        ushort channelOffset = U16(bytes[40..]);
        ushort channelLength = U16(bytes[42..]);
        ReadOnlyMemory<byte> channelInformation = Buffer(body, channelOffset, channelLength, 48, format);
        ReadOnlyMemory<byte> data = Buffer(body, dataOffset, dataLength, 48, format);
        return new(dataOffset, dataLength, U64(bytes[8..]), new(bytes[16..32]), U32(bytes[32..]),
            U32(bytes[36..]), channelOffset, channelLength, U32(bytes[44..]), channelInformation, data);
    }

    internal static byte[] EncodeIoctl(ClientIoctlRequest fields)
    {
        byte[] packet = ClientFileWire.WithId(57, 56 + Math.Max(1, fields.Input.Length), IoctlFileIdOffset, fields.FileId);
        Span<byte> bytes = packet.Body();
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
        ReadOnlySpan<byte> bytes = body.Span;
        Check(bytes, 56, 57, format);
        uint inputOffset = U32(bytes[24..]);
        uint inputCount = U32(bytes[28..]);
        ReadOnlyMemory<byte> input = Buffer(body, inputOffset, inputCount, 56, format);
        return new(U32(bytes[4..]), new(bytes[8..24]), inputOffset, inputCount, U32(bytes[32..]),
            U32(bytes[36..]), U32(bytes[40..]), U32(bytes[44..]), U32(bytes[48..]), input);
    }

    internal static byte[] EncodeQueryInfo(ClientQueryInfoRequest fields)
    {
        byte[] packet = ClientFileWire.WithId(41, 40 + Math.Max(1, fields.Input.Length), QueryInfoFileIdOffset, fields.FileId);
        Span<byte> bytes = packet.Body();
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
        ReadOnlySpan<byte> bytes = body.Span;
        Check(bytes, 40, 41, format);
        ushort inputOffset = U16(bytes[8..]);
        uint inputCount = U32(bytes[12..]);
        ReadOnlyMemory<byte> input = Buffer(body, inputOffset, inputCount, 40, format);
        return new(bytes[2], bytes[3], U32(bytes[4..]), inputOffset, inputCount, U32(bytes[16..]), U32(bytes[20..]),
            new(bytes[24..40]), input);
    }

    internal static byte[] EncodeSetInfo(ClientSetInfoRequest fields)
    {
        byte[] packet = ClientFileWire.WithId(33, 32 + Math.Max(1, fields.Input.Length), SetInfoFileIdOffset, fields.FileId);
        Span<byte> bytes = packet.Body();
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
        ReadOnlySpan<byte> bytes = body.Span;
        Check(bytes, 32, 33, format);
        uint inputLength = U32(bytes[4..]);
        ushort inputOffset = U16(bytes[8..]);
        return new(bytes[2], bytes[3], inputLength, inputOffset, U32(bytes[12..]), new(bytes[16..32]),
            Buffer(body, inputOffset, inputLength, 32, format));
    }

    internal static byte[] EncodeSessionSetup(byte flags, byte securityMode, uint capabilities, uint channel,
        ulong previousSessionId, ReadOnlySpan<byte> token)
    {
        byte[] packet = Request(25, 24 + Math.Max(1, token.Length));
        Span<byte> bytes = packet.Body();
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
        byte[] name = Utf16(path);
        byte[] packet = Request(9, 8 + Math.Max(1, name.Length));
        Put16(packet.Body()[2..], flags);
        Put16(packet.Body()[4..], HeaderSize + 8);
        Put16(packet.Body()[6..], checked((ushort)name.Length));
        name.CopyTo(packet.Body()[8..]);
        return packet;
    }

    internal static byte[] EncodeClose(ushort flags, WireId fileId)
    {
        byte[] packet = ClientFileWire.WithId(24, 24, 8, fileId);
        Put16(packet.Body()[2..], flags);
        return packet;
    }

    internal static byte[] EncodeQueryDirectory(byte fileInformationClass, byte flags,
        uint fileIndex, WireId fileId, uint outputBufferLength, string pattern)
    {
        byte[] name = Utf16(pattern);
        byte[] packet = ClientFileWire.WithId(33, 32 + Math.Max(1, name.Length), DirectoryFileIdOffset, fileId);
        Span<byte> bytes = packet.Body();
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
        ReadOnlySpan<byte> bytes = body.Span;
        Check(bytes, 24, 25, format);
        ushort offset = U16(bytes[12..]);
        ushort length = U16(bytes[14..]);
        return new(bytes[2], bytes[3], U32(bytes[4..]), U32(bytes[8..]), offset, length, U64(bytes[16..]),
            Buffer(body, offset, length, 24, format));
    }
}

internal readonly record struct ClientRequestHeader(ushort Command, ushort CreditCharge = 0, ushort Credit = 0,
    uint Flags = 0, ulong MessageId = 0, uint TreeId = 0, ulong SessionId = 0, ushort ChannelSequence = 0,
    uint Status = 0, ulong AsyncId = 0)
{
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

internal readonly record struct ClientCreateRequest(
    byte SecurityFlags, byte RequestedOplockLevel, uint ImpersonationLevel, ulong SmbCreateFlags,
    uint DesiredAccess, uint FileAttributes, uint ShareAccess, uint CreateDisposition, uint CreateOptions,
    ushort NameOffset, ushort NameLength, uint CreateContextsOffset, uint CreateContextsLength,
    string Name, ReadOnlyMemory<byte> Contexts);

internal readonly record struct ClientReadRequest(
    byte Padding, byte Flags, uint Length, ulong Offset, WireId FileId,
    uint MinimumCount, uint Channel, uint RemainingBytes, ushort ChannelInfoOffset, ushort ChannelInfoLength);

internal readonly record struct ClientWriteRequest(
    ushort DataOffset, uint Length, ulong Offset, WireId FileId,
    uint Channel, uint RemainingBytes, ushort ChannelInfoOffset, ushort ChannelInfoLength, uint Flags,
    ReadOnlyMemory<byte> ChannelInformation, ReadOnlyMemory<byte> Data);

internal readonly record struct ClientIoctlRequest(
    uint ControlCode, WireId FileId, uint InputOffset, uint InputCount, uint MaxInputResponse,
    uint OutputOffset, uint OutputCount, uint MaxOutputResponse, uint Flags, ReadOnlyMemory<byte> Input);

internal readonly record struct ClientQueryInfoRequest(
    byte InfoType, byte FileInfoClass, uint OutputBufferLength, ushort InputBufferOffset,
    uint InputBufferLength, uint AdditionalInformation, uint Flags, WireId FileId, ReadOnlyMemory<byte> Input);

internal readonly record struct ClientSetInfoRequest(
    byte InfoType, byte FileInfoClass, uint BufferLength, ushort BufferOffset,
    uint AdditionalInformation, WireId FileId, ReadOnlyMemory<byte> Input);

internal readonly record struct ClientSessionSetupRequest(
    byte Flags, byte SecurityMode, uint Capabilities, uint Channel, ushort SecurityBufferOffset,
    ushort SecurityBufferLength, ulong PreviousSessionId, ReadOnlyMemory<byte> SecurityBuffer);
