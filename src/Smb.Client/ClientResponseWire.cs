using Smb.Wire;
using static Smb.Client.ClientMetadataWire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

namespace Smb.Client;

internal static class ClientResponseWire
{
    internal static byte[] EncodeEmpty(ushort command)
    {
        ushort size = command == CmdSetInfo ? (ushort)2 : (ushort)4;
        byte[] packet = Request(size, size);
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
            _ => throw new ArgumentOutOfRangeException(nameof(command))
        };
    }

    internal static void DecodeEmpty(ushort command, ReadOnlySpan<byte> body)
    {
        string format = command switch
        {
            CmdLogoff => "logoff response",
            CmdTreeDisconnect => "tree disconnect response",
            CmdFlush => "flush response",
            CmdSetInfo => "set info response",
            _ => throw new ArgumentOutOfRangeException(nameof(command))
        };
        ushort size = command == CmdSetInfo ? (ushort)2 : (ushort)4;
        Check(body, size, size, format);
    }

    internal static ClientNegotiateResponse DecodeNegotiate(ReadOnlyMemory<byte> body)
    {
        const string format = "negotiate response";
        ReadOnlySpan<byte> bytes = body.Span;
        Check(bytes, 64, 65, format);
        ushort securityOffset = U16(bytes[56..]);
        ushort securityLength = U16(bytes[58..]);
        ReadOnlyMemory<byte> securityBuffer = Buffer(body, securityOffset, securityLength, 64, format);

        ushort dialect = U16(bytes[4..]);
        uint offset = U32(bytes[60..]);
        ushort count = U16(bytes[6..]);
        ReadOnlyMemory<byte> contexts = default;
        if (dialect == DialectSMB311)
        {
            if ((offset & 7) != 0 || offset > HeaderSize + body.Length ||
                (count != 0 && offset < HeaderSize + 64))
                throw Broken(format);
            if (offset >= HeaderSize)
                contexts = body[((int)offset - HeaderSize)..];
        }

        return new(U16(bytes[2..]), dialect, count, new(bytes[8..24]), U32(bytes[24..]), U32(bytes[28..]),
            U32(bytes[32..]), U32(bytes[36..]), new(U64(bytes[40..])), new(U64(bytes[48..])),
            securityOffset, securityLength, offset, securityBuffer, contexts);
    }

    internal static byte[] EncodeNegotiate(ClientNegotiateResponse fields, IReadOnlyList<ReadOnlyMemory<byte>>? contexts)
    {
        int fixedEnd = 64 + fields.SecurityBuffer.Length;
        int size = ContextListLength(fixedEnd, contexts);
        byte[] packet = Request(65, Math.Max(65, size));
        Span<byte> body = packet.Body();
        Put16(body[2..], fields.SecurityMode);
        Put16(body[4..], fields.Dialect);
        Put16(body[6..], checked((ushort)(contexts?.Count ?? 0)));
        WireId guid = fields.ServerGuid;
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
        ReadOnlySpan<byte> bytes = body.Span;
        Check(bytes, 8, 9, format);
        ushort offset = U16(bytes[4..]);
        ushort length = U16(bytes[6..]);
        return new(U16(bytes[2..]), offset, length, Buffer(body, offset, length, 8, format));
    }

    internal static byte[] EncodeSessionSetup(ushort flags, ReadOnlySpan<byte> token)
    {
        byte[] packet = Request(9, 8 + Math.Max(1, token.Length));
        Span<byte> body = packet.Body();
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
        return new(bytes[2], U32(bytes[4..]), U32(bytes[8..]), U32(bytes[12..]));
    }

    internal static ClientCreateResponse DecodeCreate(ReadOnlyMemory<byte> body)
    {
        const string format = "create response";
        ReadOnlySpan<byte> bytes = body.Span;
        Check(bytes, 88, 89, format);
        uint offset = U32(bytes[80..]);
        uint length = U32(bytes[84..]);
        if ((offset & 7) != 0)
            throw Broken(format);
        return new(bytes[2], bytes[3], U32(bytes[4..]), DecodeFileMetadata(bytes), new(bytes[64..80]),
            offset, length, Buffer(body, offset, length, 88, format));
    }

    internal static byte[] EncodeCreate(ClientCreateResponse fields, IReadOnlyList<ReadOnlyMemory<byte>>? contexts)
    {
        int size = ContextListLength(88, contexts);
        byte[] packet = new byte[HeaderSize + Math.Max(89, size)];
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
        return new(U16(bytes[2..]), DecodeFileMetadata(bytes));
    }

    internal static ClientReadResponse DecodeRead(ReadOnlyMemory<byte> body)
    {
        const string format = "read response";
        ReadOnlySpan<byte> bytes = body.Span;
        Check(bytes, 16, 17, format);
        byte offset = bytes[2];
        uint length = U32(bytes[4..]);
        if ((ulong)offset + length > (ulong)body.Length + HeaderSize)
            throw Broken(format);
        ReadOnlyMemory<byte> data = offset < HeaderSize + 16 ? default : body.Slice(offset - HeaderSize, (int)length);
        return new(offset, length, U32(bytes[8..]), data);
    }

    internal static byte[] EncodeRead(uint remaining, ReadOnlySpan<byte> data)
    {
        byte[] packet = Request(17, 16 + Math.Max(1, data.Length));
        Span<byte> body = packet.Body();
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
        return new(U32(bytes[4..]), U32(bytes[8..]), U16(bytes[12..]), U16(bytes[14..]));
    }

    internal static byte[] EncodeWrite(uint count, uint remaining)
    {
        byte[] packet = Request(17, 17);
        Put32(packet.Body()[4..], count);
        Put32(packet.Body()[8..], remaining);
        return packet;
    }

    internal static ClientIoctlResponse DecodeIoctl(ReadOnlyMemory<byte> body)
    {
        const string format = "ioctl response";
        ReadOnlySpan<byte> bytes = body.Span;
        Check(bytes, 48, 49, format);
        uint inputOffset = U32(bytes[24..]);
        uint inputCount = U32(bytes[28..]);
        uint outputOffset = U32(bytes[32..]);
        uint outputCount = U32(bytes[36..]);
        return new(U32(bytes[4..]), new(bytes[8..24]), inputOffset, inputCount, outputOffset, outputCount,
            U32(bytes[40..]), Buffer(body, inputOffset, inputCount, 48, format),
            Buffer(body, outputOffset, outputCount, 48, format));
    }

    internal static byte[] EncodeIoctl(uint control, WireId fileId, uint flags,
        ReadOnlyMemory<byte>? input, ReadOnlyMemory<byte>? output)
    {
        int size = (input?.Length ?? 0) + (output?.Length ?? 0);
        byte[] packet = ClientFileWire.WithId(49, 48 + (input is null && output is null ? 1 : size), 8, fileId);
        Span<byte> body = packet.Body();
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
        byte[] packet = Request(9, 8 + (output?.Length ?? 1));
        if (output is { } data)
        {
            Put16(packet.Body()[2..], HeaderSize + 8);
            Put32(packet.Body()[4..], (uint)data.Length);
            data.Span.CopyTo(packet.Body()[8..]);
        }
        return packet;
    }

    private static ClientFileMetadata DecodeFileMetadata(ReadOnlySpan<byte> bytes) =>
        new(new(U64(bytes[8..])), new(U64(bytes[16..])), new(U64(bytes[24..])), new(U64(bytes[32..])),
            (long)U64(bytes[40..]), (long)U64(bytes[48..]), U32(bytes[56..]));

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

internal readonly record struct ClientNegotiateResponse(
    ushort SecurityMode, ushort Dialect, ushort ContextCount, WireId ServerGuid, uint Capabilities,
    uint MaxTransactSize, uint MaxReadSize, uint MaxWriteSize, ClientFiletime SystemTime, ClientFiletime ServerStartTime,
    ushort SecurityBufferOffset, ushort SecurityBufferLength, uint NegotiateContextOffset,
    ReadOnlyMemory<byte> SecurityBuffer, ReadOnlyMemory<byte> Contexts);

internal readonly record struct ClientSessionSetupResponse(
    ushort Flags, ushort SecurityBufferOffset, ushort SecurityBufferLength, ReadOnlyMemory<byte> Token);

internal readonly record struct ClientTreeConnectResponse(
    byte ShareType, uint ShareFlags, uint Capabilities, uint MaximalAccess);

internal readonly record struct ClientFileMetadata(
    ClientFiletime CreationTime, ClientFiletime LastAccessTime, ClientFiletime LastWriteTime, ClientFiletime ChangeTime,
    long AllocationSize, long EndOfFile, uint FileAttributes)
{
    internal SmbFileStat Stat(string name, SmbFileStat.TimestampZone? zone = null) =>
        new ClientFileBasicInformation(CreationTime, LastAccessTime, LastWriteTime, ChangeTime, FileAttributes)
            .Stat(name, EndOfFile, AllocationSize, zone);
}

internal readonly record struct ClientCreateResponse(
    byte OplockLevel, byte Flags, uint CreateAction, ClientFileMetadata Metadata, WireId FileId,
    uint CreateContextsOffset, uint CreateContextsLength, ReadOnlyMemory<byte> Contexts);

internal readonly record struct ClientCloseResponse(ushort Flags, ClientFileMetadata Metadata);

internal readonly record struct ClientReadResponse(byte Offset, uint Length, uint Remaining, ReadOnlyMemory<byte> Data);

internal readonly record struct ClientWriteResponse(
    uint Count, uint Remaining, ushort ChannelInfoOffset, ushort ChannelInfoLength);

internal readonly record struct ClientIoctlResponse(
    uint ControlCode, WireId FileId, uint InputOffset, uint InputCount, uint OutputOffset, uint OutputCount, uint Flags,
    ReadOnlyMemory<byte> Input, ReadOnlyMemory<byte> Output);
