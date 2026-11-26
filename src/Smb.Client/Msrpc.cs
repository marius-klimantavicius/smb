using static Smb.Client.ClientWire;

namespace Smb.Client;

internal static class Msrpc
{
    internal const int FragmentSize = 4280;
    internal const int ResponseHeaderSize = 24;
    internal const byte FirstFragment = 1;
    internal const byte LastFragment = 2;

    private const int HeaderSize = 16;
    private const byte Request = 0;
    private const byte Response = 2;
    private const byte Bind = 11;
    private const byte BindAck = 12;
    private const string BindAckFormat = "bind ack response";
    private const string ShareEnumFormat = "net share enum response";

    private static readonly Guid ServerServiceSyntax = new("4b324fc8-1670-01d3-1278-5a47bf6ee188");
    private static readonly Guid NdrSyntax = new("8a885d04-1ceb-11c9-9fe8-08002b104860");

    internal static byte[] EncodeBind(uint callId)
    {
        byte[] packet = CreatePdu(72, Bind, callId);
        Put16(packet.AsSpan(16), FragmentSize);
        Put16(packet.AsSpan(18), FragmentSize);
        Put32(packet.AsSpan(24), 1);
        Put16(packet.AsSpan(30), 1);
        ServerServiceSyntax.TryWriteBytes(packet.AsSpan(32));
        Put16(packet.AsSpan(48), 3);
        NdrSyntax.TryWriteBytes(packet.AsSpan(52));
        Put32(packet.AsSpan(68), 2);
        return packet;
    }

    internal static MsrpcBindAck DecodeBindAck(ReadOnlySpan<byte> packet, uint callId)
    {
        var header = DecodeHeader(packet, BindAck, callId, BindAckFormat);
        if (header.FragmentLength != packet.Length || packet.Length < 28 || !header.First || !header.Last)
            throw Broken(BindAckFormat);

        int resultList = Align4(26 + U16(packet[24..]));
        if (resultList > packet.Length - 28 || packet[resultList] != 1)
            throw Broken(BindAckFormat);

        ReadOnlySpan<byte> result = packet[(resultList + 4)..];
        if (U16(result) != 0 || new Guid(result[4..20]) != NdrSyntax || U32(result[20..]) != 2)
            throw Broken(BindAckFormat);

        return new(header, U16(packet[16..]), U16(packet[18..]), U32(packet[20..]));
    }

    internal static byte[] EncodeShareEnum(uint callId, string serverName, uint level = 1)
    {
        int nameLength = Utf16ByteCount(serverName);
        int container = Align4(40 + nameLength + 2);
        byte[] packet = CreatePdu(container + 28, Request, callId);
        Put32(packet.AsSpan(16), (uint)(packet.Length - ResponseHeaderSize));
        Put16(packet.AsSpan(22), 15);
        Put32(packet.AsSpan(24), 0x20000);
        uint count = (uint)(nameLength / 2 + 1);
        Put32(packet.AsSpan(28), count);
        Put32(packet.AsSpan(36), count);
        Utf16(serverName, packet.AsSpan(40, nameLength));
        Put32(packet.AsSpan(container), level);
        Put32(packet.AsSpan(container + 4), 1); // The pinned request always uses a level-one container.
        Put32(packet.AsSpan(container + 8), 0x20004);
        Put32(packet.AsSpan(container + 20), uint.MaxValue);
        return packet;
    }

    internal static MsrpcResponseHeader DecodeResponseHeader(ReadOnlySpan<byte> packet, uint callId)
    {
        var header = DecodeHeader(packet, Response, callId, ShareEnumFormat);
        if (packet.Length < ResponseHeaderSize || header.FragmentLength < ResponseHeaderSize)
            throw Broken(ShareEnumFormat);
        return new(header, U32(packet[16..]), U16(packet[20..]), packet[22]);
    }

    internal static IReadOnlyList<string>? TryDecodeShareNamesBeforeTrailer(ReadOnlySpan<byte> stub)
    {
        // The Go client requires the fixed enumeration fields before checking the records.
        if (stub.Length < 24)
            return null;
        try
        {
            return DecodeShareNames(stub, allowPartialTrailer: true);
        }
        catch (SmbInvalidResponseException)
        {
            // A string or its descriptor can straddle fragments. Validate the assembled reply later.
            return null;
        }
    }

    internal static IReadOnlyList<string> DecodeShareNames(ReadOnlySpan<byte> stub, bool allowPartialTrailer = false)
    {
        uint level = ReadUInt32(ref stub);
        if (level > 1 || ReadUInt32(ref stub) != level)
            throw Broken(ShareEnumFormat);

        string[] names = [];
        if (ReadUInt32(ref stub) != 0)
        {
            uint count = ReadUInt32(ref stub);
            bool hasArray = ReadUInt32(ref stub) != 0;
            if (hasArray)
            {
                int recordSize = level == 1 ? 12 : 4;
                if (ReadUInt32(ref stub) != count || count > stub.Length / recordSize)
                    throw Broken(ShareEnumFormat);
                ReadOnlySpan<byte> records = stub[..((int)count * recordSize)];
                stub = stub[records.Length..];
                names = new string[count];
                for (int i = 0; i < names.Length; i++)
                {
                    ReadOnlySpan<byte> record = records[(i * recordSize)..];
                    names[i] = U32(record) == 0 ? "" : Utf16(ReadStringBytes(ref stub));
                    if (level == 1 && U32(record[8..]) != 0)
                        _ = ReadStringBytes(ref stub);
                }
            }
            else if (count != 0)
            {
                throw Broken(ShareEnumFormat);
            }
            else if (IsPinnedEmptyContainer(stub, level))
            {
                // The pinned server appends entries after declaring a null level-one array.
                return [];
            }
        }

        // All names and comments have been consumed. At most the total count, optional resume
        // handle and Windows result can follow when the RPC trailer spans fragments.
        if (allowPartialTrailer && stub.Length < 12)
            return names;
        _ = ReadUInt32(ref stub); // Total entries
        if (ReadUInt32(ref stub) != 0)
        {
            if (allowPartialTrailer && stub.Length < 8)
                return names;
            _ = ReadUInt32(ref stub); // Resume handle
        }
        _ = ReadUInt32(ref stub); // The pinned client returns the names regardless of the Windows result.
        if (!stub.IsEmpty)
            throw Broken(ShareEnumFormat);
        return names;
    }

    private static byte[] CreatePdu(int length, byte type, uint callId)
    {
        ushort fragmentLength = checked((ushort)length);
        var packet = new byte[fragmentLength];
        packet[0] = 5;
        packet[2] = type;
        packet[3] = FirstFragment | LastFragment;
        packet[4] = 0x10;
        Put16(packet.AsSpan(8), fragmentLength);
        Put32(packet.AsSpan(12), callId);
        return packet;
    }

    private static MsrpcHeader DecodeHeader(ReadOnlySpan<byte> packet, byte type, uint callId, string format)
    {
        if (packet.Length < HeaderSize)
            throw Broken(format);
        var header = new MsrpcHeader(packet[0], packet[1], packet[2], packet[3], U32(packet[4..]), U16(packet[8..]),
            U16(packet[10..]), U32(packet[12..]));
        if (header.Version != 5 || header.VersionMinor != 0 || header.PacketType != type ||
            header.DataRepresentation != 0x10 || header.AuthLength != 0 || header.CallId != callId)
            throw Broken(format);
        return header;
    }

    private static uint ReadUInt32(ref ReadOnlySpan<byte> stub)
    {
        if (stub.Length < 4)
            throw Broken(ShareEnumFormat);
        uint value = U32(stub);
        stub = stub[4..];
        return value;
    }

    private static ReadOnlySpan<byte> ReadStringBytes(ref ReadOnlySpan<byte> stub)
    {
        uint maxCount = ReadUInt32(ref stub);
        uint offset = ReadUInt32(ref stub);
        uint count = ReadUInt32(ref stub);
        if (offset > maxCount || count > maxCount - offset || count > stub.Length / 2)
            throw Broken(ShareEnumFormat);
        int bytes = (int)count * 2;
        int padding = bytes % 4;
        if (padding > stub.Length - bytes)
            throw Broken(ShareEnumFormat);
        var value = stub[..bytes];
        stub = stub[(bytes + padding)..];
        return value;
    }

    private static bool IsPinnedEmptyContainer(ReadOnlySpan<byte> stub, uint level) =>
        level == 1 && stub.Length > 16 && U32(stub[4..]) == 0x20004 &&
        U32(stub) <= (stub.Length - 16) / 12 && U32(stub) == U32(stub[8..]) && U32(stub) == U32(stub[^4..]);

    private static int Align4(int offset) => (offset + 3) & ~3;
}

internal readonly record struct MsrpcHeader(byte Version, byte VersionMinor, byte PacketType, byte PacketFlags,
    uint DataRepresentation, ushort FragmentLength, ushort AuthLength, uint CallId)
{
    internal bool First => (PacketFlags & Msrpc.FirstFragment) != 0;
    internal bool Last => (PacketFlags & Msrpc.LastFragment) != 0;
}

internal readonly record struct MsrpcBindAck(MsrpcHeader Header, ushort MaxXmitFrag, ushort MaxRecvFrag,
    uint AssociationGroupId);

internal readonly record struct MsrpcResponseHeader(MsrpcHeader Header, uint AllocHint, ushort ContextId, byte CancelCount);
