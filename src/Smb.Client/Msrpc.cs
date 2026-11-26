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

    internal static IReadOnlyList<string> DecodeShareNames(ReadOnlySpan<byte> stub) =>
        new ShareNamesDecoder().Decode(stub);

    // Each call sees the same stub prefix plus any new fragments. Keep the array and the
    // position of the next deferred string so each name is decoded at most once.
    internal struct ShareNamesDecoder
    {
        private const int RecordTableOffset = 24;
        private const int LevelOneRecordSize = 12;

        private string[]? names;
        private int recordSize;
        private int offset;
        private int nextEntry;
        private bool readingComment;
        private bool mayHavePinnedEmptyContainer;

        internal IReadOnlyList<string> Decode(ReadOnlySpan<byte> stub) =>
            TryDecode(stub, allowPartialTrailer: false) ?? throw Broken(ShareEnumFormat);

        internal IReadOnlyList<string>? TryDecodeBeforeTrailer(ReadOnlySpan<byte> stub) =>
            stub.Length >= RecordTableOffset ? TryDecode(stub, allowPartialTrailer: true) : null;

        private string[]? TryDecode(ReadOnlySpan<byte> stub, bool allowPartialTrailer)
        {
            string[]? entries = names ??= ReadRecordTable(stub);
            if (entries is null)
                return null;

            for (; nextEntry < entries.Length; nextEntry++)
            {
                int recordOffset = RecordTableOffset + nextEntry * recordSize;
                if (!readingComment)
                {
                    if (U32(stub[recordOffset..]) == 0)
                    {
                        entries[nextEntry] = "";
                    }
                    else
                    {
                        if (!TryReadString(stub, out var name))
                            return null;
                        entries[nextEntry] = Utf16(name);
                    }
                    readingComment = true;
                }
                if (recordSize == LevelOneRecordSize && U32(stub[(recordOffset + 8)..]) != 0 &&
                    !TryReadString(stub, out _))
                    return null;
                readingComment = false;
            }

            ReadOnlySpan<byte> trailer = stub[offset..];
            // The pinned server appends entries after declaring a null level-one array.
            if (mayHavePinnedEmptyContainer && IsPinnedEmptyContainer(trailer))
                return entries;

            // Total entries, optional resume handle, and Windows result. The pinned client
            // returns the names regardless of the result value.
            int trailerLength = trailer.Length >= 8 && U32(trailer[4..]) != 0 ? 16 : 12;
            return trailer.Length == trailerLength || (allowPartialTrailer && trailer.Length < trailerLength)
                ? entries
                : null;
        }

        private string[]? ReadRecordTable(ReadOnlySpan<byte> stub)
        {
            if (stub.Length < 12)
                return null;
            uint level = U32(stub);
            if (level > 1 || U32(stub[4..]) != level)
                return null;
            if (U32(stub[8..]) == 0)
            {
                offset = 12;
                return [];
            }

            if (stub.Length < 20)
                return null;
            uint count = U32(stub[12..]);
            if (U32(stub[16..]) == 0)
            {
                if (count != 0)
                    return null;
                mayHavePinnedEmptyContainer = level == 1;
                offset = 20;
                return [];
            }

            recordSize = level == 1 ? LevelOneRecordSize : 4;
            if (stub.Length < RecordTableOffset || U32(stub[20..]) != count ||
                count > (stub.Length - RecordTableOffset) / recordSize)
                return null;
            offset = RecordTableOffset + (int)count * recordSize;
            return new string[count];
        }

        private bool TryReadString(ReadOnlySpan<byte> stub, out ReadOnlySpan<byte> value)
        {
            const int descriptorSize = 12;
            value = default;
            stub = stub[offset..];
            if (stub.Length < descriptorSize)
                return false;
            uint maxCount = U32(stub);
            uint start = U32(stub[4..]);
            uint count = U32(stub[8..]);
            int available = stub.Length - descriptorSize;
            if (start > maxCount || count > maxCount - start || count > available / 2)
                return false;

            int bytes = (int)count * 2;
            int padding = bytes % 4;
            if (padding > available - bytes)
                return false;
            value = stub.Slice(descriptorSize, bytes);
            offset += descriptorSize + bytes + padding;
            return true;
        }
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

    private static bool IsPinnedEmptyContainer(ReadOnlySpan<byte> stub) =>
        stub.Length > 16 && U32(stub[4..]) == 0x20004 &&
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
