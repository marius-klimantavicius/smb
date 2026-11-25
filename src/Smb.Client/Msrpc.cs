using static Smb.Client.ClientWire;

namespace Smb.Client;

internal static class Msrpc
{
    internal const int FragmentSize = 4280;
    internal const int HeaderSize = 16;

    private const byte Request = 0;
    private const byte Response = 2;
    private const byte Bind = 11;
    private const byte BindAck = 12;
    private const byte FirstFragment = 1;
    private const byte LastFragment = 2;
    private const int ResponseHeaderSize = 24;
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

    internal static void ValidateBindAck(ReadOnlySpan<byte> packet, uint callId)
    {
        if (GetFragmentLength(packet, BindAck, callId, BindAckFormat) != packet.Length ||
            packet.Length < 28 || (packet[3] & (FirstFragment | LastFragment)) != (FirstFragment | LastFragment))
            throw Broken(BindAckFormat);

        int resultList = Align4(26 + U16(packet[24..]));
        if (resultList > packet.Length - 28 || packet[resultList] != 1)
            throw Broken(BindAckFormat);

        ReadOnlySpan<byte> result = packet[(resultList + 4)..];
        if (U16(result) != 0 || new Guid(result[4..20]) != NdrSyntax || U32(result[20..]) != 2)
            throw Broken(BindAckFormat);
    }

    internal static byte[] EncodeShareEnum(uint callId, string serverName, uint level = 1)
    {
        byte[] name = Utf16(serverName);
        int container = Align4(40 + name.Length + 2);
        byte[] packet = CreatePdu(container + 28, Request, callId);
        Put32(packet.AsSpan(16), (uint)(packet.Length - ResponseHeaderSize));
        Put16(packet.AsSpan(22), 15);
        Put32(packet.AsSpan(24), 0x20000);
        uint count = (uint)(name.Length / 2 + 1);
        Put32(packet.AsSpan(28), count);
        Put32(packet.AsSpan(36), count);
        name.CopyTo(packet.AsSpan(40));
        Put32(packet.AsSpan(container), level);
        Put32(packet.AsSpan(container + 4), level);
        Put32(packet.AsSpan(container + 8), 0x20004);
        Put32(packet.AsSpan(container + 20), uint.MaxValue);
        return packet;
    }

    internal static int GetResponseFragmentLength(ReadOnlySpan<byte> packet, uint callId)
    {
        int length = GetFragmentLength(packet, Response, callId, ShareEnumFormat);
        if (length < ResponseHeaderSize || length > FragmentSize)
            throw Broken(ShareEnumFormat);
        return length;
    }

    internal static bool AppendResponse(MemoryStream stub, ReadOnlySpan<byte> fragment, bool first)
    {
        if (((fragment[3] & FirstFragment) != 0) != first || U16(fragment[20..]) != 0)
            throw Broken(ShareEnumFormat);
        stub.Write(fragment[ResponseHeaderSize..]);
        return (fragment[3] & LastFragment) != 0;
    }

    internal static IReadOnlyList<string> DecodeShareNames(ReadOnlySpan<byte> stub)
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
                    names[i] = U32(record) == 0 ? "" : ReadString(ref stub);
                    if (level == 1 && U32(record[8..]) != 0)
                        _ = ReadString(ref stub);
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

        _ = ReadUInt32(ref stub); // Total entries
        if (ReadUInt32(ref stub) != 0)
            _ = ReadUInt32(ref stub); // Resume handle
        uint status = ReadUInt32(ref stub);
        if (!stub.IsEmpty)
            throw Broken(ShareEnumFormat);
        if (status != 0)
            throw new IOException($"net share enum returned Windows error {status}");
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

    private static int GetFragmentLength(ReadOnlySpan<byte> packet, byte type, uint callId, string format)
    {
        if (packet.Length < HeaderSize || packet[0] != 5 || packet[1] != 0 || packet[2] != type ||
            U32(packet[4..]) != 0x10 || U16(packet[10..]) != 0 || U32(packet[12..]) != callId)
            throw Broken(format);
        return U16(packet[8..]);
    }

    private static uint ReadUInt32(ref ReadOnlySpan<byte> stub)
    {
        if (stub.Length < 4)
            throw Broken(ShareEnumFormat);
        uint value = U32(stub);
        stub = stub[4..];
        return value;
    }

    private static string ReadString(ref ReadOnlySpan<byte> stub)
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
        string value = Utf16(stub[..bytes]);
        stub = stub[(bytes + padding)..];
        return value;
    }

    private static bool IsPinnedEmptyContainer(ReadOnlySpan<byte> stub, uint level) =>
        level == 1 && stub.Length > 16 && U32(stub[4..]) == 0x20004 &&
        U32(stub) <= (stub.Length - 16) / 12 && U32(stub) == U32(stub[8..]) && U32(stub) == U32(stub[^4..]);

    private static int Align4(int offset) => (offset + 3) & ~3;
}
