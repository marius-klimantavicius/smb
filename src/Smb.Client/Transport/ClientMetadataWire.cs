using static Smb.Client.ClientWire;

namespace Smb.Client;

internal static class ClientMetadataWire
{
    internal static byte[] EncodeRename(byte replaceIfExists, ulong rootDirectory, string name) => EncodeFileNameInformation(replaceIfExists, rootDirectory, name);

    internal static byte[] EncodeLink(byte replaceIfExists, ulong rootDirectory, string name) => EncodeFileNameInformation(replaceIfExists, rootDirectory, name);

    internal static byte[] EncodeDisposition(byte deletePending) => [deletePending, 0, 0, 0];

    internal static byte[] EncodePosition(long offset) => EncodeInt64(offset);
    internal static long DecodePosition(ReadOnlySpan<byte> bytes) => DecodeInt64(bytes, "file position information");

    internal static byte[] EncodeEndOfFile(long size) => EncodeInt64(size);
    internal static long DecodeEndOfFile(ReadOnlySpan<byte> bytes) => DecodeInt64(bytes, "end of file information");

    internal static long DecodeInternal(ReadOnlySpan<byte> bytes) => DecodeInt64(bytes, "file internal information");
    internal static uint DecodeEa(ReadOnlySpan<byte> bytes) => DecodeUInt32(bytes, "file EA information");
    internal static uint DecodeAccess(ReadOnlySpan<byte> bytes) => DecodeUInt32(bytes, "file access information");
    internal static uint DecodeMode(ReadOnlySpan<byte> bytes) => DecodeUInt32(bytes, "file mode information");
    internal static uint DecodeAlignment(ReadOnlySpan<byte> bytes) => DecodeUInt32(bytes, "file alignment information");

    internal static string DecodeName(ReadOnlySpan<byte> bytes)
    {
        var length = DecodeUInt32(bytes, "file name information");
        if (length > bytes.Length - 4)
            throw Broken("file name information");

        return Utf16(bytes.Slice(4, (int)length));
    }

    internal static byte[] EncodeBasic(ClientFileBasicInformation info)
    {
        var bytes = new byte[40];
        Span<byte> fields = bytes;
        Put64(fields, info.CreationTime.Value);
        Put64(fields[8..], info.LastAccessTime.Value);
        Put64(fields[16..], info.LastWriteTime.Value);
        Put64(fields[24..], info.ChangeTime.Value);
        Put32(fields[32..], info.FileAttributes);
        return bytes;
    }

    internal static ClientFileBasicInformation DecodeBasic(ReadOnlySpan<byte> bytes)
    {
        Need(bytes, 40, "file basic information");
        return new ClientFileBasicInformation(new ClientFiletime(U64(bytes)), new ClientFiletime(U64(bytes[8..])), new ClientFiletime(U64(bytes[16..])), new ClientFiletime(U64(bytes[24..])), U32(bytes[32..]));
    }

    internal static ClientFileStandardInformation DecodeStandard(ReadOnlySpan<byte> bytes)
    {
        Need(bytes, 24, "file standard information");
        return new ClientFileStandardInformation((long)U64(bytes), (long)U64(bytes[8..]), U32(bytes[16..]), bytes[20], bytes[21]);
    }

    internal static ClientFileAllInformation DecodeAll(ReadOnlyMemory<byte> bytes)
    {
        Need(bytes.Span, 96, "query info response");
        return new ClientFileAllInformation(bytes);
    }

    internal static ClientQuotaInformation DecodeQuota(ReadOnlySpan<byte> bytes)
    {
        const string format = "file quota information";
        Need(bytes, 40, format);

        var sidLength = U32(bytes[4..]);
        if (sidLength > bytes.Length - 40)
            throw Broken(format);

        return new ClientQuotaInformation(U32(bytes), sidLength, new ClientFiletime(U64(bytes[8..])), (long)U64(bytes[16..]), (long)U64(bytes[24..]), (long)U64(bytes[32..]), ClientSid.Decode(bytes.Slice(40, (int)sidLength)));
    }

    internal static byte[] EncodeQueryQuota(bool returnSingle, bool restartScan, ReadOnlySpan<ClientSid> sids)
    {
        var length = 16;
        foreach (var sid in sids)
            length += sid.Size + (sids.Length == 1 ? 0 : 8);

        var result = new byte[length];
        Span<byte> fields = result;
        fields[0] = returnSingle ? (byte)1 : (byte)0;
        fields[1] = restartScan ? (byte)1 : (byte)0;
        switch (sids.Length)
        {
            case 0:
                break;

            case 1:
                sids[0].Encode(fields[16..]);
                Put32(fields[8..], (uint)sids[0].Size);
                break;

            default:
                Put32(fields[4..], 1);

                var offset = 16;
                foreach (var sid in sids)
                {
                    Put32(fields[offset..], (uint)(offset + sid.Size));
                    Put32(fields[(offset + 4)..], (uint)sid.Size);
                    sid.Encode(fields[(offset + 8)..]);
                    offset += 8 + sid.Size;
                }

                break;
        }

        return result;
    }

    internal static void Need(ReadOnlySpan<byte> bytes, int size, string format)
    {
        if (bytes.Length < size)
            throw Broken(format);
    }

    private static byte[] EncodeFileNameInformation(byte replaceIfExists, ulong rootDirectory, string name)
    {
        var filename = Utf16(name);
        var bytes = new byte[20 + filename.Length];
        bytes[0] = replaceIfExists;
        Put64(bytes.AsSpan(8), rootDirectory);
        Put32(bytes.AsSpan(16), (uint)filename.Length);
        filename.CopyTo(bytes, 20);
        return bytes;
    }

    private static long DecodeInt64(ReadOnlySpan<byte> bytes, string format)
    {
        Need(bytes, 8, format);
        return (long)U64(bytes);
    }

    private static uint DecodeUInt32(ReadOnlySpan<byte> bytes, string format)
    {
        Need(bytes, 4, format);
        return U32(bytes);
    }

    private static byte[] EncodeInt64(long number)
    {
        var bytes = new byte[8];
        Put64(bytes, (ulong)number);
        return bytes;
    }
}