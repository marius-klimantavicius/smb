using static Smb.Client.ClientWire;

namespace Smb.Client;

internal static class ClientMetadataWire
{
    internal static byte[] EncodeRename(byte replaceIfExists, ulong rootDirectory, string name) =>
        EncodeFileNameInformation(replaceIfExists, rootDirectory, name);

    internal static byte[] EncodeLink(byte replaceIfExists, ulong rootDirectory, string name) =>
        EncodeFileNameInformation(replaceIfExists, rootDirectory, name);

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
        return new ClientQuotaInformation(U32(bytes), sidLength, new ClientFiletime(U64(bytes[8..])), (long)U64(bytes[16..]),
            (long)U64(bytes[24..]), (long)U64(bytes[32..]), ClientSid.Decode(bytes.Slice(40, (int)sidLength)));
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

internal readonly record struct ClientFiletime
{
    private const long UnixFiletimeOffset = 116_444_736_000_000_000;

    public ulong Value { get; init; }

    internal uint LowDateTime => (uint)Value;
    internal uint HighDateTime => (uint)(Value >> 32);
    internal long Nanoseconds => unchecked(((long)Value - UnixFiletimeOffset) * 100);

    public ClientFiletime(ulong Value)
    {
        this.Value = Value;
    }

    public void Deconstruct(out ulong Value)
    {
        Value = this.Value;
    }

    internal static DateTimeOffset ToDateTimeOffset(long unixNanoseconds, TimeZoneInfo localZone)
    {
        var utc = DateTimeOffset.UnixEpoch.AddTicks(unixNanoseconds / 100);
        // Go's time.Unix uses the local zone at the original instant.
        // A negative remainder puts the instant in the tick before the truncated value.
        var offsetInstant = unixNanoseconds % 100 < 0 ? utc.AddTicks(-1) : utc;
        return utc.ToOffset(localZone.GetUtcOffset(offsetInstant));
    }

    internal static long ToUnixNanoseconds(DateTimeOffset value) =>
        ToUnixNanoseconds(value.UtcTicks);

    internal static long ToUnixNanoseconds(long utcTicks) =>
        unchecked((utcTicks - DateTimeOffset.UnixEpoch.UtcTicks) * 100);

    internal static ClientFiletime FromNanoseconds(long nanoseconds) => new ClientFiletime((ulong)(nanoseconds / 100 + UnixFiletimeOffset));
}

internal readonly record struct ClientFileBasicInformation
{
    public ClientFiletime CreationTime { get; init; }
    public ClientFiletime LastAccessTime { get; init; }
    public ClientFiletime LastWriteTime { get; init; }
    public ClientFiletime ChangeTime { get; init; }
    public uint FileAttributes { get; init; }

    public ClientFileBasicInformation(
        ClientFiletime CreationTime,
        ClientFiletime LastAccessTime,
        ClientFiletime LastWriteTime,
        ClientFiletime ChangeTime,
        uint FileAttributes)
    {
        this.CreationTime = CreationTime;
        this.LastAccessTime = LastAccessTime;
        this.LastWriteTime = LastWriteTime;
        this.ChangeTime = ChangeTime;
        this.FileAttributes = FileAttributes;
    }

    public void Deconstruct(
        out ClientFiletime CreationTime,
        out ClientFiletime LastAccessTime,
        out ClientFiletime LastWriteTime,
        out ClientFiletime ChangeTime,
        out uint FileAttributes)
    {
        CreationTime = this.CreationTime;
        LastAccessTime = this.LastAccessTime;
        LastWriteTime = this.LastWriteTime;
        ChangeTime = this.ChangeTime;
        FileAttributes = this.FileAttributes;
    }

    internal SmbFileStat Stat(string name, long size, long allocation, SmbFileStat.TimestampZone? zone = null) => new SmbFileStat(name, size, allocation, (FileAttributes)FileAttributes, CreationTime.Nanoseconds, LastAccessTime.Nanoseconds, LastWriteTime.Nanoseconds, ChangeTime.Nanoseconds, zone ?? SmbFileStat.TimestampZone.Capture());
}

internal readonly record struct ClientFileStandardInformation
{
    public long AllocationSize { get; init; }
    public long EndOfFile { get; init; }
    public uint NumberOfLinks { get; init; }
    public byte DeletePending { get; init; }
    public byte Directory { get; init; }

    public ClientFileStandardInformation(
        long AllocationSize,
        long EndOfFile,
        uint NumberOfLinks,
        byte DeletePending,
        byte Directory)
    {
        this.AllocationSize = AllocationSize;
        this.EndOfFile = EndOfFile;
        this.NumberOfLinks = NumberOfLinks;
        this.DeletePending = DeletePending;
        this.Directory = Directory;
    }

    public void Deconstruct(
        out long AllocationSize,
        out long EndOfFile,
        out uint NumberOfLinks,
        out byte DeletePending,
        out byte Directory)
    {
        AllocationSize = this.AllocationSize;
        EndOfFile = this.EndOfFile;
        NumberOfLinks = this.NumberOfLinks;
        DeletePending = this.DeletePending;
        Directory = this.Directory;
    }
}

internal readonly struct ClientFileAllInformation
{
    private readonly ReadOnlyMemory<byte> _bytes;

    internal ClientFileBasicInformation Basic => ClientMetadataWire.DecodeBasic(_bytes.Span[..40]);
    internal ClientFileStandardInformation Standard => ClientMetadataWire.DecodeStandard(_bytes.Span[40..64]);
    internal long IndexNumber => ClientMetadataWire.DecodeInternal(_bytes.Span[64..72]);
    internal uint EaSize => ClientMetadataWire.DecodeEa(_bytes.Span[72..76]);
    internal uint AccessFlags => ClientMetadataWire.DecodeAccess(_bytes.Span[76..80]);
    internal long CurrentByteOffset => ClientMetadataWire.DecodePosition(_bytes.Span[80..88]);
    internal uint Mode => ClientMetadataWire.DecodeMode(_bytes.Span[88..92]);
    internal uint AlignmentRequirement => ClientMetadataWire.DecodeAlignment(_bytes.Span[92..96]);
    internal string Name => ClientMetadataWire.DecodeName(_bytes.Span[96..]);

    public ClientFileAllInformation(ReadOnlyMemory<byte> bytes)
    {
        _bytes = bytes;
    }
}

internal readonly record struct ClientQuotaInformation
{
    public uint NextEntryOffset { get; init; }
    public uint SidLength { get; init; }
    public ClientFiletime ChangeTime { get; init; }
    public long QuotaUsed { get; init; }
    public long QuotaThreshold { get; init; }
    public long QuotaLimit { get; init; }
    public ClientSid Sid { get; init; }

    public ClientQuotaInformation(
        uint NextEntryOffset,
        uint SidLength,
        ClientFiletime ChangeTime,
        long QuotaUsed,
        long QuotaThreshold,
        long QuotaLimit,
        ClientSid Sid)
    {
        this.NextEntryOffset = NextEntryOffset;
        this.SidLength = SidLength;
        this.ChangeTime = ChangeTime;
        this.QuotaUsed = QuotaUsed;
        this.QuotaThreshold = QuotaThreshold;
        this.QuotaLimit = QuotaLimit;
        this.Sid = Sid;
    }

    public void Deconstruct(
        out uint NextEntryOffset,
        out uint SidLength,
        out ClientFiletime ChangeTime,
        out long QuotaUsed,
        out long QuotaThreshold,
        out long QuotaLimit,
        out ClientSid Sid)
    {
        NextEntryOffset = this.NextEntryOffset;
        SidLength = this.SidLength;
        ChangeTime = this.ChangeTime;
        QuotaUsed = this.QuotaUsed;
        QuotaThreshold = this.QuotaThreshold;
        QuotaLimit = this.QuotaLimit;
        Sid = this.Sid;
    }
}
