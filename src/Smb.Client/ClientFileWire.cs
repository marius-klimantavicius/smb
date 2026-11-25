using Smb.Wire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

namespace Smb.Client;

internal static class ClientFileWire
{
    internal const uint FileReadAttributes = 0x80;
    internal const uint FileWriteAttributes = 0x100;
    internal const uint FileWriteData = 0x02;
    internal const uint FileAppendData = 0x04;
    internal const uint DeleteAccess = 0x10000;
    internal const uint GenericRead = 0x80000000;
    internal const uint GenericWrite = 0x40000000;
    internal const uint ShareReadWrite = 0x03;
    internal const uint ShareDelete = 0x04;
    internal const uint AttributeNormal = 0x80;
    internal const uint AttributeReparsePoint = 0x400;
    internal const uint SynchronousIoNonAlert = 0x20;
    internal const uint NonDirectoryFile = 0x40;
    internal const uint OpenReparsePoint = 0x00200000;
    internal const uint GetReparsePoint = 0x000900A8;
    internal const uint SetReparsePoint = 0x000900A4;
    private const uint SymlinkTag = 0xA000000C;
    private const uint SymlinkErrorTag = 0x4C4D5953;

    internal static byte[] Create(string name, uint access, uint attributes, uint sharing, uint disposition, uint options)
    {
        byte[] encoded = Utf16(name);
        byte[] packet = Request(57, 56 + Math.Max(1, encoded.Length));
        Span<byte> body = packet.Body();
        Put32(body[4..], 2);
        Put32(body[24..], access);
        Put32(body[28..], attributes);
        Put32(body[32..], sharing);
        Put32(body[36..], disposition);
        Put32(body[40..], options);
        Put16(body[44..], HeaderSize + 56);
        Put16(body[46..], checked((ushort)encoded.Length));
        encoded.CopyTo(body[56..]);
        return packet;
    }

    internal static (WireId Id, SmbFileStat Stat) Opened(string name, ReadOnlySpan<byte> body)
    {
        Check(body, 88, 89, "create response");
        uint offset = U32(body[80..]);
        uint length = U32(body[84..]);
        if ((offset & 7) != 0 || (ulong)offset + length > (ulong)body.Length + HeaderSize)
            throw Broken("create response");

        var id = new WireId(body[64..80]);
        SmbFileStat stat = SmbFileStat.FromTimeFields(SmbPath.Base(name), (long)U64(body[48..]),
            (long)U64(body[40..]), U32(body[56..]), body[8..]);
        return (id, stat);
    }

    internal static byte[] WithId(ushort structure, int length, int fileIdOffset, WireId id)
    {
        byte[] packet = Request(structure, length);
        ((ReadOnlySpan<byte>)id).CopyTo(packet.Body()[fileIdOffset..]);
        return packet;
    }

    internal static ReadOnlyMemory<byte> InfoBuffer(ReadOnlyMemory<byte> body, string format)
    {
        Check(body.Span, 8, 9, format);
        return Buffer(body, U16(body.Span[2..]), U32(body.Span[4..]), 8, format);
    }

    internal static IReadOnlyList<SmbFileStat> DirectoryEntries(ReadOnlySpan<byte> entries)
    {
        var results = new List<SmbFileStat>();
        while (true)
        {
            if (entries.Length < FileDirInfoMinSize)
                throw Broken("query directory response");

            uint next = U32(entries);
            uint size = U32(entries[60..]);
            if (size > entries.Length - FileDirInfoMinSize ||
                (next != 0 && (next > entries.Length || next < FileDirInfoMinSize + size)))
                throw Broken("query directory response");

            string name = Utf16(entries.Slice(FileDirInfoMinSize, (int)size));
            if (name is not ("." or ".."))
                results.Add(SmbFileStat.FromTimeFields(name, (long)U64(entries[40..]),
                    (long)U64(entries[48..]), U32(entries[56..]), entries[8..]));

            if (next == 0)
                return results;

            entries = entries[(int)next..];
        }
    }

    internal static byte[] EncodeSymlink(string substitute, string print, bool relative)
    {
        byte[] target = Utf16(substitute);
        byte[] printed = Utf16(print);
        byte[] buffer = new byte[20 + target.Length + printed.Length];
        Put32(buffer, SymlinkTag);
        Put16(buffer.AsSpan(4), checked((ushort)(buffer.Length - 8)));
        Put16(buffer.AsSpan(10), (ushort)target.Length);
        Put16(buffer.AsSpan(12), (ushort)target.Length);
        Put16(buffer.AsSpan(14), (ushort)printed.Length);
        Put32(buffer.AsSpan(16), relative ? 1U : 0U);
        target.CopyTo(buffer, 20);
        printed.CopyTo(buffer, 20 + target.Length);
        return buffer;
    }

    internal static string DecodeSymlink(ReadOnlySpan<byte> buffer)
    {
        const string format = "symbolic link response data buffer";
        if (buffer.Length < 20 || U32(buffer) != SymlinkTag)
            throw Broken(format);
        int length = U16(buffer[4..]);
        if (length > buffer.Length - 8)
            throw Broken(format);
        return DisplayTarget(ReadLinkName(buffer[8..], length, format));
    }

    internal static string ResolveSymlinkError(string path, ReadOnlySpan<byte> buffer)
    {
        const string format = "symbolic link error response";
        if (buffer.Length < 28 || U32(buffer[4..]) != SymlinkErrorTag || U32(buffer[8..]) != SymlinkTag)
            throw Broken(format);

        uint totalLength = U32(buffer);
        int reparseLength = U16(buffer[12..]);
        int unparsedLength = U16(buffer[14..]) / 2;
        if (totalLength > buffer.Length - 4 || totalLength < 12 + reparseLength ||
            unparsedLength > path.Length || path.Length == 0)
            throw Broken(format);

        string target = DisplayTarget(ReadLinkName(buffer[16..], reparseLength, format));
        string remaining = path[(path.Length - unparsedLength)..];
        return (U32(buffer[24..]) & 1) != 0
            ? SmbPath.Dir(path[..(path.Length - unparsedLength)]) + target + remaining
            : target + remaining;
    }

    private static string ReadLinkName(ReadOnlySpan<byte> fields, int length, string format)
    {
        int targetOffset = U16(fields);
        int targetLength = U16(fields[2..]);
        int printOffset = U16(fields[4..]);
        int printLength = U16(fields[6..]);
        if (((targetOffset | printOffset) & 1) != 0 ||
            length < 12 + targetOffset + targetLength || length < 12 + printOffset + printLength)
            throw Broken(format);
        return Utf16(fields.Slice(12 + targetOffset, targetLength));
    }

    private static string DisplayTarget(string target)
    {
        if (target.StartsWith(@"\??\UNC\", StringComparison.Ordinal))
            return @"\\" + target[8..];
        if (target.StartsWith(@"\??\", StringComparison.Ordinal))
            return target[4..];
        return target;
    }
}
