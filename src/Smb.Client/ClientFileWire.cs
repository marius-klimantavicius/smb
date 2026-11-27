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

    internal static byte[] Create(string name, uint access, uint attributes, uint sharing, uint disposition, uint options) =>
        ClientRequestWire.EncodeCreate(
            new ClientCreateRequest(0, 0, 2, 0, access, attributes, sharing, disposition, options, 0, 0, 0, 0, name, default), null);

    internal static (WireId Id, SmbFileStat Stat) Opened(string name, ReadOnlyMemory<byte> body)
    {
        var response = ClientResponseWire.DecodeCreate(body);
        return (response.FileId, response.Metadata.Stat(SmbPath.Base(name)));
    }

    internal static byte[] WithId(ushort structure, int length, int fileIdOffset, WireId id)
    {
        var packet = Request(structure, length);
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
        SmbFileStat.TimestampZone? zone = null;
        while (true)
        {
            var entry = DecodeDirectoryEntry(entries);
            if (entry.Name is not ("." or ".."))
            {
                // Verify the zone once per page. The next response captures the current zone again.
                zone ??= SmbFileStat.TimestampZone.Capture();
                results.Add(entry.Metadata.Stat(entry.Name, zone));
            }

            if (entry.NextOffset == 0)
                return results;
            if (entry.NextOffset > entries.Length || entry.NextOffset < FileDirInfoMinSize + entry.NameLength)
                throw Broken("query directory response");

            entries = entries[(int)entry.NextOffset..];
        }
    }

    internal static ClientDirectoryInformation DecodeDirectoryEntry(ReadOnlySpan<byte> entry)
    {
        const string format = "query directory response";
        ClientMetadataWire.Need(entry, FileDirInfoMinSize, format);
        var nameLength = U32(entry[60..]);
        if (nameLength > entry.Length - FileDirInfoMinSize)
            throw Broken(format);

        var metadata = new ClientFileMetadata(new ClientFiletime(U64(entry[8..])), new ClientFiletime(U64(entry[16..])),
            new ClientFiletime(U64(entry[24..])), new ClientFiletime(U64(entry[32..])), (long)U64(entry[48..]), (long)U64(entry[40..]),
            U32(entry[56..]));
        return new ClientDirectoryInformation(U32(entry), U32(entry[4..]), nameLength, Utf16(entry.Slice(FileDirInfoMinSize, (int)nameLength)), metadata);
    }

    internal static byte[] EncodeSymlink(string substitute, string print, bool relative)
    {
        var target = Utf16(substitute);
        var printed = Utf16(print);
        var buffer = new byte[20 + target.Length + printed.Length];
        Put32(buffer, ClientErrorWire.SymlinkTag);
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
        if (buffer.Length < 20 || U32(buffer) != ClientErrorWire.SymlinkTag)
            throw Broken(format);
        int length = U16(buffer[4..]);
        if (length > buffer.Length - 8)
            throw Broken(format);
        return DisplayTarget(ClientErrorWire.ReadLinkNames(buffer[8..], length, format).SubstituteName);
    }

    internal static string ResolveSymlinkError(string path, ReadOnlySpan<byte> buffer)
    {
        var error = ClientErrorWire.DecodeSymbolicLinkError(buffer);
        (var parsed, var unparsed) = error.SplitPath(path);
        if (parsed.Length == 0 && unparsed.Length == 0)
            throw Broken("symbolic link error response");

        var target = DisplayTarget(error.Names.SubstituteName);
        return (error.Names.Flags & 1) != 0
            ? SmbPath.Dir(parsed) + target + unparsed
            : target + unparsed;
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

internal readonly record struct ClientDirectoryInformation
{
    public uint NextOffset { get; init; }
    public uint FileIndex { get; init; }
    public uint NameLength { get; init; }
    public string Name { get; init; }
    public ClientFileMetadata Metadata { get; init; }

    public ClientDirectoryInformation(
        uint NextOffset,
        uint FileIndex,
        uint NameLength,
        string Name,
        ClientFileMetadata Metadata)
    {
        this.NextOffset = NextOffset;
        this.FileIndex = FileIndex;
        this.NameLength = NameLength;
        this.Name = Name;
        this.Metadata = Metadata;
    }

    public void Deconstruct(
        out uint NextOffset,
        out uint FileIndex,
        out uint NameLength,
        out string Name,
        out ClientFileMetadata Metadata)
    {
        NextOffset = this.NextOffset;
        FileIndex = this.FileIndex;
        NameLength = this.NameLength;
        Name = this.Name;
        Metadata = this.Metadata;
    }
}
