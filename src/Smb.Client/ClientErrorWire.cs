using static Smb.Client.ClientWire;

namespace Smb.Client;

internal static class ClientErrorWire
{
    private const uint SymlinkErrorTag = 0x4C4D5953;
    internal const uint SymlinkTag = 0xA000000C;

    internal static byte[] EncodeError(ReadOnlyMemory<byte>? data, byte? contextCount = null)
    {
        var packet = Request(9, 8 + (data?.Length ?? 1));
        if (data is { } payload)
        {
            // The reference writes a two-byte size at offset two. The decoder reads ByteCount at offset four.
            Put16(packet.Body()[2..], unchecked((ushort)payload.Length));
            payload.Span.CopyTo(packet.Body()[8..]);
            if (contextCount is { } count)
                packet.Body()[2] = count;
        }
        return packet;
    }

    internal static ClientErrorResponse DecodeError(ReadOnlyMemory<byte> body)
    {
        const string format = "error response";
        var bytes = body.Span;
        Check(bytes, 8, 9, format);
        var length = U32(bytes[4..]);
        if (length > body.Length - 8)
            throw Broken(format);
        return new ClientErrorResponse(bytes[2], length, body.Slice(8, (int)length));
    }

    internal static byte[] EncodeContexts(IReadOnlyList<ClientErrorContext> contexts)
    {
        var total = 0;
        foreach (var context in contexts)
            total = checked(Align8(total) + 8 + context.Data.Length);

        var bytes = new byte[total];
        var offset = 0;
        foreach (var context in contexts)
        {
            offset = Align8(offset);
            var fields = bytes.AsSpan(offset);
            Put32(fields, (uint)context.Data.Length);
            Put32(fields[4..], context.Id);
            context.Data.Span.CopyTo(fields[8..]);
            offset += 8 + context.Data.Length;
        }

        return bytes;
    }

    internal static ClientErrorContext DecodeContext(ReadOnlyMemory<byte> bytes)
    {
        const string format = "error context response";
        var fields = bytes.Span;
        ClientMetadataWire.Need(fields, 8, format);
        var length = U32(fields);
        if (length > bytes.Length - 8)
            throw Broken(format);

        return new ClientErrorContext(U32(fields[4..]), bytes.Slice(8, (int)length));
    }

    internal static byte[] EncodeRequiredBufferLength(uint size)
    {
        var bytes = new byte[4];
        Put32(bytes, size);
        return bytes;
    }

    internal static uint DecodeRequiredBufferLength(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != 4)
            throw Broken("small buffer error response");
        return U32(bytes);
    }

    internal static byte[] EncodeSymbolicLinkError(ushort unparsedPathLength, uint flags, string target, string print)
    {
        var targetName = Utf16(target);
        var printName = Utf16(print);
        var bytes = new byte[28 + targetName.Length + printName.Length];
        Span<byte> fields = bytes;
        // The reference writes both path strings before writing flags over the first four path bytes.
        targetName.CopyTo(fields[24..]);
        printName.CopyTo(fields[(24 + targetName.Length)..]);
        Put32(fields, (uint)(fields.Length - 4));
        Put32(fields[4..], SymlinkErrorTag);
        Put32(fields[8..], SymlinkTag);
        Put16(fields[12..], checked((ushort)(fields.Length - 12)));
        Put16(fields[14..], unparsedPathLength);
        Put16(fields[18..], checked((ushort)targetName.Length));
        Put16(fields[20..], (ushort)targetName.Length);
        Put16(fields[22..], checked((ushort)printName.Length));
        Put32(fields[24..], flags);
        return bytes;
    }

    internal static ClientSymbolicLinkError DecodeSymbolicLinkError(ReadOnlySpan<byte> buffer)
    {
        const string format = "symbolic link error response";
        if (buffer.Length < 28 || U32(buffer[4..]) != SymlinkErrorTag || U32(buffer[8..]) != SymlinkTag)
            throw Broken(format);

        var totalLength = U32(buffer);
        var reparseLength = U16(buffer[12..]);
        if (totalLength > buffer.Length - 4 || totalLength < 12 + reparseLength)
            throw Broken(format);

        var names = ReadLinkNames(buffer[16..], reparseLength, format);
        return new ClientSymbolicLinkError(totalLength, SymlinkErrorTag, SymlinkTag, reparseLength, U16(buffer[14..]), names);
    }

    internal static ClientLinkNames ReadLinkNames(ReadOnlySpan<byte> fields, int length, string format)
    {
        var targetOffset = U16(fields);
        var targetLength = U16(fields[2..]);
        var printOffset = U16(fields[4..]);
        var printLength = U16(fields[6..]);
        if (((targetOffset | printOffset) & 1) != 0 ||
            length < 12 + targetOffset + targetLength || length < 12 + printOffset + printLength)
            throw Broken(format);
        return new ClientLinkNames(targetOffset, targetLength, printOffset, printLength, U32(fields[8..]),
            Utf16(fields.Slice(12 + targetOffset, targetLength)), Utf16(fields.Slice(12 + printOffset, printLength)));
    }
}

internal readonly record struct ClientErrorResponse
{
    public byte ContextCount { get; init; }
    public uint ByteCount { get; init; }
    public ReadOnlyMemory<byte> Data { get; init; }

    public ClientErrorResponse(byte ContextCount, uint ByteCount, ReadOnlyMemory<byte> Data)
    {
        this.ContextCount = ContextCount;
        this.ByteCount = ByteCount;
        this.Data = Data;
    }

    public void Deconstruct(out byte ContextCount, out uint ByteCount, out ReadOnlyMemory<byte> Data)
    {
        ContextCount = this.ContextCount;
        ByteCount = this.ByteCount;
        Data = this.Data;
    }
}

internal readonly record struct ClientErrorContext
{
    public uint Id { get; init; }
    public ReadOnlyMemory<byte> Data { get; init; }

    internal int Next => 8 + Align8(Data.Length);

    public ClientErrorContext(uint Id, ReadOnlyMemory<byte> Data)
    {
        this.Id = Id;
        this.Data = Data;
    }

    public void Deconstruct(out uint Id, out ReadOnlyMemory<byte> Data)
    {
        Id = this.Id;
        Data = this.Data;
    }
}

internal readonly record struct ClientLinkNames
{
    public ushort SubstituteNameOffset { get; init; }
    public ushort SubstituteNameLength { get; init; }
    public ushort PrintNameOffset { get; init; }
    public ushort PrintNameLength { get; init; }
    public uint Flags { get; init; }
    public string SubstituteName { get; init; }
    public string PrintName { get; init; }

    public ClientLinkNames(
        ushort SubstituteNameOffset,
        ushort SubstituteNameLength,
        ushort PrintNameOffset,
        ushort PrintNameLength,
        uint Flags,
        string SubstituteName,
        string PrintName)
    {
        this.SubstituteNameOffset = SubstituteNameOffset;
        this.SubstituteNameLength = SubstituteNameLength;
        this.PrintNameOffset = PrintNameOffset;
        this.PrintNameLength = PrintNameLength;
        this.Flags = Flags;
        this.SubstituteName = SubstituteName;
        this.PrintName = PrintName;
    }

    public void Deconstruct(
        out ushort SubstituteNameOffset,
        out ushort SubstituteNameLength,
        out ushort PrintNameOffset,
        out ushort PrintNameLength,
        out uint Flags,
        out string SubstituteName,
        out string PrintName)
    {
        SubstituteNameOffset = this.SubstituteNameOffset;
        SubstituteNameLength = this.SubstituteNameLength;
        PrintNameOffset = this.PrintNameOffset;
        PrintNameLength = this.PrintNameLength;
        Flags = this.Flags;
        SubstituteName = this.SubstituteName;
        PrintName = this.PrintName;
    }
}

internal readonly record struct ClientSymbolicLinkError
{
    public uint SymbolicLinkLength { get; init; }
    public uint SymbolicLinkErrorTag { get; init; }
    public uint ReparseTag { get; init; }
    public ushort ReparseDataLength { get; init; }
    public ushort UnparsedPathLength { get; init; }
    public ClientLinkNames Names { get; init; }

    public ClientSymbolicLinkError(
        uint SymbolicLinkLength,
        uint SymbolicLinkErrorTag,
        uint ReparseTag,
        ushort ReparseDataLength,
        ushort UnparsedPathLength,
        ClientLinkNames Names)
    {
        this.SymbolicLinkLength = SymbolicLinkLength;
        this.SymbolicLinkErrorTag = SymbolicLinkErrorTag;
        this.ReparseTag = ReparseTag;
        this.ReparseDataLength = ReparseDataLength;
        this.UnparsedPathLength = UnparsedPathLength;
        this.Names = Names;
    }

    public void Deconstruct(
        out uint SymbolicLinkLength,
        out uint SymbolicLinkErrorTag,
        out uint ReparseTag,
        out ushort ReparseDataLength,
        out ushort UnparsedPathLength,
        out ClientLinkNames Names)
    {
        SymbolicLinkLength = this.SymbolicLinkLength;
        SymbolicLinkErrorTag = this.SymbolicLinkErrorTag;
        ReparseTag = this.ReparseTag;
        ReparseDataLength = this.ReparseDataLength;
        UnparsedPathLength = this.UnparsedPathLength;
        Names = this.Names;
    }

    internal (string Parsed, string Unparsed) SplitPath(string path)
    {
        var count = UnparsedPathLength / 2;
        if (count > path.Length)
            return ("", "");
        return (path[..(path.Length - count)], path[(path.Length - count)..]);
    }
}
