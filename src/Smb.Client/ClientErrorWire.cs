using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

namespace Smb.Client;

internal static class ClientErrorWire
{
    private const uint SymlinkErrorTag = 0x4C4D5953;
    internal const uint SymlinkTag = 0xA000000C;

    internal static byte[] EncodeError(ReadOnlyMemory<byte>? data, byte? contextCount = null)
    {
        byte[] packet = Request(9, 8 + (data?.Length ?? 1));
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
        ReadOnlySpan<byte> bytes = body.Span;
        Check(bytes, 8, 9, format);
        uint length = U32(bytes[4..]);
        if (length > body.Length - 8)
            throw Broken(format);
        return new(bytes[2], length, body.Slice(8, (int)length));
    }

    internal static byte[] EncodeContexts(IReadOnlyList<ClientErrorContext> contexts)
    {
        int total = 0;
        foreach (ClientErrorContext context in contexts)
            total = checked(Align8(total) + 8 + context.Data.Length);

        var bytes = new byte[total];
        int offset = 0;
        foreach (ClientErrorContext context in contexts)
        {
            offset = Align8(offset);
            Span<byte> fields = bytes.AsSpan(offset);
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
        ReadOnlySpan<byte> fields = bytes.Span;
        ClientMetadataWire.Need(fields, 8, format);
        uint length = U32(fields);
        if (length > bytes.Length - 8)
            throw Broken(format);

        return new(U32(fields[4..]), bytes.Slice(8, (int)length));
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
        byte[] targetName = Utf16(target);
        byte[] printName = Utf16(print);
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

        uint totalLength = U32(buffer);
        ushort reparseLength = U16(buffer[12..]);
        if (totalLength > buffer.Length - 4 || totalLength < 12 + reparseLength)
            throw Broken(format);

        ClientLinkNames names = ReadLinkNames(buffer[16..], reparseLength, format);
        return new(totalLength, SymlinkErrorTag, SymlinkTag, reparseLength, U16(buffer[14..]), names);
    }

    internal static ClientLinkNames ReadLinkNames(ReadOnlySpan<byte> fields, int length, string format)
    {
        ushort targetOffset = U16(fields);
        ushort targetLength = U16(fields[2..]);
        ushort printOffset = U16(fields[4..]);
        ushort printLength = U16(fields[6..]);
        if (((targetOffset | printOffset) & 1) != 0 ||
            length < 12 + targetOffset + targetLength || length < 12 + printOffset + printLength)
            throw Broken(format);
        return new(targetOffset, targetLength, printOffset, printLength, U32(fields[8..]),
            Utf16(fields.Slice(12 + targetOffset, targetLength)), Utf16(fields.Slice(12 + printOffset, printLength)));
    }
}

internal readonly record struct ClientErrorResponse(byte ContextCount, uint ByteCount, ReadOnlyMemory<byte> Data);

internal readonly record struct ClientErrorContext(uint Id, ReadOnlyMemory<byte> Data)
{
    internal int Next => 8 + Align8(Data.Length);
}

internal readonly record struct ClientLinkNames(
    ushort SubstituteNameOffset, ushort SubstituteNameLength, ushort PrintNameOffset, ushort PrintNameLength,
    uint Flags, string SubstituteName, string PrintName);

internal readonly record struct ClientSymbolicLinkError(
    uint SymbolicLinkLength, uint SymbolicLinkErrorTag, uint ReparseTag, ushort ReparseDataLength,
    ushort UnparsedPathLength, ClientLinkNames Names)
{
    internal (string Parsed, string Unparsed) SplitPath(string path)
    {
        int count = UnparsedPathLength / 2;
        if (count > path.Length)
            return ("", "");
        return (path[..(path.Length - count)], path[(path.Length - count)..]);
    }
}
