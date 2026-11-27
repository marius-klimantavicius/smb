using System.Buffers.Binary;
using System.Text;
using Smb.Wire;
using static Smb.Wire.WireConstants;

namespace Smb.Client;

internal static class ClientWire
{
    internal const uint ShareEncryptData = 0x8000;
    internal const uint BufferOverflow = 0x80000005;
    internal const uint CannotDelete = 0xC0000121;
    internal const uint NotifyEnumDirectory = 0x0000010C;
    internal const uint StoppedOnSymlink = 0x8000002D;

    internal static int ContextListLength(int start, IReadOnlyList<ReadOnlyMemory<byte>>? contexts)
    {
        var size = start;
        if (contexts is not null)
        {
            foreach (var context in contexts)
                size = checked(Align8(size) + context.Length);
        }
        return size;
    }

    internal static uint WriteContexts(Span<byte> bytes, int start, IReadOnlyList<ReadOnlyMemory<byte>>? contexts,
        bool updateNext) => WriteContexts(bytes, start, contexts, updateNext, out _);

    internal static void WriteCreateContexts(Span<byte> body, int start, int fieldOffset,
        IReadOnlyList<ReadOnlyMemory<byte>>? contexts)
    {
        // The caller initializes padding and fields that Go leaves unwritten.
        if (contexts is { Count: > 0 })
            Put32(body[fieldOffset..], (uint)(HeaderSize + Align8(start)));

        WriteContexts(body, start, contexts, true, out var end);
        Put32(body[(fieldOffset + 4)..], (uint)(end - start));
    }

    internal static ushort U16(ReadOnlySpan<byte> bytes) => BinaryPrimitives.ReadUInt16LittleEndian(bytes);
    internal static uint U32(ReadOnlySpan<byte> bytes) => BinaryPrimitives.ReadUInt32LittleEndian(bytes);
    internal static ulong U64(ReadOnlySpan<byte> bytes) => BinaryPrimitives.ReadUInt64LittleEndian(bytes);
    internal static void Put16(Span<byte> bytes, ushort value) => BinaryPrimitives.WriteUInt16LittleEndian(bytes, value);
    internal static void Put32(Span<byte> bytes, uint value) => BinaryPrimitives.WriteUInt32LittleEndian(bytes, value);
    internal static void Put64(Span<byte> bytes, ulong value) => BinaryPrimitives.WriteUInt64LittleEndian(bytes, value);
    internal static int Align8(int size) => (size + 7) & ~7;

    internal static int Utf16ByteCount(string value) => Encoding.Unicode.GetByteCount(value);
    internal static int Utf16(string value, Span<byte> destination) => Encoding.Unicode.GetBytes(value, destination);
    internal static byte[] Utf16(string value) => Encoding.Unicode.GetBytes(value);
    internal static string Utf16(ReadOnlySpan<byte> bytes)
    {
        bytes = bytes[..(bytes.Length & ~1)];
        if (bytes.Length >= 2 && U16(bytes[^2..]) == 0)
            bytes = bytes[..^2];
        return Encoding.Unicode.GetString(bytes);
    }

    internal static byte[] Request(ushort structureSize, int length)
    {
        var bytes = new byte[HeaderSize + length];
        Put16(bytes.AsSpan(HeaderSize), structureSize);
        return bytes;
    }

    internal static Span<byte> Body(this byte[] message) => message.AsSpan(HeaderSize);

    internal static ReadOnlyMemory<byte> Buffer(ReadOnlyMemory<byte> body, uint offset, uint length,
        int minimumOffset, string format)
    {
        if (offset < HeaderSize + minimumOffset)
        {
            if (length == 0)
                return default;
            throw Broken(format);
        }
        var start = offset - HeaderSize;
        if (start > body.Length || length > body.Length - start)
            throw Broken(format);
        return body.Slice((int)start, (int)length);
    }

    internal static void Check(ReadOnlySpan<byte> body, int minimum, ushort structureSize, string format)
    {
        if (body.Length < minimum || U16(body) != structureSize)
            throw Broken(format);
    }

    internal static SmbInvalidResponseException Broken(string format) => new SmbInvalidResponseException($"broken {format} format");

    internal static SmbResponseException DecodeError(uint status, ReadOnlyMemory<byte> body)
    {
        var response = ClientErrorWire.DecodeError(body);
        var data = response.Data;
        if (response.ContextCount == 0)
            return new SmbResponseException(status, [data]);

        var contexts = new ReadOnlyMemory<byte>[response.ContextCount];
        for (var i = 0; i < contexts.Length; i++)
        {
            var context = ClientErrorWire.DecodeContext(data);
            contexts[i] = context.Data;
            if (context.Next > data.Length)
                throw Broken("error context response");
            data = data[context.Next..];
        }

        return new SmbResponseException(status, contexts);
    }

    private static uint WriteContexts(Span<byte> bytes, int start, IReadOnlyList<ReadOnlyMemory<byte>>? contexts,
        bool updateNext, out int end)
    {
        end = start;
        if (contexts is not { Count: > 0 })
            return 0;

        var offset = Align8(start);
        var first = offset;
        for (var i = 0; i < contexts.Count; i++)
        {
            var context = contexts[i].Span;
            context.CopyTo(bytes[offset..]);
            // Go links CREATE contexts by their unpadded size and aligns the next independently.
            if (updateNext && i < contexts.Count - 1)
                Put32(bytes[offset..], (uint)context.Length);
            end = offset + context.Length;
            offset = Align8(end);
        }
        return (uint)(HeaderSize + first);
    }
}

internal readonly record struct ClientResponse
{
    public Header Header { get; init; }
    public ReadOnlyMemory<byte> Packet { get; init; }
    public int ReadLength { get; init; }
    public ushort BorrowedCredits { get; init; }

    internal ReadOnlyMemory<byte> Body => Packet.IsEmpty ? default : Packet[HeaderSize..];

    public ClientResponse(Header Header, ReadOnlyMemory<byte> Packet, int ReadLength = 0, ushort BorrowedCredits = 0)
    {
        this.Header = Header;
        this.Packet = Packet;
        this.ReadLength = ReadLength;
        this.BorrowedCredits = BorrowedCredits;
    }

    public void Deconstruct(
        out Header Header,
        out ReadOnlyMemory<byte> Packet,
        out int ReadLength,
        out ushort BorrowedCredits)
    {
        Header = this.Header;
        Packet = this.Packet;
        ReadLength = this.ReadLength;
        BorrowedCredits = this.BorrowedCredits;
    }

    internal ReadOnlyMemory<byte> Accept(ushort command, bool admitOverflow = false)
    {
        if (Header.Command != command)
            throw new SmbInvalidResponseException($"expected command: {command}, got {Header.Command}");

        return Header.Status switch
        {
            StatusSuccess => Body,
            StatusMoreProcessingRequired when command == CmdSessionSetup => Body,
            ClientWire.BufferOverflow when command == CmdIoctl && admitOverflow => Body,
            StatusObjectNameCollision => throw new SmbAlreadyExistsException(Header.Status),
            StatusObjectNameNotFound or StatusObjectPathNotFound => throw new FileNotFoundException(
                "file does not exist", new SmbResponseException(Header.Status)),
            StatusAccessDenied or ClientWire.CannotDelete => throw new UnauthorizedAccessException(
                "permission denied", new SmbResponseException(Header.Status)),
            ClientWire.BufferOverflow when command is CmdQueryInfo or CmdRead ||
                (command == CmdIoctl && Body.Length >= 48 && ClientWire.U16(Body.Span) == 49) =>
                throw new SmbResponseException(Header.Status),
            ClientWire.NotifyEnumDirectory when command == CmdChangeNotify => throw new SmbResponseException(Header.Status),
            _ => throw ClientWire.DecodeError(Header.Status, Body)
        };
    }
}
