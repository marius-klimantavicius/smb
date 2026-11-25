using System.Buffers;
using static Smb.Wire.WireConstants;
using static Smb.Wire.WireEncoding;

namespace Smb.Wire;

public static class WireResponses
{
    private const int ReadFixedSize = 16;

    public static void ReadResponseAppend(ArrayBufferWriter<byte> destination, ReadOnlySpan<byte> data)
    {
        var response = ReadResponseAlloc(destination, data.Length);
        data.CopyTo(ReadResponseData(response.Span));
        ReadResponseSetCount(destination, response.Span, data.Length);
    }

    // Reserve the body and payload without advancing the writer. Fill the payload before
    // calling ReadResponseSetCount. Keep this memory only while the reservation is active.
    public static Memory<byte> ReadResponseAlloc(ArrayBufferWriter<byte> destination, int length)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        var size = checked(ReadFixedSize + length);
        var response = destination.GetMemory(size)[..size];
        response.Span.Clear();
        Put16(response.Span[..2], 17);
        Put16(response.Span[2..4], (ushort)(destination.WrittenCount + ReadFixedSize));
        Put32(response.Span[4..8], (uint)length);
        return response;
    }

    public static Span<byte> ReadResponseData(Span<byte> response) => response[ReadFixedSize..];

    public static void ReadResponseSetCount(ArrayBufferWriter<byte> destination, Span<byte> response, int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(count, ReadResponseData(response).Length);
        Put32(response[4..8], (uint)count);
        destination.Advance(ReadFixedSize + count);
    }

    public static void WriteResponseAppend(ArrayBufferWriter<byte> destination, uint count)
    {
        const int size = 16;
        var body = Reserve(destination, size);
        Put16(body[..2], 17);
        Put32(body[4..8], count);
        destination.Advance(size);
    }

    public static void QueryInfoResponseAppend(ArrayBufferWriter<byte> destination, ReadOnlySpan<byte> info)
    {
        const int fixedSize = 8;
        var size = checked(fixedSize + info.Length);
        var body = Reserve(destination, size);
        Put16(body[..2], 9);
        Put16(body[2..4], (ushort)(destination.WrittenCount + fixedSize));
        Put32(body[4..8], (uint)info.Length);
        info.CopyTo(body[fixedSize..]);
        destination.Advance(size);
    }

    public static void SetInfoResponseAppend(ArrayBufferWriter<byte> destination) => destination.Write<byte>([2, 0]);
    public static void FlushResponseAppend(ArrayBufferWriter<byte> destination) => AppendSimple(destination);
    public static void LockResponseAppend(ArrayBufferWriter<byte> destination) => AppendSimple(destination);

    internal static void AppendSimple(ArrayBufferWriter<byte> destination) => destination.Write<byte>([4, 0, 0, 0]);

    public static void FileAllInformationAppend(
        ArrayBufferWriter<byte> destination, FileBasicInformation basic, FileStandardInformation standard)
    {
        basic.Append(destination);
        standard.Append(destination);
        const int trailingSize = 20;
        Reserve(destination, trailingSize);
        destination.Advance(trailingSize);
    }

    public static void IoctlResponseAppend(ArrayBufferWriter<byte> destination, uint controlCode, WireId fileId,
        ReadOnlySpan<byte> input, ReadOnlySpan<byte> output, uint flags)
    {
        const int fixedSize = 48;
        var size = checked(fixedSize + input.Length + output.Length);
        var body = Reserve(destination, size);
        Put16(body[..2], 49);
        Put32(body[4..8], controlCode);
        ((ReadOnlySpan<byte>)fileId).CopyTo(body[8..24]);
        if (!input.IsEmpty)
        {
            Put32(body[24..28], HeaderSize + fixedSize);
            Put32(body[28..32], (uint)input.Length);
        }

        if (!input.IsEmpty || !output.IsEmpty)
        {
            Put32(body[32..36], (uint)(HeaderSize + fixedSize + input.Length));
            Put32(body[36..40], (uint)output.Length);
        }

        input.CopyTo(body[fixedSize..]);
        output.CopyTo(body[(fixedSize + input.Length)..]);
        Put32(body[40..44], flags);
        destination.Advance(size);
    }
}
