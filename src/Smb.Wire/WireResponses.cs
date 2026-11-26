using System.Buffers;
using System.Runtime.InteropServices;
using static Smb.Wire.WireConstants;
using static Smb.Wire.WireEncoding;

namespace Smb.Wire;

public static class WireResponses
{
    private const int ReadFixedSize = 16;

    public static void ReadResponseAppend(ArrayBufferWriter<byte> destination, ReadOnlySpan<byte> data)
    {
        var start = destination.WrittenCount;
        var body = AppendBufferedResponse(destination, ReadFixedSize, data);
        WriteReadResponseHeader(body, start, data.Length);
    }

    /// <summary>
    /// Reserves the READ body and payload without advancing the writer. Fill the payload and
    /// commit the actual count before writing anything else to the same writer.
    /// </summary>
    /// <returns>Writable memory valid while the reservation is active.</returns>
    public static Memory<byte> ReadResponseAlloc(ArrayBufferWriter<byte> destination, int length)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        var size = checked(ReadFixedSize + length);
        var response = destination.GetMemory(size)[..size];
        InitializeReadResponse(response.Span, destination.WrittenCount, length);
        return response;
    }

    /// <summary>
    /// Reserves a READ body and payload after the first <paramref name="start"/> bytes of a
    /// caller-owned buffer. The buffer must have space for those bytes, the 16-byte body,
    /// and the reserved payload.
    /// </summary>
    /// <returns>A writable view of the prefix and the entire reservation in the supplied buffer.</returns>
    public static Memory<byte> ReadResponseAlloc(Memory<byte> destination, int start, int length)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(start);
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        var size = checked(ReadFixedSize + length);
        var packet = destination[..checked(start + size)];
        InitializeReadResponse(packet.Span[start..], start, length);
        return packet;
    }

    /// <summary>
    /// Reserves a READ body and payload after the first <paramref name="start"/> bytes of a
    /// caller-owned buffer. If the reservation exceeds the buffer length, replaces
    /// <paramref name="destination"/> with a new buffer containing the existing prefix.
    /// </summary>
    /// <param name="destination">Writable storage, or default memory for an empty prefix.</param>
    /// <param name="start">The prefix length within the supplied storage.</param>
    /// <param name="length">The number of payload bytes to reserve.</param>
    /// <returns>A writable view containing the prefix, the 16-byte body, and the reserved payload.</returns>
    public static Memory<byte> ReadResponseAlloc(ref Memory<byte> destination, int start, int length)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(start);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(start, destination.Length);
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        var requiredLength = checked(start + ReadFixedSize + length);

        var buffer = destination;
        if (requiredLength > buffer.Length)
        {
            buffer = new byte[requiredLength];
            destination[..start].CopyTo(buffer);
        }

        var packet = buffer[..requiredLength];
        InitializeReadResponse(packet.Span[start..], start, length);
        destination = buffer;
        return packet;
    }

    public static Span<byte> ReadResponseData(Span<byte> response) => response[ReadFixedSize..];

    /// <summary>Gets the writable payload of a packet returned by a caller-owned buffer overload.</summary>
    public static Memory<byte> ReadResponseData(Memory<byte> packet, int start) => packet[start..][ReadFixedSize..];

    public static void ReadResponseSetCount(ArrayBufferWriter<byte> destination, Span<byte> response, int count)
    {
        SetReadResponseCount(response, count);
        destination.Advance(ReadFixedSize + count);
    }

    /// <summary>
    /// Sets the actual READ payload count in the caller-owned packet and returns its committed slice.
    /// Pass the same <paramref name="start"/> used to reserve the packet. Earlier views keep their lengths.
    /// </summary>
    public static Memory<byte> ReadResponseSetCount(Memory<byte> packet, int start, int count)
    {
        SetReadResponseCount(packet.Span[start..], count);
        return packet[..(start + ReadFixedSize + count)];
    }

    private static void InitializeReadResponse(Span<byte> response, int start, int length)
    {
        response.Clear();
        WriteReadResponseHeader(response, start, length);
    }

    private static void WriteReadResponseHeader(Span<byte> response, int start, int length)
    {
        Put16(response[..2], 17);
        Put16(response[2..4], (ushort)(start + ReadFixedSize));
        Put32(response[4..8], (uint)length);
    }

    private static void SetReadResponseCount(Span<byte> response, int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(count, ReadResponseData(response).Length);
        Put32(response[4..8], (uint)count);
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
        var start = destination.WrittenCount;
        var body = AppendBufferedResponse(destination, fixedSize, info);
        Put16(body[..2], 9);
        Put16(body[2..4], (ushort)(start + fixedSize));
        Put32(body[4..8], (uint)info.Length);
    }

    private static Span<byte> AppendBufferedResponse(ArrayBufferWriter<byte> destination, int fixedSize, ReadOnlySpan<byte> data)
    {
        var start = destination.WrittenCount;
        _ = checked(start + fixedSize + data.Length);
        // Go appends a zeroed header first. The payload can alias that storage even if its append grows the buffer.
        Reserve(destination, fixedSize);
        destination.Advance(fixedSize);
        if (!data.IsEmpty)
        {
            data.CopyTo(destination.GetSpan(data.Length));
            destination.Advance(data.Length);
        }
        return MemoryMarshal.AsMemory(destination.WrittenMemory).Span.Slice(start, fixedSize);
    }

    public static void SetInfoResponseAppend(ArrayBufferWriter<byte> destination) => AppendFixedResponse(destination, [2, 0]);
    public static void FlushResponseAppend(ArrayBufferWriter<byte> destination) => AppendSimple(destination);
    public static void LockResponseAppend(ArrayBufferWriter<byte> destination) => AppendSimple(destination);

    internal static void AppendSimple(ArrayBufferWriter<byte> destination) => AppendFixedResponse(destination, [4, 0, 0, 0]);

    private static void AppendFixedResponse(ArrayBufferWriter<byte> destination, ReadOnlySpan<byte> body)
    {
        // Request room for the complete body before modifying the writer's storage.
        body.CopyTo(destination.GetSpan(body.Length));
        destination.Advance(body.Length);
    }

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
