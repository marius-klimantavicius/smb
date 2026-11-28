using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;
using System.Runtime.CompilerServices;
using System.Text;

namespace Smb.Kerberos;

public static class KerberosAsn
{
    public static byte[] EncodeLength(int length)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        if (length < 128)
            return [(byte)length];

        Span<byte> bytes = stackalloc byte[sizeof(int)];
        BinaryPrimitives.WriteInt32BigEndian(bytes, length);
        return EncodeLongFormLength(bytes);
    }

    public static (int ContentLength, int LengthHeaderSize) ReadLength(ReadOnlySpan<byte> encoded)
    {
        if (!Asn1Tag.TryDecode(encoded, out _, out var tagSize) || tagSize >= encoded.Length)
            throw new AsnContentException("Truncated ASN.1 header.");

        var bytes = encoded[tagSize..];
        int first = bytes[0];
        if (first < 128)
            return (first, 1);

        var count = first & 0x7F;
        if (count is < 1 or > sizeof(int) || count >= bytes.Length)
            throw new AsnContentException("Invalid ASN.1 length.");

        uint length = 0;
        for (var index = 1; index <= count; index++)
            length = (length << 8) | bytes[index];

        if (length > int.MaxValue)
            throw new AsnContentException("ASN.1 length exceeds the supported range.");

        return ((int)length, 1 + count);
    }

    /// <summary>Returns the reference helper's length field size for a one-byte ASN.1 tag.</summary>
    public static int GetLengthHeaderSize(ReadOnlySpan<byte> encoded)
    {
        if (encoded.Length < 2)
            throw new AsnContentException("Truncated ASN.1 header.");

        return encoded[1] < 128 ? 1 : 1 + (encoded[1] & 0x7F);
    }

    public static byte[] AddApplicationTag(ReadOnlySpan<byte> contents, int tagNumber)
    {
        var tag = Application(tagNumber);
        var length = EncodeLength(contents.Length);
        var tagSize = tag.CalculateEncodedSize();
        var result = new byte[checked(tagSize + length.Length + contents.Length)];
        tag.Encode(result);
        length.CopyTo(result, tagSize);
        contents.CopyTo(result.AsSpan(tagSize + length.Length));
        return result;
    }

    /// <summary>Encodes a length using the pinned gokrb5 helper's native integer width.</summary>
    /// <remarks>Representable negative lengths produce one byte containing the low eight bits.</remarks>
    /// <exception cref="ArgumentOutOfRangeException">
    /// The length is outside the signed native integer range, or it reaches the Go helper's
    /// divide-by-zero threshold (2^24 in a 32-bit process or 2^56 in a 64-bit process).
    /// </exception>
    public static byte[] MarshalLengthBytes(long length)
    {
        if (IntPtr.Size == sizeof(int))
            ArgumentOutOfRangeException.ThrowIfLessThan(length, int.MinValue);
        if (length < 128)
            return [unchecked((byte)length)];

        // The Go divisor becomes zero when it reaches 256 raised to the native byte width.
        var overflowThreshold = 1L << (8 * (IntPtr.Size - 1));
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(length, overflowThreshold);
        Span<byte> bytes = stackalloc byte[sizeof(long)];
        BinaryPrimitives.WriteInt64BigEndian(bytes, length);
        return EncodeLongFormLength(bytes);
    }

    /// <summary>Reads a length field starting at byte 1, as the pinned gokrb5 helper does.</summary>
    /// <remarks>
    /// The first byte is ignored. Long-form accumulation wraps at the native integer width, and the
    /// signed result is returned as a <see cref="long"/>. Only the length field needs to be present.
    /// </remarks>
    /// <exception cref="AsnContentException">The span ends before the complete length field.</exception>
    public static long GetLengthFromAsn(ReadOnlySpan<byte> encoded)
    {
        if (encoded.Length < 2)
            throw new AsnContentException("Truncated ASN.1 header.");

        int first = encoded[1];
        if (first < 128)
            return first;

        var count = first & 0x7F;
        if (count > encoded.Length - 2)
            throw new AsnContentException("Truncated ASN.1 length.");

        nint length = 0;
        foreach (var value in encoded.Slice(2, count))
            length = (length << 8) | value;

        return length;
    }

    internal static Asn1Tag Context(int tag) => new Asn1Tag(TagClass.ContextSpecific, tag, isConstructed: true);

    internal static Asn1Tag Application(int tag) => new Asn1Tag(TagClass.Application, tag, isConstructed: true);

    internal static bool HasField(AsnReader reader, int tag) => reader.HasData && reader.PeekTag().HasSameClassAndValue(Context(tag));

    internal static AsnReader ReadField(AsnReader reader, int tag) => reader.ReadSequence(Context(tag));

    internal static T Read<T>(AsnReader reader, int tag, Func<AsnReader, T> decode)
    {
        var field = ReadField(reader, tag);
        var value = decode(field);
        field.ThrowIfNotEmpty();
        return value;
    }

    internal static int ReadInt(AsnReader reader, int tag) => Read(reader, tag, static field => checked((int)field.ReadInteger()));

    internal static uint ReadUInt(AsnReader reader, int tag) => Read(reader, tag, static field => checked((uint)field.ReadInteger()));

    internal static long ReadLong(AsnReader reader, int tag) => Read(reader, tag, static field => checked((long)field.ReadInteger()));

    internal static byte[] ReadOctets(AsnReader reader, int tag) => Read(reader, tag, static field => field.ReadOctetString());

    internal static DateTimeOffset ReadTime(AsnReader reader, int tag) => Read(reader, tag, static field => field.ReadGeneralizedTime());

    internal static DateTimeOffset? ReadOptionalTime(AsnReader reader, int tag) => HasField(reader, tag) ? ReadTime(reader, tag) : null;

    internal static string ReadString(AsnReader reader, int tag) => Read(reader, tag, ReadString);

    internal static string ReadString(AsnReader reader) => Encoding.UTF8.GetString(ReadStringBytes(reader).Span);

    internal static ReadOnlyMemory<byte> ReadStringBytes(AsnReader reader)
    {
        var tag = new Asn1Tag(UniversalTagNumber.GeneralString);
        if (!reader.TryReadPrimitiveCharacterStringBytes(tag, out var value))
            ThrowInvalidGeneralString();

        return value;

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowInvalidGeneralString() => throw new AsnContentException("Expected a Kerberos GeneralString.");
    }

    internal static KerberosFlags ReadFlags(AsnReader reader, int tag) => Read(reader, tag, static field =>
    {
        if (!field.TryReadPrimitiveBitString(out var unusedBits, out var bytes))
            ThrowInvalidBitString();

        var bitLength = checked((int)(bytes.Length * 8L - unusedBits));
        return new KerberosFlags(bytes.Span, bitLength);

        [DoesNotReturn]
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void ThrowInvalidBitString() => throw new AsnContentException("Expected a primitive Kerberos BIT STRING.");
    });

    internal static AsnReader ReadApplication(ReadOnlyMemory<byte> encoding, int tag, bool allowPadding = false)
    {
        var reader = new AsnReader(encoding, AsnEncodingRules.DER);
        var outer = reader.ReadSequence(Application(tag));
        var body = outer.ReadSequence();
        outer.ThrowIfNotEmpty();
        if (!allowPadding)
            reader.ThrowIfNotEmpty();

        return body;
    }

    internal static T Decode<T>(ReadOnlyMemory<byte> encoding, Func<AsnReader, T> read)
    {
        var reader = new AsnReader(encoding, AsnEncodingRules.DER);
        var value = read(reader);
        reader.ThrowIfNotEmpty();
        return value;
    }

    internal static byte[] Encode(Action<AsnWriter> encode)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        try
        {
            encode(writer);
            return writer.Encode();
        }
        finally
        {
            writer.Reset();
        }
    }

    internal static byte[] EncodeApplication(int tag, Action<AsnWriter> encode)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        try
        {
            using (writer.PushSequence(Application(tag)))
            using (writer.PushSequence())
                encode(writer);
            return writer.Encode();
        }
        finally
        {
            writer.Reset();
        }
    }

    internal static void Write(AsnWriter writer, int tag, Action<AsnWriter> encode)
    {
        using (writer.PushSequence(Context(tag)))
            encode(writer);
    }

    internal static void WriteInt(AsnWriter writer, int tag, long value) => Write(writer, tag, field => field.WriteInteger(value));

    internal static void WriteOctets(AsnWriter writer, int tag, byte[] value) => Write(writer, tag, field => field.WriteOctetString(value));

    internal static void WriteTime(AsnWriter writer, int tag, DateTimeOffset value) => Write(writer, tag, field => field.WriteGeneralizedTime(value, omitFractionalSeconds: true));

    internal static void WriteString(AsnWriter writer, int tag, string value) => Write(writer, tag, field => WriteString(field, value));

    internal static void WriteString(AsnWriter writer, string value) => WriteStringBytes(writer, Encoding.UTF8.GetBytes(value));

    internal static void WriteStringBytes(AsnWriter writer, ReadOnlySpan<byte> value) => writer.WriteEncodedValue(Wrap((byte)UniversalTagNumber.GeneralString, value));

    internal static void WriteFlags(AsnWriter writer, int tag, KerberosFlags value)
    {
        var length = value.ByteLength;
        var bytes = length == sizeof(uint) ? stackalloc byte[sizeof(uint)] : new byte[length];
        value.CopyTo(bytes);

        var unusedBits = (8 - value.BitLength % 8) % 8;
        using (writer.PushSequence(Context(tag)))
            writer.WriteBitString(bytes, unusedBits);
    }

    internal static byte[] Wrap(byte tag, ReadOnlySpan<byte> contents)
    {
        var length = EncodeLength(contents.Length);
        var result = new byte[checked(1 + length.Length + contents.Length)];
        result[0] = tag;
        length.CopyTo(result, 1);
        contents.CopyTo(result.AsSpan(1 + length.Length));
        return result;
    }

    private static byte[] EncodeLongFormLength(ReadOnlySpan<byte> bytes)
    {
        var skip = 0;
        while (bytes[skip] == 0)
            skip++;

        return [(byte)(0x80 | (bytes.Length - skip)), .. bytes[skip..]];
    }
}
