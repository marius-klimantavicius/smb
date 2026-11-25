using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Text;

namespace Smb.Kerberos;

internal static class KerberosAsn
{
    internal static Asn1Tag Context(int tag) => new(TagClass.ContextSpecific, tag, isConstructed: true);

    internal static Asn1Tag Application(int tag) => new(TagClass.Application, tag, isConstructed: true);

    internal static bool HasField(AsnReader reader, int tag)
        => reader.HasData && reader.PeekTag().HasSameClassAndValue(Context(tag));

    internal static AsnReader ReadField(AsnReader reader, int tag) => reader.ReadSequence(Context(tag));

    internal static T Read<T>(AsnReader reader, int tag, Func<AsnReader, T> decode)
    {
        AsnReader field = ReadField(reader, tag);
        T value = decode(field);
        field.ThrowIfNotEmpty();
        return value;
    }

    internal static int ReadInt(AsnReader reader, int tag)
        => Read(reader, tag, static field => checked((int)field.ReadInteger()));

    internal static uint ReadUInt(AsnReader reader, int tag)
        => Read(reader, tag, static field => checked((uint)field.ReadInteger()));

    internal static long ReadLong(AsnReader reader, int tag)
        => Read(reader, tag, static field => checked((long)field.ReadInteger()));

    internal static byte[] ReadOctets(AsnReader reader, int tag)
        => Read(reader, tag, static field => field.ReadOctetString());

    internal static DateTimeOffset ReadTime(AsnReader reader, int tag)
        => Read(reader, tag, static field => field.ReadGeneralizedTime());

    internal static DateTimeOffset? ReadOptionalTime(AsnReader reader, int tag)
        => HasField(reader, tag) ? ReadTime(reader, tag) : null;

    internal static string ReadString(AsnReader reader, int tag)
        => Read(reader, tag, ReadString);

    internal static string ReadString(AsnReader reader)
    {
        var tag = new Asn1Tag(UniversalTagNumber.GeneralString);
        if (reader.PeekTag() != tag)
            throw new AsnContentException("Expected a Kerberos GeneralString.");
        ReadOnlySpan<byte> value = reader.ReadEncodedValue().Span;
        int lengthByte = value[1];
        int offset = lengthByte < 128 ? 2 : 2 + (lengthByte & 0x7F);
        return Encoding.UTF8.GetString(value[offset..]);
    }

    internal static KerberosFlags ReadFlags(AsnReader reader, int tag)
    {
        byte[] bytes = Read(reader, tag, static field => field.ReadBitString(out _));
        Span<byte> flags = stackalloc byte[sizeof(uint)];
        flags.Clear();
        bytes.AsSpan(0, Math.Min(bytes.Length, flags.Length)).CopyTo(flags);
        return new(BinaryPrimitives.ReadUInt32BigEndian(flags));
    }

    internal static AsnReader ReadApplication(ReadOnlyMemory<byte> encoding, int tag, bool allowPadding = false)
    {
        AsnReader reader = new(encoding, AsnEncodingRules.DER);
        AsnReader outer = reader.ReadSequence(Application(tag));
        AsnReader body = outer.ReadSequence();
        outer.ThrowIfNotEmpty();
        if (!allowPadding)
            reader.ThrowIfNotEmpty();
        return body;
    }

    internal static byte[] EncodeApplication(int tag, Action<AsnWriter> encode)
    {
        AsnWriter writer = new(AsnEncodingRules.DER);
        using (writer.PushSequence(Application(tag)))
        using (writer.PushSequence())
            encode(writer);
        return writer.Encode();
    }

    internal static void Write(AsnWriter writer, int tag, Action<AsnWriter> encode)
    {
        using (writer.PushSequence(Context(tag)))
            encode(writer);
    }

    internal static void WriteInt(AsnWriter writer, int tag, long value)
        => Write(writer, tag, field => field.WriteInteger(value));

    internal static void WriteOctets(AsnWriter writer, int tag, byte[] value)
        => Write(writer, tag, field => field.WriteOctetString(value));

    internal static void WriteTime(AsnWriter writer, int tag, DateTimeOffset value)
        => Write(writer, tag, field => field.WriteGeneralizedTime(value, omitFractionalSeconds: true));

    internal static void WriteString(AsnWriter writer, int tag, string value)
        => Write(writer, tag, field => WriteString(field, value));

    internal static void WriteString(AsnWriter writer, string value)
        => writer.WriteEncodedValue(Wrap(0x1B, Encoding.UTF8.GetBytes(value)));

    internal static void WriteFlags(AsnWriter writer, int tag, KerberosFlags value)
    {
        Span<byte> bytes = stackalloc byte[sizeof(uint)];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value.Value);
        using (writer.PushSequence(Context(tag)))
            writer.WriteBitString(bytes);
    }

    internal static byte[] Wrap(byte tag, ReadOnlySpan<byte> contents)
    {
        int length = contents.Length;
        Span<byte> lengthBytes = stackalloc byte[sizeof(int)];
        BinaryPrimitives.WriteInt32BigEndian(lengthBytes, length);
        int skip = 0;
        while (skip < lengthBytes.Length - 1 && lengthBytes[skip] == 0)
            skip++;

        int lengthSize = length < 128 ? 1 : 1 + lengthBytes.Length - skip;
        byte[] result = new byte[checked(1 + lengthSize + length)];
        result[0] = tag;
        if (length < 128)
            result[1] = (byte)length;
        else
        {
            result[1] = (byte)(0x80 | (lengthSize - 1));
            lengthBytes[skip..].CopyTo(result.AsSpan(2));
        }
        contents.CopyTo(result.AsSpan(1 + lengthSize));
        return result;
    }
}
