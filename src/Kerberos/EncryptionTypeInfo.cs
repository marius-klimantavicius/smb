using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Text;

namespace Smb.Kerberos;

public sealed record EncryptionTypeInfo(EncryptionType Type, string? Salt, byte[]? Parameters)
{
    /// <summary>The original salt bytes from PA-DATA. Null indicates that the decoded field was absent or that the value was constructed from text.</summary>
    public ReadOnlyMemory<byte>? SaltBytes { get; internal init; }

    public uint? Iterations => Parameters is { Length: 4 } ? BinaryPrimitives.ReadUInt32BigEndian(Parameters) : null;

    // Preserve the equality of the original text projection when raw bytes are attached to it.
    public bool Equals(EncryptionTypeInfo? other)
        => other is not null && Type == other.Type && Salt == other.Salt && Parameters == other.Parameters;

    public override int GetHashCode() => HashCode.Combine(Type, Salt, Parameters);
}

/// <summary>An ETYPE-INFO entry with an optional OCTET STRING salt.</summary>
public sealed record EncryptionTypeInfoEntry(EncryptionType Type, byte[]? Salt)
{
    /// <summary>A UTF-8 view of <see cref="Salt"/> with replacement for invalid bytes.</summary>
    public string? SaltText => Salt is { } bytes ? Encoding.UTF8.GetString(bytes) : null;

    public static EncryptionTypeInfoEntry Decode(ReadOnlyMemory<byte> encoded) => KerberosAsn.Decode(encoded, Read);

    public byte[] Encode() => KerberosAsn.Encode(Write);

    public static IReadOnlyList<EncryptionTypeInfoEntry> DecodeSequence(ReadOnlyMemory<byte> encoded)
        => KerberosAsn.Decode(encoded, static parent =>
        {
            AsnReader sequence = parent.ReadSequence();
            var entries = new List<EncryptionTypeInfoEntry>();
            while (sequence.HasData)
                entries.Add(Read(sequence));
            return entries.AsReadOnly();
        });

    public static byte[] EncodeSequence(IReadOnlyList<EncryptionTypeInfoEntry> entries)
        => KerberosAsn.Encode(writer =>
        {
            using (writer.PushSequence())
                foreach (EncryptionTypeInfoEntry entry in entries)
                    entry.Write(writer);
        });

    private static EncryptionTypeInfoEntry Read(AsnReader parent)
    {
        AsnReader reader = parent.ReadSequence();
        var type = (EncryptionType)KerberosAsn.ReadInt(reader, 0);
        byte[]? salt = KerberosAsn.HasField(reader, 1) ? KerberosAsn.ReadOctets(reader, 1) : null;
        reader.ThrowIfNotEmpty();
        return new(type, salt);
    }

    private void Write(AsnWriter writer)
    {
        using (writer.PushSequence())
        {
            KerberosAsn.WriteInt(writer, 0, (int)Type);
            if (Salt is { } salt)
                KerberosAsn.WriteOctets(writer, 1, salt);
        }
    }
}

/// <summary>An ETYPE-INFO2 entry with an optional GeneralString salt and optional OCTET STRING parameters.</summary>
public sealed record EncryptionTypeInfo2Entry(EncryptionType Type, string? Salt, byte[]? Parameters)
{
    private readonly string? salt = Salt;
    private readonly byte[]? originalSaltBytes;

    private EncryptionTypeInfo2Entry(EncryptionType type, byte[]? saltBytes, byte[]? parameters)
        : this(type, saltBytes is null ? null : Encoding.UTF8.GetString(saltBytes), parameters)
        => originalSaltBytes = saltBytes;

    /// <summary>A UTF-8 view of the salt with replacement for invalid bytes.</summary>
    public string? Salt
    {
        get => salt;
        init
        {
            salt = value;
            originalSaltBytes = null;
        }
    }

    /// <summary>The GeneralString contents, or null when the salt is absent. A salt supplied as text is encoded as UTF-8.</summary>
    public ReadOnlyMemory<byte>? SaltBytes
    {
        get
        {
            if (originalSaltBytes is { } bytes)
                return new ReadOnlyMemory<byte>(bytes);
            if (Salt is { } text)
                return new ReadOnlyMemory<byte>(Encoding.UTF8.GetBytes(text));
            return null;
        }
    }

    public static EncryptionTypeInfo2Entry Decode(ReadOnlyMemory<byte> encoded) => KerberosAsn.Decode(encoded, Read);

    public byte[] Encode() => KerberosAsn.Encode(Write);

    public static IReadOnlyList<EncryptionTypeInfo2Entry> DecodeSequence(ReadOnlyMemory<byte> encoded)
        => KerberosAsn.Decode(encoded, static parent =>
        {
            AsnReader sequence = parent.ReadSequence();
            var entries = new List<EncryptionTypeInfo2Entry>();
            while (sequence.HasData)
                entries.Add(Read(sequence));
            return entries.AsReadOnly();
        });

    public static byte[] EncodeSequence(IReadOnlyList<EncryptionTypeInfo2Entry> entries)
        => KerberosAsn.Encode(writer =>
        {
            using (writer.PushSequence())
                foreach (EncryptionTypeInfo2Entry entry in entries)
                    entry.Write(writer);
        });

    private static EncryptionTypeInfo2Entry Read(AsnReader parent)
    {
        AsnReader reader = parent.ReadSequence();
        var type = (EncryptionType)KerberosAsn.ReadInt(reader, 0);
        byte[]? salt = KerberosAsn.HasField(reader, 1)
            ? KerberosAsn.Read(reader, 1, KerberosAsn.ReadStringBytes).ToArray() : null;
        byte[]? parameters = KerberosAsn.HasField(reader, 2) ? KerberosAsn.ReadOctets(reader, 2) : null;
        reader.ThrowIfNotEmpty();
        return new(type, salt, parameters);
    }

    private void Write(AsnWriter writer)
    {
        using (writer.PushSequence())
        {
            KerberosAsn.WriteInt(writer, 0, (int)Type);
            if (SaltBytes is { } salt)
                KerberosAsn.Write(writer, 1, field => KerberosAsn.WriteStringBytes(field, salt.Span));
            if (Parameters is { } parameters)
                KerberosAsn.WriteOctets(writer, 2, parameters);
        }
    }
}
