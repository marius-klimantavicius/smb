using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Text;

namespace Smb.Kerberos;

public sealed record EncryptionTypeInfo
{
    public EncryptionType Type { get; init; }
    public string? Salt { get; init; }
    public byte[]? Parameters { get; init; }

    /// <summary>The original salt bytes from PA-DATA. Null indicates that the decoded field was absent or that the value was constructed from text.</summary>
    public ReadOnlyMemory<byte>? SaltBytes { get; internal init; }

    public uint? Iterations => Parameters is { Length: 4 } ? BinaryPrimitives.ReadUInt32BigEndian(Parameters) : null;

    public EncryptionTypeInfo(EncryptionType Type, string? Salt, byte[]? Parameters)
    {
        this.Type = Type;
        this.Salt = Salt;
        this.Parameters = Parameters;
    }

    public void Deconstruct(out EncryptionType Type, out string? Salt, out byte[]? Parameters)
    {
        Type = this.Type;
        Salt = this.Salt;
        Parameters = this.Parameters;
    }

    // Preserve the equality of the original text projection when raw bytes are attached to it.
    public bool Equals(EncryptionTypeInfo? other)
        => other is not null && Type == other.Type && Salt == other.Salt && Parameters == other.Parameters;

    public override int GetHashCode() => HashCode.Combine(Type, Salt, Parameters);
}

/// <summary>An ETYPE-INFO entry with an optional OCTET STRING salt.</summary>
public sealed record EncryptionTypeInfoEntry
{
    public EncryptionType Type { get; init; }
    public byte[]? Salt { get; init; }

    /// <summary>A UTF-8 view of <see cref="Salt"/> with replacement for invalid bytes.</summary>
    public string? SaltText => Salt is { } bytes ? Encoding.UTF8.GetString(bytes) : null;

    public EncryptionTypeInfoEntry(EncryptionType Type, byte[]? Salt)
    {
        this.Type = Type;
        this.Salt = Salt;
    }

    public void Deconstruct(out EncryptionType Type, out byte[]? Salt)
    {
        Type = this.Type;
        Salt = this.Salt;
    }

    public static EncryptionTypeInfoEntry Decode(ReadOnlyMemory<byte> encoded) => KerberosAsn.Decode(encoded, Read);

    public byte[] Encode() => KerberosAsn.Encode(Write);

    public static IReadOnlyList<EncryptionTypeInfoEntry> DecodeSequence(ReadOnlyMemory<byte> encoded)
        => KerberosAsn.Decode(encoded, static parent =>
        {
            var sequence = parent.ReadSequence();
            var entries = new List<EncryptionTypeInfoEntry>();
            while (sequence.HasData)
                entries.Add(Read(sequence));
            return entries.AsReadOnly();
        });

    public static byte[] EncodeSequence(IReadOnlyList<EncryptionTypeInfoEntry> entries)
        => KerberosAsn.Encode(writer =>
        {
            using (writer.PushSequence())
                foreach (var entry in entries)
                    entry.Write(writer);
        });

    private static EncryptionTypeInfoEntry Read(AsnReader parent)
    {
        var reader = parent.ReadSequence();
        var type = (EncryptionType)KerberosAsn.ReadInt(reader, 0);
        var salt = KerberosAsn.HasField(reader, 1) ? KerberosAsn.ReadOctets(reader, 1) : null;
        reader.ThrowIfNotEmpty();
        return new EncryptionTypeInfoEntry(type, salt);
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
public sealed record EncryptionTypeInfo2Entry
{
    private readonly string? _salt;
    private readonly byte[]? _originalSaltBytes;

    public EncryptionType Type { get; init; }
    public byte[]? Parameters { get; init; }

    /// <summary>A UTF-8 view of the salt with replacement for invalid bytes.</summary>
    public string? Salt
    {
        get => _salt;
        init
        {
            _salt = value;
            _originalSaltBytes = null;
        }
    }

    /// <summary>The GeneralString contents, or null when the salt is absent. A salt supplied as text is encoded as UTF-8.</summary>
    public ReadOnlyMemory<byte>? SaltBytes
    {
        get
        {
            if (_originalSaltBytes is { } bytes)
                return new ReadOnlyMemory<byte>(bytes);
            if (Salt is { } text)
                return new ReadOnlyMemory<byte>(Encoding.UTF8.GetBytes(text));
            return null;
        }
    }

    public EncryptionTypeInfo2Entry(EncryptionType Type, string? Salt, byte[]? Parameters)
    {
        this.Type = Type;
        this.Parameters = Parameters;
        this._salt = Salt;
    }

    private EncryptionTypeInfo2Entry(EncryptionType type, byte[]? saltBytes, byte[]? parameters)
        : this(type, saltBytes is null ? null : Encoding.UTF8.GetString(saltBytes), parameters)
        => _originalSaltBytes = saltBytes;

    public void Deconstruct(out EncryptionType Type, out string? Salt, out byte[]? Parameters)
    {
        Type = this.Type;
        Salt = this.Salt;
        Parameters = this.Parameters;
    }

    public static EncryptionTypeInfo2Entry Decode(ReadOnlyMemory<byte> encoded) => KerberosAsn.Decode(encoded, Read);

    public byte[] Encode() => KerberosAsn.Encode(Write);

    public static IReadOnlyList<EncryptionTypeInfo2Entry> DecodeSequence(ReadOnlyMemory<byte> encoded)
        => KerberosAsn.Decode(encoded, static parent =>
        {
            var sequence = parent.ReadSequence();
            var entries = new List<EncryptionTypeInfo2Entry>();
            while (sequence.HasData)
                entries.Add(Read(sequence));
            return entries.AsReadOnly();
        });

    public static byte[] EncodeSequence(IReadOnlyList<EncryptionTypeInfo2Entry> entries)
        => KerberosAsn.Encode(writer =>
        {
            using (writer.PushSequence())
                foreach (var entry in entries)
                    entry.Write(writer);
        });

    private static EncryptionTypeInfo2Entry Read(AsnReader parent)
    {
        var reader = parent.ReadSequence();
        var type = (EncryptionType)KerberosAsn.ReadInt(reader, 0);
        var salt = KerberosAsn.HasField(reader, 1)
            ? KerberosAsn.Read(reader, 1, KerberosAsn.ReadStringBytes).ToArray() : null;
        var parameters = KerberosAsn.HasField(reader, 2) ? KerberosAsn.ReadOctets(reader, 2) : null;
        reader.ThrowIfNotEmpty();
        return new EncryptionTypeInfo2Entry(type, salt, parameters);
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
