using System.Formats.Asn1;

namespace Smb.Kerberos;

/// <summary>An ASN.1 value with opaque contents and an optional complete encoding.</summary>
public readonly record struct Asn1RawValue
{
    /// <summary>The tag to use when encoding <see cref="Bytes"/>.</summary>
    public Asn1Tag Tag { get; init; }

    /// <summary>The contents of the value, excluding its outer tag and length.</summary>
    public ReadOnlyMemory<byte> Bytes { get; init; }

    /// <summary>A complete encoding that takes precedence when nonempty.</summary>
    public ReadOnlyMemory<byte> FullBytes { get; init; }

    /// <summary>An ASN.1 value with opaque contents and an optional complete encoding.</summary>
    /// <param name="Tag">The tag to use when encoding <paramref name="Bytes"/>.</param>
    /// <param name="Bytes">The contents of the value, excluding its outer tag and length.</param>
    /// <param name="FullBytes">A complete encoding that takes precedence when nonempty.</param>
    public Asn1RawValue(Asn1Tag Tag, ReadOnlyMemory<byte> Bytes, ReadOnlyMemory<byte> FullBytes = default)
    {
        this.Tag = Tag;
        this.Bytes = Bytes;
        this.FullBytes = FullBytes;
    }

    public void Deconstruct(out Asn1Tag Tag, out ReadOnlyMemory<byte> Bytes, out ReadOnlyMemory<byte> FullBytes)
    {
        Tag = this.Tag;
        Bytes = this.Bytes;
        FullBytes = this.FullBytes;
    }

    /// <summary>Returns the complete encoding, using the supplied <see cref="FullBytes"/> when present.</summary>
    public byte[] Encode()
    {
        if (!FullBytes.IsEmpty)
            return FullBytes.ToArray();

        var tagSize = Tag.CalculateEncodedSize();
        var length = KerberosAsn.EncodeLength(Bytes.Length);
        var encoded = new byte[checked(tagSize + length.Length + Bytes.Length)];
        Tag.Encode(encoded);
        length.CopyTo(encoded, tagSize);
        Bytes.Span.CopyTo(encoded.AsSpan(tagSize + length.Length));
        return encoded;
    }
}
