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
    /// <param name="tag">The tag to use when encoding <paramref name="bytes"/>.</param>
    /// <param name="bytes">The contents of the value, excluding its outer tag and length.</param>
    /// <param name="fullBytes">A complete encoding that takes precedence when nonempty.</param>
    public Asn1RawValue(Asn1Tag tag, ReadOnlyMemory<byte> bytes, ReadOnlyMemory<byte> fullBytes = default)
    {
        Tag = tag;
        Bytes = bytes;
        FullBytes = fullBytes;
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
