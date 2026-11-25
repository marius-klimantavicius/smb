using System.Formats.Asn1;

namespace Smb.Kerberos;

/// <summary>An ASN.1 value with opaque contents and an optional complete encoding.</summary>
/// <param name="Tag">The tag to use when encoding <paramref name="Bytes"/>.</param>
/// <param name="Bytes">The contents of the value, excluding its outer tag and length.</param>
/// <param name="FullBytes">A complete encoding that takes precedence when nonempty.</param>
public readonly record struct Asn1RawValue(
    Asn1Tag Tag, ReadOnlyMemory<byte> Bytes, ReadOnlyMemory<byte> FullBytes = default)
{
    /// <summary>Returns the complete encoding, using the supplied <see cref="FullBytes"/> when present.</summary>
    public byte[] Encode()
    {
        if (!FullBytes.IsEmpty)
            return FullBytes.ToArray();

        int tagSize = Tag.CalculateEncodedSize();
        byte[] length = KerberosAsn.EncodeLength(Bytes.Length);
        byte[] encoded = new byte[checked(tagSize + length.Length + Bytes.Length)];
        Tag.Encode(encoded);
        length.CopyTo(encoded, tagSize);
        Bytes.Span.CopyTo(encoded.AsSpan(tagSize + length.Length));
        return encoded;
    }
}
