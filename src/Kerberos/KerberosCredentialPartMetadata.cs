using System.Collections.Immutable;
using System.Formats.Asn1;

namespace Smb.Kerberos;

/// <summary>Read-only metadata from the standalone ASN.1 EncKrbCredPart.</summary>
public sealed class KerberosCredentialPartMetadata
{
    private KerberosCredentialPartMetadata(IReadOnlyList<KerberosCredentialInfoMetadata> ticketInfo)
        => TicketInfo = ticketInfo;

    public IReadOnlyList<KerberosCredentialInfoMetadata> TicketInfo { get; }
    public long Nonce { get; private init; }
    public DateTimeOffset Timestamp { get; private init; }
    public long Microseconds { get; private init; }
    public KerberosCredentialAddress? Sender { get; private init; }
    public KerberosCredentialAddress? Recipient { get; private init; }

    /// <summary>Reads metadata from an already unprotected application-tag-29 DER value.</summary>
    /// <remarks>Omitted integers and times have their zero values. Omitted addresses are null.</remarks>
    public static KerberosCredentialPartMetadata Decode(ReadOnlyMemory<byte> encoded)
    {
        AsnReader sequence = KerberosAsn.ReadApplication(encoded, KerberosIana.ApplicationTag.EncKrbCredPart);
        var result = new KerberosCredentialPartMetadata(KerberosAsn.Read(sequence, 0, ReadTicketInfo))
        {
            Nonce = KerberosAsn.HasField(sequence, 1) ? KerberosAsn.ReadLong(sequence, 1) : 0,
            Timestamp = KerberosAsn.ReadOptionalTime(sequence, 2).GetValueOrDefault(),
            Microseconds = KerberosAsn.HasField(sequence, 3) ? KerberosAsn.ReadLong(sequence, 3) : 0,
            Sender = KerberosAsn.HasField(sequence, 4) ? KerberosAsn.Read(sequence, 4, KerberosCredentialAddress.Read) : null,
            Recipient = KerberosAsn.HasField(sequence, 5) ? KerberosAsn.Read(sequence, 5, KerberosCredentialAddress.Read) : null
        };
        sequence.ThrowIfNotEmpty();
        return result;
    }

    private static IReadOnlyList<KerberosCredentialInfoMetadata> ReadTicketInfo(AsnReader field)
    {
        AsnReader entries = field.ReadSequence();
        var result = new List<KerberosCredentialInfoMetadata>();
        while (entries.HasData)
            result.Add(KerberosCredentialInfoMetadata.Read(entries));
        return result.AsReadOnly();
    }
}

/// <summary>Read-only metadata for one KrbCredInfo entry.</summary>
/// <remarks>
/// Omitted realms and times have their zero values. Omitted names, flags and addresses are null.
/// Explicitly empty principal components, bit strings and address sequences are preserved.
/// </remarks>
public sealed class KerberosCredentialInfoMetadata
{
    private KerberosCredentialInfoMetadata(EncryptionType keyType) => KeyType = keyType;

    /// <summary>Gets the signed algorithm identifier, including values outside the named enum members.</summary>
    public EncryptionType KeyType { get; }
    public string ClientRealm { get; private init; } = string.Empty;
    public PrincipalName? Client { get; private init; }
    public KerberosCredentialFlags? Flags { get; private init; }
    public DateTimeOffset AuthTime { get; private init; }
    public DateTimeOffset StartTime { get; private init; }
    public DateTimeOffset EndTime { get; private init; }
    public DateTimeOffset RenewUntil { get; private init; }
    public string ServiceRealm { get; private init; } = string.Empty;
    public PrincipalName? Service { get; private init; }
    public IReadOnlyList<KerberosCredentialAddress>? Addresses { get; private init; }

    internal static KerberosCredentialInfoMetadata Read(AsnReader reader)
    {
        AsnReader sequence = reader.ReadSequence();
        var result = new KerberosCredentialInfoMetadata(KerberosAsn.Read(sequence, 0, ReadKeyType))
        {
            ClientRealm = ReadRealm(sequence, 1),
            Client = KerberosAsn.HasField(sequence, 2) ? KerberosAsn.Read(sequence, 2, PrincipalName.Read) : null,
            Flags = KerberosAsn.HasField(sequence, 3) ? KerberosAsn.Read(sequence, 3, ReadFlags) : null,
            AuthTime = KerberosAsn.ReadOptionalTime(sequence, 4).GetValueOrDefault(),
            StartTime = KerberosAsn.ReadOptionalTime(sequence, 5).GetValueOrDefault(),
            EndTime = KerberosAsn.ReadOptionalTime(sequence, 6).GetValueOrDefault(),
            RenewUntil = KerberosAsn.ReadOptionalTime(sequence, 7).GetValueOrDefault(),
            ServiceRealm = ReadRealm(sequence, 8),
            Service = KerberosAsn.HasField(sequence, 9) ? KerberosAsn.Read(sequence, 9, PrincipalName.Read) : null,
            Addresses = KerberosAsn.HasField(sequence, 10) ? KerberosAsn.Read(sequence, 10, ReadAddresses) : null
        };
        sequence.ThrowIfNotEmpty();
        return result;
    }

    private static EncryptionType ReadKeyType(AsnReader field)
    {
        AsnReader key = field.ReadSequence();
        var type = (EncryptionType)KerberosAsn.ReadInt(key, 0);
        AsnReader value = KerberosAsn.ReadField(key, 1);
        if (!value.TryReadPrimitiveOctetString(out _))
            throw new AsnContentException("Expected a primitive encryption key octet string.");
        value.ThrowIfNotEmpty();
        key.ThrowIfNotEmpty();
        return type;
    }

    private static string ReadRealm(AsnReader sequence, int tag) => KerberosAsn.HasField(sequence, tag)
        ? KerberosAsn.Read(sequence, tag, static field =>
            field.PeekTag().HasSameClassAndValue(new Asn1Tag(UniversalTagNumber.IA5String))
                ? field.ReadCharacterString(UniversalTagNumber.IA5String)
                : KerberosAsn.ReadString(field))
        : string.Empty;

    private static KerberosCredentialFlags ReadFlags(AsnReader field)
    {
        if (!field.TryReadPrimitiveBitString(out int unusedBits, out ReadOnlyMemory<byte> bytes))
            throw new AsnContentException("Expected a primitive Kerberos BIT STRING.");
        return new(ImmutableArray.Create(bytes.Span), checked((int)(bytes.Length * 8L - unusedBits)));
    }

    private static IReadOnlyList<KerberosCredentialAddress> ReadAddresses(AsnReader field)
        => HostAddress.ReadSequence(field).Select(KerberosCredentialAddress.FromHostAddress).ToImmutableArray();
}

/// <summary>A ticket flag bit string in ASN.1 bit order, with its original bit length.</summary>
public readonly record struct KerberosCredentialFlags(ImmutableArray<byte> Bytes, int BitLength);

/// <summary>A Kerberos address type and its immutable wire octets.</summary>
public readonly record struct KerberosCredentialAddress(int Type, ImmutableArray<byte> Address)
{
    internal static KerberosCredentialAddress Read(AsnReader field) => FromHostAddress(HostAddress.Read(field));

    internal static KerberosCredentialAddress FromHostAddress(HostAddress address)
        => new(address.Type, ImmutableArray.Create(address.Address.AsSpan()));
}
