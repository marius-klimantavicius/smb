using System.Collections.Immutable;
using System.Formats.Asn1;

namespace Smb.Kerberos;

/// <summary>Read-only metadata from the standalone ASN.1 EncKrbCredPart.</summary>
public sealed class KerberosCredentialPartMetadata
{
    public IReadOnlyList<KerberosCredentialInfoMetadata> TicketInfo { get; }
    public long Nonce { get; private init; }
    public DateTimeOffset Timestamp { get; private init; }
    public long Microseconds { get; private init; }
    public KerberosCredentialAddress? Sender { get; private init; }
    public KerberosCredentialAddress? Recipient { get; private init; }

    private KerberosCredentialPartMetadata(IReadOnlyList<KerberosCredentialInfoMetadata> ticketInfo)
        => TicketInfo = ticketInfo;

    /// <summary>Reads metadata from an already unprotected application-tag-29 DER value.</summary>
    /// <remarks>Omitted integers and times have their zero values. Omitted addresses are null.</remarks>
    public static KerberosCredentialPartMetadata Decode(ReadOnlyMemory<byte> encoded)
    {
        var sequence = KerberosAsn.ReadApplication(encoded, KerberosIana.ApplicationTag.EncKrbCredPart);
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
        var entries = field.ReadSequence();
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

    private KerberosCredentialInfoMetadata(EncryptionType keyType) => KeyType = keyType;

    internal static KerberosCredentialInfoMetadata Read(AsnReader reader)
    {
        var sequence = reader.ReadSequence();
        var result = new KerberosCredentialInfoMetadata(KerberosAsn.Read(sequence, 0, static field => EncryptionKey.ReadValue(field).Type))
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

    private static string ReadRealm(AsnReader sequence, int tag) => KerberosAsn.HasField(sequence, tag)
        ? KerberosAsn.Read(sequence, tag, static field =>
            field.PeekTag().HasSameClassAndValue(new Asn1Tag(UniversalTagNumber.IA5String))
                ? field.ReadCharacterString(UniversalTagNumber.IA5String)
                : KerberosAsn.ReadString(field))
        : string.Empty;

    private static KerberosCredentialFlags ReadFlags(AsnReader field)
    {
        if (!field.TryReadPrimitiveBitString(out var unusedBits, out var bytes))
            throw new AsnContentException("Expected a primitive Kerberos BIT STRING.");
        return new KerberosCredentialFlags(ImmutableArray.Create(bytes.Span), checked((int)(bytes.Length * 8L - unusedBits)));
    }

    private static IReadOnlyList<KerberosCredentialAddress> ReadAddresses(AsnReader field)
        => HostAddress.ReadSequence(field).Select(KerberosCredentialAddress.FromHostAddress).ToImmutableArray();
}

/// <summary>A ticket flag bit string in ASN.1 bit order, with its original bit length.</summary>
public readonly record struct KerberosCredentialFlags
{
    public ImmutableArray<byte> Bytes { get; init; }
    public int BitLength { get; init; }

    public KerberosCredentialFlags(ImmutableArray<byte> Bytes, int BitLength)
    {
        this.Bytes = Bytes;
        this.BitLength = BitLength;
    }

    public void Deconstruct(out ImmutableArray<byte> Bytes, out int BitLength)
    {
        Bytes = this.Bytes;
        BitLength = this.BitLength;
    }
}

/// <summary>A Kerberos address type and its immutable wire octets.</summary>
public readonly record struct KerberosCredentialAddress
{
    public int Type { get; init; }
    public ImmutableArray<byte> Address { get; init; }

    public KerberosCredentialAddress(int Type, ImmutableArray<byte> Address)
    {
        this.Type = Type;
        this.Address = Address;
    }

    public void Deconstruct(out int Type, out ImmutableArray<byte> Address)
    {
        Type = this.Type;
        Address = this.Address;
    }

    internal static KerberosCredentialAddress Read(AsnReader field) => FromHostAddress(HostAddress.Read(field));

    internal static KerberosCredentialAddress FromHostAddress(HostAddress address) => new KerberosCredentialAddress(address.Type, ImmutableArray.Create(address.Address.AsSpan()));
}
