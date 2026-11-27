namespace Smb.Kerberos;

/// <summary>Nonsecret fields from the plaintext body of a Kerberos ticket.</summary>
public sealed class KerberosTicketPartMetadata
{
    public KerberosFlags Flags { get; }
    public EncryptionType KeyType { get; }
    public string ClientRealm { get; }
    public PrincipalName Client { get; }
    public TransitedEncoding Transited { get; }
    public DateTimeOffset AuthTime { get; }
    public DateTimeOffset? EncodedStartTime { get; }

    /// <summary>The effective start time, using the authentication time when the field is absent.</summary>
    public DateTimeOffset StartTime => EncodedStartTime ?? AuthTime;

    public DateTimeOffset EndTime { get; }
    public DateTimeOffset? RenewUntil { get; }

    /// <summary>Whether the addresses field is present, including an empty sequence.</summary>
    public bool HasAddresses { get; }

    /// <summary>The addresses in wire order, including duplicates.</summary>
    public IReadOnlyList<HostAddress> Addresses { get; }

    /// <summary>Whether the authorization data field is present, including an empty sequence.</summary>
    public bool HasAuthorizationData { get; }

    /// <summary>The top-level authorization data type IDs in wire order, including duplicates.</summary>
    public IReadOnlyList<int> AuthorizationDataTypes { get; }

    private KerberosTicketPartMetadata(EncryptedTicketPart.WireFields fields)
    {
        Flags = fields.Flags;
        KeyType = fields.KeyType;
        ClientRealm = fields.ClientRealm;
        Client = fields.Client;
        Transited = fields.Transited;
        AuthTime = fields.AuthTime;
        EncodedStartTime = fields.StartTime;
        EndTime = fields.EndTime;
        RenewUntil = fields.RenewUntil;
        HasAddresses = fields.Addresses is not null;
        Addresses = fields.Addresses ?? [];
        HasAuthorizationData = fields.AuthorizationData is not null;
        AuthorizationDataTypes = fields.AuthorizationData is { } entries ? AuthorizationData.ReadTypes(entries) : [];
    }

    /// <summary>Reads metadata from one complete application-tag-3 DER value supplied as plaintext.</summary>
    /// <remarks>Decoding validates the key and authorization data fields' ASN.1 structure and discards their payloads.</remarks>
    public static KerberosTicketPartMetadata Decode(ReadOnlyMemory<byte> encoding) => new KerberosTicketPartMetadata(EncryptedTicketPart.Read(encoding, allowPadding: false));
}
