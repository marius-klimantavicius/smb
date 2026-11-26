using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;
using System.Security.Cryptography;

namespace Smb.Kerberos;

public sealed record Ticket(int Version, string Realm, PrincipalName Service, EncryptedData EncryptedPart)
{
    public static Ticket Decode(ReadOnlyMemory<byte> encoding)
    {
        AsnReader sequence = KerberosAsn.ReadApplication(encoding, 1);
        var ticket = new Ticket(KerberosAsn.ReadInt(sequence, 0), KerberosAsn.ReadString(sequence, 1),
            KerberosAsn.Read(sequence, 2, PrincipalName.Read), KerberosAsn.Read(sequence, 3, EncryptedData.Read));
        sequence.ThrowIfNotEmpty();
        return ticket;
    }

    public byte[] Encode() => KerberosAsn.EncodeApplication(1, writer =>
    {
        KerberosAsn.WriteInt(writer, 0, Version);
        KerberosAsn.WriteString(writer, 1, Realm);
        KerberosAsn.Write(writer, 2, Service.Write);
        KerberosAsn.Write(writer, 3, EncryptedPart.Write);
    });

    /// <summary>Encodes tickets in order as a DER SEQUENCE inside a retaggable ASN.1 value.</summary>
    /// <remarks>
    /// The outer tag is constructed context-specific tag 0. <see cref="Asn1RawValue.Bytes"/>
    /// contains the complete SEQUENCE encoding, or is empty when <paramref name="tickets"/>
    /// is null or empty. <see cref="Asn1RawValue.FullBytes"/> is empty.
    /// </remarks>
    public static Asn1RawValue EncodeSequence(IReadOnlyList<Ticket>? tickets)
    {
        ReadOnlyMemory<byte> sequence = tickets is { Count: > 0 }
            ? KerberosAsn.Encode(writer => KdcRequestBody.WriteTickets(writer, tickets))
            : default;
        return new(KerberosAsn.Context(0), sequence);
    }

    internal EncryptedTicketPart Decrypt(EncryptionKey serviceKey)
    {
        byte[] plain = KerberosCryptography.Decrypt(EncryptedPart, serviceKey, 2);
        try { return EncryptedTicketPart.Decode(plain); }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    internal void ValidateLifetime(DateTimeOffset? startTime, DateTimeOffset endTime, KerberosFlags flags,
        TimeSpan maxClockSkew, DateTimeOffset now)
    {
        if ((startTime ?? DateTimeOffset.MinValue) - now > maxClockSkew || flags.IsSet(KerberosIana.FlagIndex.Invalid))
            throw Error(KerberosErrorCode.TicketNotYetValid, "service ticket provided is not yet valid");
        if (now - endTime > maxClockSkew)
            throw Error(KerberosErrorCode.TicketExpired, "service ticket provided has expired");

        KerberosException Error(KerberosErrorCode code, string text)
            => KerberosErrorMessage.CreateAt(Service, Realm, code, text, now).ToException();
    }
}

/// <summary>Represents the transited realm metadata carried in a Kerberos ticket.</summary>
public sealed record TransitedEncoding(int Type, byte[] Contents)
{
    public static TransitedEncoding Decode(ReadOnlyMemory<byte> encoding) => KerberosAsn.Decode(encoding, Read);

    public byte[] Encode() => KerberosAsn.Encode(Write);

    internal static TransitedEncoding Read(AsnReader parent)
    {
        AsnReader sequence = parent.ReadSequence();
        var transited = new TransitedEncoding(KerberosAsn.ReadInt(sequence, 0), KerberosAsn.ReadOctets(sequence, 1));
        sequence.ThrowIfNotEmpty();
        return transited;
    }

    private void Write(AsnWriter writer)
    {
        using (writer.PushSequence())
        {
            KerberosAsn.WriteInt(writer, 0, Type);
            KerberosAsn.WriteOctets(writer, 1, Contents);
        }
    }
}

internal sealed record EncryptedTicketPart(
    KerberosFlags Flags, EncryptionKey Key, string ClientRealm, PrincipalName Client,
    TransitedEncoding Transited, DateTimeOffset AuthTime, DateTimeOffset? StartTime,
    DateTimeOffset EndTime, DateTimeOffset? RenewUntil, IReadOnlyList<HostAddress> Addresses,
    IReadOnlyList<AuthorizationData> AuthorizationData)
{
    internal static EncryptedTicketPart Decode(ReadOnlyMemory<byte> encoding)
    {
        WireFields fields = Read(encoding, allowPadding: true);
        IReadOnlyList<AuthorizationData> data = fields.AuthorizationData is { } entries
            ? Smb.Kerberos.AuthorizationData.ReadEntries(entries) : [];
        return new(fields.Flags, new(fields.KeyType, fields.KeyValue.ToArray()), fields.ClientRealm, fields.Client,
            fields.Transited, fields.AuthTime, fields.StartTime, fields.EndTime, fields.RenewUntil, fields.Addresses ?? [], data);
    }

    internal static WireFields Read(ReadOnlyMemory<byte> encoding, bool allowPadding)
    {
        AsnReader sequence = KerberosAsn.ReadApplication(encoding, KerberosIana.ApplicationTag.EncTicketPart, allowPadding);
        KerberosFlags flags = KerberosAsn.ReadFlags(sequence, 0);
        var (keyType, keyValue) = KerberosAsn.Read(sequence, 1, EncryptionKey.ReadValue);
        string realm = KerberosAsn.ReadString(sequence, 2);
        PrincipalName client = KerberosAsn.Read(sequence, 3, PrincipalName.Read);
        TransitedEncoding transited = KerberosAsn.Read(sequence, 4, TransitedEncoding.Read);
        DateTimeOffset authTime = KerberosAsn.ReadTime(sequence, 5);
        DateTimeOffset? startTime = KerberosAsn.ReadOptionalTime(sequence, 6);
        DateTimeOffset endTime = KerberosAsn.ReadTime(sequence, 7);
        DateTimeOffset? renew = KerberosAsn.ReadOptionalTime(sequence, 8);
        IReadOnlyList<HostAddress>? addresses = HostAddress.ReadOptionalSequence(sequence, 9);
        AsnReader? authorizationData = KerberosAsn.HasField(sequence, 10)
            ? KerberosAsn.Read(sequence, 10, static field => field.ReadSequence()) : null;
        sequence.ThrowIfNotEmpty();
        return new(flags, keyType, keyValue, realm, client, transited, authTime, startTime, endTime, renew,
            addresses, authorizationData);
    }

    internal readonly record struct WireFields(KerberosFlags Flags, EncryptionType KeyType, ReadOnlyMemory<byte> KeyValue,
        string ClientRealm, PrincipalName Client, TransitedEncoding Transited, DateTimeOffset AuthTime, DateTimeOffset? StartTime,
        DateTimeOffset EndTime, DateTimeOffset? RenewUntil, IReadOnlyList<HostAddress>? Addresses, AsnReader? AuthorizationData);
}

public sealed record KerberosAuthenticator(string Realm, PrincipalName Client, DateTimeOffset Time, int Microseconds)
{
    private IReadOnlyList<AuthorizationData>? authorizationData;

    public int Version { get; init; } = 5;
    public KerberosChecksum? Checksum { get; init; }
    public EncryptionKey? Subkey { get; init; }
    public long SequenceNumber { get; init; }

    /// <summary>Gets the authorization data entries. Set to <see langword="null"/> to omit the field or to an empty list to include an empty sequence.</summary>
    [AllowNull]
    public IReadOnlyList<AuthorizationData> AuthorizationData
    {
        get => authorizationData ?? [];
        init => authorizationData = value;
    }

    /// <summary>Whether the authorization data field is present, including an empty sequence.</summary>
    public bool HasAuthorizationData => authorizationData is not null;

    public static KerberosAuthenticator Create(string realm, PrincipalName principal, TimeProvider? clock = null)
    {
        DateTimeOffset now = (clock ?? TimeProvider.System).GetUtcNow().ToUniversalTime();
        int microseconds = (int)(now.UtcTicks % TimeSpan.TicksPerSecond / TimeSpan.TicksPerMicrosecond);
        return new(realm, principal, now, microseconds)
        {
            SequenceNumber = GenerateSequenceNumber()
        };
    }

    /// <summary>Returns a copy of the authenticator with a fresh sequence number and subkey.</summary>
    /// <param name="keyType">The Kerberos encryption type identifier to store with the subkey.</param>
    /// <param name="keySize">The number of random bytes to generate for the subkey.</param>
    public KerberosAuthenticator GenerateSeqNumberAndSubKey(int keyType, int keySize)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(keySize);
        return this with
        {
            SequenceNumber = GenerateSequenceNumber(),
            Subkey = new((EncryptionType)keyType, RandomNumberGenerator.GetBytes(keySize))
        };
    }

    private static long GenerateSequenceNumber()
    {
        // The Go helper draws from [0, uint.MaxValue) before applying the 30-bit mask.
        Span<byte> sample = stackalloc byte[sizeof(uint)];
        uint value;
        do
        {
            RandomNumberGenerator.Fill(sample);
            value = BinaryPrimitives.ReadUInt32BigEndian(sample);
        }
        while (value == uint.MaxValue);

        return value & 0x3fffffff;
    }

    public static KerberosAuthenticator Decode(ReadOnlyMemory<byte> encoding)
    {
        AsnReader sequence = KerberosAsn.ReadApplication(encoding, 2, allowPadding: true);
        int version = KerberosAsn.ReadInt(sequence, 0);
        string realm = KerberosAsn.ReadString(sequence, 1);
        PrincipalName client = KerberosAsn.Read(sequence, 2, PrincipalName.Read);
        KerberosChecksum? checksum = KerberosAsn.HasField(sequence, 3) ? KerberosAsn.Read(sequence, 3, KerberosChecksum.Read) : null;
        int usec = KerberosAsn.ReadInt(sequence, 4);
        DateTimeOffset time = KerberosAsn.ReadTime(sequence, 5);
        EncryptionKey? subKey = KerberosAsn.HasField(sequence, 6) ? KerberosAsn.Read(sequence, 6, EncryptionKey.Read) : null;
        long seq = KerberosAsn.HasField(sequence, 7) ? KerberosAsn.ReadLong(sequence, 7) : 0;
        IReadOnlyList<AuthorizationData>? data = KerberosAsn.HasField(sequence, 8)
            ? KerberosAsn.Read(sequence, 8, Smb.Kerberos.AuthorizationData.ReadSequence) : null;
        sequence.ThrowIfNotEmpty();
        return new(realm, client, time, usec)
        {
            Version = version, Checksum = checksum, Subkey = subKey, SequenceNumber = seq, AuthorizationData = data
        };
    }

    public byte[] Encode() => KerberosAsn.EncodeApplication(2, writer =>
    {
        KerberosAsn.WriteInt(writer, 0, Version);
        KerberosAsn.WriteString(writer, 1, Realm);
        KerberosAsn.Write(writer, 2, Client.Write);
        if (Checksum is not null)
            KerberosAsn.Write(writer, 3, Checksum.Write);
        KerberosAsn.WriteInt(writer, 4, Microseconds);
        KerberosAsn.WriteTime(writer, 5, Time);
        if (Subkey is not null)
            KerberosAsn.Write(writer, 6, Subkey.Write);
        if (SequenceNumber != 0)
            KerberosAsn.WriteInt(writer, 7, SequenceNumber);
        if (authorizationData is { } data)
            KerberosAsn.Write(writer, 8, field => Smb.Kerberos.AuthorizationData.WriteSequence(field, data));
    });
}

public sealed record ApplicationRequest(int Version, KerberosFlags Options, Ticket Ticket, EncryptedData Authenticator)
{
    public static ApplicationRequest Decode(ReadOnlyMemory<byte> encoding)
    {
        AsnReader sequence = KerberosAsn.ReadApplication(encoding, 14);
        int version = KerberosAsn.ReadInt(sequence, 0);
        if (KerberosAsn.ReadInt(sequence, 1) != 14)
            throw new KerberosException(KerberosErrorCode.MessageType, "Expected KRB_AP_REQ.");
        KerberosFlags flags = KerberosAsn.ReadFlags(sequence, 2);
        Ticket ticket = KerberosAsn.Read(sequence, 3, field => Ticket.Decode(field.ReadEncodedValue()));
        EncryptedData authenticator = KerberosAsn.Read(sequence, 4, EncryptedData.Read);
        sequence.ThrowIfNotEmpty();
        return new(version, flags, ticket, authenticator);
    }

    /// <summary>Creates a Kerberos AP-REQ to present an issued ticket to its intended service.</summary>
    /// <param name="ticket">The issued ticket, including a ticket-granting ticket for a TGS request.</param>
    /// <param name="sessionKey">The client session key issued with <paramref name="ticket"/>.</param>
    /// <param name="authenticator">A fresh authenticator for the ticket's client principal and realm.</param>
    /// <param name="flags">The AP options to include. The default is a 32-bit field with all bits clear.</param>
    public static ApplicationRequest Create(Ticket ticket, EncryptionKey sessionKey, KerberosAuthenticator authenticator,
        KerberosFlags flags = default)
    {
        ArgumentNullException.ThrowIfNull(ticket);
        ArgumentNullException.ThrowIfNull(sessionKey);
        ArgumentNullException.ThrowIfNull(authenticator);

        byte[] plain = authenticator.Encode();
        try
        {
            var encrypted = KerberosCryptography.Encrypt(plain, sessionKey, KeyUsage(ticket), ticket.EncryptedPart.KeyVersion);
            return new(KerberosIana.PVNO, flags, ticket, encrypted);
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    internal KerberosAuthenticator DecryptAuthenticator(EncryptionKey key)
    {
        byte[] plain = KerberosCryptography.Decrypt(Authenticator, key, KeyUsage(Ticket));
        try { return KerberosAuthenticator.Decode(plain); }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    private static uint KeyUsage(Ticket ticket) => (uint)(ticket.Service.Components.FirstOrDefault() == "krbtgt"
        ? KerberosIana.KeyUsage.TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR
        : KerberosIana.KeyUsage.AP_REQ_AUTHENTICATOR);

    public byte[] Encode() => KerberosAsn.EncodeApplication(14, writer =>
    {
        KerberosAsn.WriteInt(writer, 0, Version);
        KerberosAsn.WriteInt(writer, 1, 14);
        KerberosAsn.WriteFlags(writer, 2, Options);
        KerberosAsn.Write(writer, 3, field => field.WriteEncodedValue(Ticket.Encode()));
        KerberosAsn.Write(writer, 4, Authenticator.Write);
    });
}

public sealed record ApplicationReply(int Version, EncryptedData EncryptedPart)
{
    public static ApplicationReply Decode(ReadOnlyMemory<byte> encoding)
    {
        if (encoding.Span is [0x7E, ..])
            throw KerberosErrorMessage.Decode(encoding).ToException();
        AsnReader sequence = KerberosAsn.ReadApplication(encoding, 15);
        int version = KerberosAsn.ReadInt(sequence, 0);
        if (KerberosAsn.ReadInt(sequence, 1) != 15)
            throw new KerberosException(KerberosErrorCode.MessageType, "Expected KRB_AP_REP.");
        var result = new ApplicationReply(version, KerberosAsn.Read(sequence, 2, EncryptedData.Read));
        sequence.ThrowIfNotEmpty();
        return result;
    }

    public byte[] Encode() => KerberosAsn.EncodeApplication(15, writer =>
    {
        KerberosAsn.WriteInt(writer, 0, Version);
        KerberosAsn.WriteInt(writer, 1, 15);
        KerberosAsn.Write(writer, 2, EncryptedPart.Write);
    });
}

public sealed record ApplicationReplyPart(DateTimeOffset ClientTime, int ClientMicroseconds)
{
    public EncryptionKey? Subkey { get; init; }
    public long? SequenceNumber { get; init; }

    public static ApplicationReplyPart Decode(ReadOnlyMemory<byte> encoded)
    {
        AsnReader sequence = KerberosAsn.ReadApplication(encoded, 27, allowPadding: true);
        DateTimeOffset time = KerberosAsn.ReadTime(sequence, 0);
        int microseconds = KerberosAsn.ReadInt(sequence, 1);
        EncryptionKey? key = KerberosAsn.HasField(sequence, 2) ? KerberosAsn.Read(sequence, 2, EncryptionKey.Read) : null;
        long? number = KerberosAsn.HasField(sequence, 3) ? KerberosAsn.ReadLong(sequence, 3) : null;
        sequence.ThrowIfNotEmpty();
        return new(time, microseconds) { Subkey = key, SequenceNumber = number };
    }

    public byte[] Encode() => KerberosAsn.EncodeApplication(27, writer =>
    {
        KerberosAsn.WriteTime(writer, 0, ClientTime);
        KerberosAsn.WriteInt(writer, 1, ClientMicroseconds);
        if (Subkey is not null)
            KerberosAsn.Write(writer, 2, Subkey.Write);
        if (SequenceNumber.HasValue)
            KerberosAsn.WriteInt(writer, 3, SequenceNumber.Value);
    });
}
