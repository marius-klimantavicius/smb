using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;
using System.Security.Cryptography;

namespace Smb.Kerberos;

public sealed record Ticket
{
    public int Version { get; init; }
    public string Realm { get; init; }
    public PrincipalName Service { get; init; }
    public EncryptedData EncryptedPart { get; init; }

    public Ticket(int Version, string Realm, PrincipalName Service, EncryptedData EncryptedPart)
    {
        this.Version = Version;
        this.Realm = Realm;
        this.Service = Service;
        this.EncryptedPart = EncryptedPart;
    }

    public void Deconstruct(
        out int Version,
        out string Realm,
        out PrincipalName Service,
        out EncryptedData EncryptedPart)
    {
        Version = this.Version;
        Realm = this.Realm;
        Service = this.Service;
        EncryptedPart = this.EncryptedPart;
    }

    public static Ticket Decode(ReadOnlyMemory<byte> encoding)
    {
        var sequence = KerberosAsn.ReadApplication(encoding, 1);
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
        return new Asn1RawValue(KerberosAsn.Context(0), sequence);
    }

    internal EncryptedTicketPart Decrypt(EncryptionKey serviceKey)
    {
        var plain = KerberosCryptography.Decrypt(EncryptedPart, serviceKey, 2);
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
public sealed record TransitedEncoding
{
    public int Type { get; init; }
    public byte[] Contents { get; init; }

    public TransitedEncoding(int Type, byte[] Contents)
    {
        this.Type = Type;
        this.Contents = Contents;
    }

    public void Deconstruct(out int Type, out byte[] Contents)
    {
        Type = this.Type;
        Contents = this.Contents;
    }

    public static TransitedEncoding Decode(ReadOnlyMemory<byte> encoding) => KerberosAsn.Decode(encoding, Read);

    public byte[] Encode() => KerberosAsn.Encode(Write);

    internal static TransitedEncoding Read(AsnReader parent)
    {
        var sequence = parent.ReadSequence();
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

internal sealed record EncryptedTicketPart
{
    public KerberosFlags Flags { get; init; }
    public EncryptionKey Key { get; init; }
    public string ClientRealm { get; init; }
    public PrincipalName Client { get; init; }
    public TransitedEncoding Transited { get; init; }
    public DateTimeOffset AuthTime { get; init; }
    public DateTimeOffset? StartTime { get; init; }
    public DateTimeOffset EndTime { get; init; }
    public DateTimeOffset? RenewUntil { get; init; }
    public IReadOnlyList<HostAddress> Addresses { get; init; }
    public IReadOnlyList<AuthorizationData> AuthorizationData { get; init; }

    public EncryptedTicketPart(
        KerberosFlags Flags,
        EncryptionKey Key,
        string ClientRealm,
        PrincipalName Client,
        TransitedEncoding Transited,
        DateTimeOffset AuthTime,
        DateTimeOffset? StartTime,
        DateTimeOffset EndTime,
        DateTimeOffset? RenewUntil,
        IReadOnlyList<HostAddress> Addresses,
        IReadOnlyList<AuthorizationData> AuthorizationData)
    {
        this.Flags = Flags;
        this.Key = Key;
        this.ClientRealm = ClientRealm;
        this.Client = Client;
        this.Transited = Transited;
        this.AuthTime = AuthTime;
        this.StartTime = StartTime;
        this.EndTime = EndTime;
        this.RenewUntil = RenewUntil;
        this.Addresses = Addresses;
        this.AuthorizationData = AuthorizationData;
    }

    public void Deconstruct(
        out KerberosFlags Flags,
        out EncryptionKey Key,
        out string ClientRealm,
        out PrincipalName Client,
        out TransitedEncoding Transited,
        out DateTimeOffset AuthTime,
        out DateTimeOffset? StartTime,
        out DateTimeOffset EndTime,
        out DateTimeOffset? RenewUntil,
        out IReadOnlyList<HostAddress> Addresses,
        out IReadOnlyList<AuthorizationData> AuthorizationData)
    {
        Flags = this.Flags;
        Key = this.Key;
        ClientRealm = this.ClientRealm;
        Client = this.Client;
        Transited = this.Transited;
        AuthTime = this.AuthTime;
        StartTime = this.StartTime;
        EndTime = this.EndTime;
        RenewUntil = this.RenewUntil;
        Addresses = this.Addresses;
        AuthorizationData = this.AuthorizationData;
    }

    internal static EncryptedTicketPart Decode(ReadOnlyMemory<byte> encoding)
    {
        var fields = Read(encoding, allowPadding: true);
        var data = fields.AuthorizationData is { } entries
            ? Smb.Kerberos.AuthorizationData.ReadEntries(entries) : [];
        return new EncryptedTicketPart(fields.Flags, new EncryptionKey(fields.KeyType, fields.KeyValue.ToArray()), fields.ClientRealm, fields.Client,
            fields.Transited, fields.AuthTime, fields.StartTime, fields.EndTime, fields.RenewUntil, fields.Addresses ?? [], data);
    }

    internal static WireFields Read(ReadOnlyMemory<byte> encoding, bool allowPadding)
    {
        var sequence = KerberosAsn.ReadApplication(encoding, KerberosIana.ApplicationTag.EncTicketPart, allowPadding);
        var flags = KerberosAsn.ReadFlags(sequence, 0);
        var (keyType, keyValue) = KerberosAsn.Read(sequence, 1, EncryptionKey.ReadValue);
        var realm = KerberosAsn.ReadString(sequence, 2);
        var client = KerberosAsn.Read(sequence, 3, PrincipalName.Read);
        var transited = KerberosAsn.Read(sequence, 4, TransitedEncoding.Read);
        var authTime = KerberosAsn.ReadTime(sequence, 5);
        var startTime = KerberosAsn.ReadOptionalTime(sequence, 6);
        var endTime = KerberosAsn.ReadTime(sequence, 7);
        var renew = KerberosAsn.ReadOptionalTime(sequence, 8);
        var addresses = HostAddress.ReadOptionalSequence(sequence, 9);
        var authorizationData = KerberosAsn.HasField(sequence, 10)
            ? KerberosAsn.Read(sequence, 10, static field => field.ReadSequence()) : null;
        sequence.ThrowIfNotEmpty();
        return new WireFields(flags, keyType, keyValue, realm, client, transited, authTime, startTime, endTime, renew,
            addresses, authorizationData);
    }

    internal readonly record struct WireFields
    {
        public KerberosFlags Flags { get; init; }
        public EncryptionType KeyType { get; init; }
        public ReadOnlyMemory<byte> KeyValue { get; init; }
        public string ClientRealm { get; init; }
        public PrincipalName Client { get; init; }
        public TransitedEncoding Transited { get; init; }
        public DateTimeOffset AuthTime { get; init; }
        public DateTimeOffset? StartTime { get; init; }
        public DateTimeOffset EndTime { get; init; }
        public DateTimeOffset? RenewUntil { get; init; }
        public IReadOnlyList<HostAddress>? Addresses { get; init; }
        public AsnReader? AuthorizationData { get; init; }

        public WireFields(
            KerberosFlags Flags,
            EncryptionType KeyType,
            ReadOnlyMemory<byte> KeyValue,
            string ClientRealm,
            PrincipalName Client,
            TransitedEncoding Transited,
            DateTimeOffset AuthTime,
            DateTimeOffset? StartTime,
            DateTimeOffset EndTime,
            DateTimeOffset? RenewUntil,
            IReadOnlyList<HostAddress>? Addresses,
            AsnReader? AuthorizationData)
        {
            this.Flags = Flags;
            this.KeyType = KeyType;
            this.KeyValue = KeyValue;
            this.ClientRealm = ClientRealm;
            this.Client = Client;
            this.Transited = Transited;
            this.AuthTime = AuthTime;
            this.StartTime = StartTime;
            this.EndTime = EndTime;
            this.RenewUntil = RenewUntil;
            this.Addresses = Addresses;
            this.AuthorizationData = AuthorizationData;
        }

        public void Deconstruct(
            out KerberosFlags Flags,
            out EncryptionType KeyType,
            out ReadOnlyMemory<byte> KeyValue,
            out string ClientRealm,
            out PrincipalName Client,
            out TransitedEncoding Transited,
            out DateTimeOffset AuthTime,
            out DateTimeOffset? StartTime,
            out DateTimeOffset EndTime,
            out DateTimeOffset? RenewUntil,
            out IReadOnlyList<HostAddress>? Addresses,
            out AsnReader? AuthorizationData)
        {
            Flags = this.Flags;
            KeyType = this.KeyType;
            KeyValue = this.KeyValue;
            ClientRealm = this.ClientRealm;
            Client = this.Client;
            Transited = this.Transited;
            AuthTime = this.AuthTime;
            StartTime = this.StartTime;
            EndTime = this.EndTime;
            RenewUntil = this.RenewUntil;
            Addresses = this.Addresses;
            AuthorizationData = this.AuthorizationData;
        }
    }
}

public sealed record KerberosAuthenticator
{
    private IReadOnlyList<AuthorizationData>? _authorizationData;

    public string Realm { get; init; }
    public PrincipalName Client { get; init; }
    public DateTimeOffset Time { get; init; }
    public int Microseconds { get; init; }

    public int Version { get; init; } = 5;
    public KerberosChecksum? Checksum { get; init; }
    public EncryptionKey? Subkey { get; init; }
    public long SequenceNumber { get; init; }

    /// <summary>Gets the authorization data entries. Set to <see langword="null"/> to omit the field or to an empty list to include an empty sequence.</summary>
    [AllowNull]
    public IReadOnlyList<AuthorizationData> AuthorizationData
    {
        get => _authorizationData ?? [];
        init => _authorizationData = value;
    }

    /// <summary>Whether the authorization data field is present, including an empty sequence.</summary>
    public bool HasAuthorizationData => _authorizationData is not null;

    public KerberosAuthenticator(string Realm, PrincipalName Client, DateTimeOffset Time, int Microseconds)
    {
        this.Realm = Realm;
        this.Client = Client;
        this.Time = Time;
        this.Microseconds = Microseconds;
    }

    public void Deconstruct(out string Realm, out PrincipalName Client, out DateTimeOffset Time, out int Microseconds)
    {
        Realm = this.Realm;
        Client = this.Client;
        Time = this.Time;
        Microseconds = this.Microseconds;
    }

    public static KerberosAuthenticator Create(string realm, PrincipalName principal, TimeProvider? clock = null)
    {
        var now = (clock ?? TimeProvider.System).GetUtcNow().ToUniversalTime();
        var microseconds = (int)(now.UtcTicks % TimeSpan.TicksPerSecond / TimeSpan.TicksPerMicrosecond);
        return new KerberosAuthenticator(realm, principal, now, microseconds)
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
            Subkey = new EncryptionKey((EncryptionType)keyType, RandomNumberGenerator.GetBytes(keySize))
        };
    }

    public static KerberosAuthenticator Decode(ReadOnlyMemory<byte> encoding)
    {
        var sequence = KerberosAsn.ReadApplication(encoding, 2, allowPadding: true);
        var version = KerberosAsn.ReadInt(sequence, 0);
        var realm = KerberosAsn.ReadString(sequence, 1);
        var client = KerberosAsn.Read(sequence, 2, PrincipalName.Read);
        var checksum = KerberosAsn.HasField(sequence, 3) ? KerberosAsn.Read(sequence, 3, KerberosChecksum.Read) : null;
        var usec = KerberosAsn.ReadInt(sequence, 4);
        var time = KerberosAsn.ReadTime(sequence, 5);
        var subKey = KerberosAsn.HasField(sequence, 6) ? KerberosAsn.Read(sequence, 6, EncryptionKey.Read) : null;
        var seq = KerberosAsn.HasField(sequence, 7) ? KerberosAsn.ReadLong(sequence, 7) : 0;
        var data = KerberosAsn.HasField(sequence, 8)
            ? KerberosAsn.Read(sequence, 8, Smb.Kerberos.AuthorizationData.ReadSequence) : null;
        sequence.ThrowIfNotEmpty();
        return new KerberosAuthenticator(realm, client, time, usec)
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
        if (_authorizationData is { } data)
            KerberosAsn.Write(writer, 8, field => Smb.Kerberos.AuthorizationData.WriteSequence(field, data));
    });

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
}

public sealed record ApplicationRequest
{
    public int Version { get; init; }
    public KerberosFlags Options { get; init; }
    public Ticket Ticket { get; init; }
    public EncryptedData Authenticator { get; init; }

    public ApplicationRequest(int Version, KerberosFlags Options, Ticket Ticket, EncryptedData Authenticator)
    {
        this.Version = Version;
        this.Options = Options;
        this.Ticket = Ticket;
        this.Authenticator = Authenticator;
    }

    public void Deconstruct(
        out int Version,
        out KerberosFlags Options,
        out Ticket Ticket,
        out EncryptedData Authenticator)
    {
        Version = this.Version;
        Options = this.Options;
        Ticket = this.Ticket;
        Authenticator = this.Authenticator;
    }

    public static ApplicationRequest Decode(ReadOnlyMemory<byte> encoding)
    {
        var sequence = KerberosAsn.ReadApplication(encoding, 14);
        var version = KerberosAsn.ReadInt(sequence, 0);
        if (KerberosAsn.ReadInt(sequence, 1) != 14)
            throw new KerberosException(KerberosErrorCode.MessageType, "Expected KRB_AP_REQ.");
        var flags = KerberosAsn.ReadFlags(sequence, 2);
        var ticket = KerberosAsn.Read(sequence, 3, field => Ticket.Decode(field.ReadEncodedValue()));
        var authenticator = KerberosAsn.Read(sequence, 4, EncryptedData.Read);
        sequence.ThrowIfNotEmpty();
        return new ApplicationRequest(version, flags, ticket, authenticator);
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

        var plain = authenticator.Encode();
        try
        {
            var encrypted = KerberosCryptography.Encrypt(plain, sessionKey, KeyUsage(ticket), ticket.EncryptedPart.KeyVersion);
            return new ApplicationRequest(KerberosIana.PVNO, flags, ticket, encrypted);
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    public byte[] Encode() => KerberosAsn.EncodeApplication(14, writer =>
    {
        KerberosAsn.WriteInt(writer, 0, Version);
        KerberosAsn.WriteInt(writer, 1, 14);
        KerberosAsn.WriteFlags(writer, 2, Options);
        KerberosAsn.Write(writer, 3, field => field.WriteEncodedValue(Ticket.Encode()));
        KerberosAsn.Write(writer, 4, Authenticator.Write);
    });

    internal KerberosAuthenticator DecryptAuthenticator(EncryptionKey key)
    {
        var plain = KerberosCryptography.Decrypt(Authenticator, key, KeyUsage(Ticket));
        try { return KerberosAuthenticator.Decode(plain); }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    private static uint KeyUsage(Ticket ticket) => (uint)(ticket.Service.Components.FirstOrDefault() == "krbtgt"
        ? KerberosIana.KeyUsage.TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR
        : KerberosIana.KeyUsage.AP_REQ_AUTHENTICATOR);
}

public sealed record ApplicationReply
{
    public int Version { get; init; }
    public EncryptedData EncryptedPart { get; init; }

    public ApplicationReply(int Version, EncryptedData EncryptedPart)
    {
        this.Version = Version;
        this.EncryptedPart = EncryptedPart;
    }

    public void Deconstruct(out int Version, out EncryptedData EncryptedPart)
    {
        Version = this.Version;
        EncryptedPart = this.EncryptedPart;
    }

    public static ApplicationReply Decode(ReadOnlyMemory<byte> encoding)
    {
        if (encoding.Span is [0x7E, ..])
            throw KerberosErrorMessage.Decode(encoding).ToException();
        var sequence = KerberosAsn.ReadApplication(encoding, 15);
        var version = KerberosAsn.ReadInt(sequence, 0);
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

public sealed record ApplicationReplyPart
{
    public DateTimeOffset ClientTime { get; init; }
    public int ClientMicroseconds { get; init; }

    public EncryptionKey? Subkey { get; init; }
    public long? SequenceNumber { get; init; }

    public ApplicationReplyPart(DateTimeOffset ClientTime, int ClientMicroseconds)
    {
        this.ClientTime = ClientTime;
        this.ClientMicroseconds = ClientMicroseconds;
    }

    public void Deconstruct(out DateTimeOffset ClientTime, out int ClientMicroseconds)
    {
        ClientTime = this.ClientTime;
        ClientMicroseconds = this.ClientMicroseconds;
    }

    public static ApplicationReplyPart Decode(ReadOnlyMemory<byte> encoded)
    {
        var sequence = KerberosAsn.ReadApplication(encoded, 27, allowPadding: true);
        var time = KerberosAsn.ReadTime(sequence, 0);
        var microseconds = KerberosAsn.ReadInt(sequence, 1);
        var key = KerberosAsn.HasField(sequence, 2) ? KerberosAsn.Read(sequence, 2, EncryptionKey.Read) : null;
        long? number = KerberosAsn.HasField(sequence, 3) ? KerberosAsn.ReadLong(sequence, 3) : null;
        sequence.ThrowIfNotEmpty();
        return new ApplicationReplyPart(time, microseconds) { Subkey = key, SequenceNumber = number };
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
