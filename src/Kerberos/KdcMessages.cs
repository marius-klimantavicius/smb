using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;
using System.Security.Cryptography;
using static Smb.Kerberos.KerberosIana.PreauthenticationType;

namespace Smb.Kerberos;

public sealed record PreauthenticationData(int Type, byte[] Value)
{
    public static PreauthenticationData Decode(ReadOnlyMemory<byte> encoded) => KerberosAsn.Decode(encoded, Read);

    public byte[] Encode() => KerberosAsn.Encode(Write);

    public static IReadOnlyList<PreauthenticationData> DecodeSequence(ReadOnlyMemory<byte> encoded)
    {
        var parent = new AsnReader(encoded, AsnEncodingRules.DER);
        var data = ReadSequence(parent);
        parent.ThrowIfNotEmpty();
        return data;
    }

    public static byte[] EncodeSequence(IReadOnlyList<PreauthenticationData> data)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        WriteSequence(writer, data);
        return writer.Encode();
    }

    internal static IReadOnlyList<PreauthenticationData> ReadSequence(AsnReader parent)
    {
        var result = new List<PreauthenticationData>();
        AsnReader items = parent.ReadSequence();
        while (items.HasData)
            result.Add(Read(items));
        return result.AsReadOnly();
    }

    internal static void WriteSequence(AsnWriter writer, IReadOnlyList<PreauthenticationData> data)
    {
        using (writer.PushSequence())
            foreach (PreauthenticationData element in data)
                element.Write(writer);
    }

    internal static IReadOnlyList<PreauthenticationData>? ReadOptionalSequence(AsnReader parent, int tag)
        => KerberosAsn.HasField(parent, tag) ? KerberosAsn.Read(parent, tag, ReadSequence) : null;

    internal static void WriteOptionalSequence(AsnWriter writer, int tag, IReadOnlyList<PreauthenticationData>? data)
    {
        if (data is not null)
            KerberosAsn.Write(writer, tag, field => WriteSequence(field, data));
    }

    private static PreauthenticationData Read(AsnReader parent)
    {
        AsnReader item = parent.ReadSequence();
        var data = new PreauthenticationData(KerberosAsn.ReadInt(item, 1), KerberosAsn.ReadOctets(item, 2));
        item.ThrowIfNotEmpty();
        return data;
    }

    private void Write(AsnWriter writer)
    {
        using (writer.PushSequence())
        {
            KerberosAsn.WriteInt(writer, 1, Type);
            KerberosAsn.WriteOctets(writer, 2, Value);
        }
    }

    /// <summary>Tests whether a PA-DATA sequence contains an entry of the supplied type.</summary>
    public static bool ContainsType(IReadOnlyList<PreauthenticationData>? sequence, int type)
    {
        if (sequence is null) return false;
        for (int i = 0; i < sequence.Count; i++)
            if (sequence[i].Type == type) return true;
        return false;
    }

    /// <summary>Reads the first DER sequence from PA-ETYPE-INFO.</summary>
    public IReadOnlyList<EncryptionTypeInfoEntry> GetETypeInfo()
        => EncryptionTypeInfoEntry.DecodeSequence(GetInfoSequence(PA_ETYPE_INFO, "EType Info"));

    /// <summary>Reads the first DER sequence from PA-ETYPE-INFO2.</summary>
    public IReadOnlyList<EncryptionTypeInfo2Entry> GetETypeInfo2()
        => EncryptionTypeInfo2Entry.DecodeSequence(GetInfoSequence(PA_ETYPE_INFO2, "EType Info 2"));

    private ReadOnlyMemory<byte> GetInfoSequence(int expectedType, string name)
    {
        if (Type != expectedType)
            throw new InvalidOperationException(FormattableString.Invariant(
                $"PAData does not contain PA {name} data. TypeID Expected: {expectedType}; Actual: {Type}"));
        // gokrb5's typed accessors consume the first ASN.1 value and ignore the remainder.
        return new AsnReader(Value, AsnEncodingRules.DER).PeekEncodedValue();
    }

    public IReadOnlyList<EncryptionTypeInfo> DecodeEncryptionTypes()
        => Type switch
        {
            PA_ETYPE_INFO => EncryptionTypeInfoEntry.DecodeSequence(Value).Select(static entry =>
                new EncryptionTypeInfo(entry.Type, entry.SaltText, null)
                {
                    SaltBytes = entry.Salt is { } salt ? new ReadOnlyMemory<byte>(salt) : (ReadOnlyMemory<byte>?)null
                }).ToList().AsReadOnly(),
            PA_ETYPE_INFO2 => EncryptionTypeInfo2Entry.DecodeSequence(Value).Select(static entry =>
                new EncryptionTypeInfo(entry.Type, entry.Salt, entry.Parameters) { SaltBytes = entry.SaltBytes }).ToList().AsReadOnly(),
            _ => throw new InvalidOperationException("This is not PA-ETYPE-INFO or PA-ETYPE-INFO2 data.")
        };

    internal static PreauthenticationData EncryptedTimestamp(PreauthenticationTimestamp timestamp, EncryptionKey key, uint version)
    {
        byte[] bytes = timestamp.Encode();
        try
        {
            EncryptedData encrypted = KerberosCryptography.Encrypt(bytes, key, 1, version);
            return new(2, encrypted.Encode());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }
}

public enum KdcRequestType { Authentication = 10, TicketGranting = 12 }

public sealed record KdcRequestBody(string Realm, DateTimeOffset Till, uint Nonce, IReadOnlyList<EncryptionType> EncryptionTypes)
{
    private IReadOnlyList<HostAddress>? addresses;

    public KerberosFlags Options { get; init; }
    public PrincipalName? Client { get; init; }
    public PrincipalName? Service { get; init; }
    public DateTimeOffset? From { get; init; }
    public DateTimeOffset? RenewUntil { get; init; }

    /// <summary>Gets the client addresses. Set to <see langword="null"/> to omit the field or to an empty list to include an empty sequence.</summary>
    [AllowNull]
    public IReadOnlyList<HostAddress> Addresses
    {
        get => addresses ?? [];
        init => addresses = value;
    }

    /// <summary>Whether the addresses field is present, including an empty sequence.</summary>
    public bool HasAddresses => addresses is not null;

    public EncryptedData? EncryptedAuthorizationData { get; init; }
    public IReadOnlyList<Ticket> AdditionalTickets { get; init; } = [];

    internal static KdcRequestBody Create(KdcRequestType requestType, string realm, KerberosLibraryDefaults defaults,
        PrincipalName client, PrincipalName service, TimeProvider? clock, bool renewal = false, bool requireSupportedEncryptionTypes = true)
    {
        bool initial = requestType == KdcRequestType.Authentication;
        IReadOnlyList<EncryptionType> types = initial ? defaults.GetInitialTicketTypes() : defaults.GetServiceTicketTypes();
        if (requireSupportedEncryptionTypes)
        {
            if (types.Any(type => !KerberosCryptography.IsSupported(type)))
                types = Array.AsReadOnly(types.Where(KerberosCryptography.IsSupported).ToArray());
            if (types.Count == 0)
                throw new KerberosException(KerberosErrorCode.EncryptionTypeUnsupported, "The configuration has no supported ticket encryption types.");
        }

        DateTimeOffset now = (clock ?? TimeProvider.System).GetUtcNow();
        KerberosFlags flags = initial ? defaults.KdcDefaultOptions : default;
        if (defaults.Forwardable)
            flags = flags.With(KerberosIana.FlagIndex.Forwardable);
        if (defaults.Canonicalize)
            flags = flags.With(KerberosIana.FlagIndex.Canonicalize);
        if (defaults.Proxiable)
            flags = flags.With(KerberosIana.FlagIndex.Proxiable);
        bool hasRenewLifetime = initial ? defaults.RenewLifetimeSign != 0 : defaults.RenewLifetimeSign > 0;
        if (hasRenewLifetime || renewal)
            flags = flags.With(KerberosIana.FlagIndex.Renewable);
        if (renewal)
            flags = flags.With(KerberosIana.FlagIndex.Renew);

        IReadOnlyList<HostAddress> addresses = defaults.NoAddresses ? []
            : [.. HostAddress.GetLocalAddresses(), .. defaults.ExtraAddresses.Select(HostAddress.FromIpAddress)];

        // The pinned AS request constructor uses 48 hours whenever renewal is configured.
        return new(realm, now.Add(defaults.TicketLifetimeForRequest), (uint)RandomNumberGenerator.GetInt32(int.MaxValue), types)
        {
            Options = flags,
            Client = client,
            Service = service,
            RenewUntil = hasRenewLifetime ? now.Add(initial ? TimeSpan.FromDays(2) : defaults.RenewLifetimeForRequest) : null,
            Addresses = addresses.Count == 0 ? null : addresses
        };
    }

    public byte[] Encode()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        Write(writer);
        return writer.Encode();
    }

    public static KdcRequestBody Decode(ReadOnlyMemory<byte> encoded)
    {
        var reader = new AsnReader(encoded, AsnEncodingRules.DER);
        KdcRequestBody body = Read(reader);
        reader.ThrowIfNotEmpty();
        return body;
    }

    internal static KdcRequestBody Read(AsnReader parent)
    {
        AsnReader sequence = parent.ReadSequence();
        KerberosFlags options = KerberosAsn.ReadFlags(sequence, 0);
        PrincipalName? client = ReadOptionalPrincipal(sequence, 1);
        string realm = KerberosAsn.ReadString(sequence, 2);
        PrincipalName? service = ReadOptionalPrincipal(sequence, 3);
        DateTimeOffset? from = KerberosAsn.ReadOptionalTime(sequence, 4);
        DateTimeOffset till = KerberosAsn.ReadTime(sequence, 5);
        DateTimeOffset? renew = KerberosAsn.ReadOptionalTime(sequence, 6);
        uint nonce = KerberosAsn.ReadUInt(sequence, 7);
        IReadOnlyList<EncryptionType> types = KerberosAsn.Read(sequence, 8, static field =>
        {
            var items = new List<EncryptionType>();
            AsnReader list = field.ReadSequence();
            while (list.HasData)
                items.Add((EncryptionType)checked((int)list.ReadInteger()));
            return items.AsReadOnly();
        });
        IReadOnlyList<HostAddress>? addresses = HostAddress.ReadOptionalSequence(sequence, 9);
        EncryptedData? encrypted = KerberosAsn.HasField(sequence, 10)
            ? KerberosAsn.Read(sequence, 10, EncryptedData.Read) : null;
        IReadOnlyList<Ticket> additional = KerberosAsn.HasField(sequence, 11)
            ? KerberosAsn.Read(sequence, 11, ReadTickets) : [];
        sequence.ThrowIfNotEmpty();
        return new(realm, till, nonce, types)
        {
            Options = options, Client = client, Service = service, From = from, RenewUntil = renew,
            Addresses = addresses, EncryptedAuthorizationData = encrypted, AdditionalTickets = additional
        };
    }

    internal void Write(AsnWriter writer)
    {
        using (writer.PushSequence())
        {
            KerberosAsn.WriteFlags(writer, 0, Options);
            if (Client is not null)
                KerberosAsn.Write(writer, 1, Client.Write);
            KerberosAsn.WriteString(writer, 2, Realm);
            if (Service is not null)
                KerberosAsn.Write(writer, 3, Service.Write);
            if (From is DateTimeOffset from)
                KerberosAsn.WriteTime(writer, 4, from);
            KerberosAsn.WriteTime(writer, 5, Till);
            if (RenewUntil is DateTimeOffset renew)
                KerberosAsn.WriteTime(writer, 6, renew);
            KerberosAsn.WriteInt(writer, 7, Nonce);
            using (writer.PushSequence(KerberosAsn.Context(8)))
            using (writer.PushSequence())
                foreach (EncryptionType type in EncryptionTypes)
                    writer.WriteInteger((int)type);
            if (addresses is { } clientAddresses)
                KerberosAsn.Write(writer, 9, field => HostAddress.WriteSequence(field, clientAddresses));
            if (EncryptedAuthorizationData is not null)
                KerberosAsn.Write(writer, 10, EncryptedAuthorizationData.Write);
            if (AdditionalTickets.Count != 0)
                KerberosAsn.Write(writer, 11, field => WriteTickets(field, AdditionalTickets));
        }
    }

    internal static PrincipalName? ReadOptionalPrincipal(AsnReader sequence, int tag)
        => KerberosAsn.HasField(sequence, tag) ? KerberosAsn.Read(sequence, tag, PrincipalName.Read) : null;

    internal static IReadOnlyList<Ticket> ReadTickets(AsnReader parent)
    {
        var result = new List<Ticket>();
        AsnReader sequence = parent.ReadSequence();
        while (sequence.HasData)
            result.Add(Ticket.Decode(sequence.ReadEncodedValue()));
        return result.AsReadOnly();
    }

    internal static void WriteTickets(AsnWriter writer, IReadOnlyList<Ticket> tickets)
    {
        using (writer.PushSequence())
            foreach (Ticket ticket in tickets)
                writer.WriteEncodedValue(ticket.Encode());
    }
}

public sealed record KdcRequest(KdcRequestType Type, KdcRequestBody Body)
{
    private IReadOnlyList<PreauthenticationData>? preauthentication;

    public int Version { get; init; } = 5;

    /// <summary>Whether to request renewal when building a TGS referral. This metadata is omitted from the DER encoding.</summary>
    public bool Renewal { get; init; }

    /// <summary>Gets the PA-DATA entries. Set to <see langword="null"/> to omit the field or to an empty list to include an empty sequence.</summary>
    [AllowNull]
    public IReadOnlyList<PreauthenticationData> Preauthentication
    {
        get => preauthentication ?? [];
        init => preauthentication = value;
    }

    /// <summary>Whether the PA-DATA field is present, including an empty sequence.</summary>
    public bool HasPreauthentication => preauthentication is not null;

    /// <summary>Creates an AS request for the supplied service with an empty PA-DATA sequence.</summary>
    /// <remarks>The encryption type sequence preserves the configured initial ticket IDs.</remarks>
    public static KdcRequest CreateAsRequest(string realm, KerberosConfiguration configuration,
        PrincipalName client, PrincipalName service, TimeProvider? clock = null)
        => CreateAsRequest(KdcRequestBody.Create(KdcRequestType.Authentication, realm, configuration.Defaults,
            client, service, clock, requireSupportedEncryptionTypes: false));

    internal static KdcRequest CreateAsRequest(KdcRequestBody body)
        => new(KdcRequestType.Authentication, body)
        {
            Preauthentication = []
        };

    /// <summary>Creates an AS request for the realm's ticket-granting service.</summary>
    public static KdcRequest CreateAsRequestForTgt(string realm, KerberosConfiguration configuration,
        PrincipalName client, TimeProvider? clock = null)
        => CreateAsRequest(realm, configuration, client, new(PrincipalNameType.ServiceInstance, ["krbtgt", realm]), clock);

    /// <summary>Creates an AS request for the password-change service.</summary>
    public static KdcRequest CreateAsRequestForPasswordChange(string realm, KerberosConfiguration configuration,
        PrincipalName client, TimeProvider? clock = null)
        => CreateAsRequest(realm, configuration, client, CreatePasswordChangeService(), clock);

    internal static PrincipalName CreatePasswordChangeService() => new(PrincipalNameType.Principal, ["kadmin", "changepw"]);

    /// <summary>Creates an ordinary TGS request template with the configured service ticket encryption type IDs.</summary>
    /// <remarks>The caller supplies this template to an exchange that adds the PA-TGS-REQ.</remarks>
    public static KdcRequest CreateTgsRequestTemplate(string realm, KerberosConfiguration configuration,
        PrincipalName client, PrincipalName service, bool renewal = false, TimeProvider? clock = null)
        => CreateTgsRequestTemplate(realm, configuration, client, service, renewal, clock, requireSupportedEncryptionTypes: false);

    /// <summary>Creates a TGS request authenticated with the caller's issued TGT and its session key.</summary>
    /// <remarks>The encryption type sequence preserves the configured service ticket IDs.</remarks>
    public static KdcRequest CreateTgsRequest(string realm, KerberosConfiguration configuration,
        PrincipalName client, Ticket tgt, EncryptionKey sessionKey, PrincipalName service, bool renewal = false,
        TimeProvider? clock = null)
        => CreateTgsRequestTemplate(realm, configuration, client, service, renewal, clock)
            .WithTgsPreauthentication(client, tgt, sessionKey, clock);

    /// <summary>Creates a TGS request for user-to-user authentication using the recipient's verifying TGT.</summary>
    /// <remarks>Use the caller's TGT and its session key for authentication to the KDC.</remarks>
    public static KdcRequest CreateUserToUserTgsRequest(string realm, KerberosConfiguration configuration,
        PrincipalName client, Ticket tgt, EncryptionKey sessionKey, PrincipalName service, Ticket verifyingTgt,
        bool renewal = false, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(verifyingTgt);
        return CreateTgsRequestTemplate(realm, configuration, client, service, renewal, clock,
            requireSupportedEncryptionTypes: false, verifyingTgt).WithTgsPreauthentication(client, tgt, sessionKey, clock);
    }

    internal static KdcRequest CreateTgsRequestTemplate(string realm, KerberosConfiguration configuration,
        PrincipalName client, PrincipalName service, bool renewal, TimeProvider? clock, bool requireSupportedEncryptionTypes,
        Ticket? verifyingTgt = null)
    {
        ArgumentNullException.ThrowIfNull(service);
        ArgumentException.ThrowIfNullOrWhiteSpace(realm);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(client);

        KdcRequestBody body = KdcRequestBody.Create(KdcRequestType.TicketGranting, realm, configuration.Defaults,
            client, service, clock, renewal, requireSupportedEncryptionTypes);
        if (verifyingTgt is not null)
            body = body with { Options = body.Options.With(KerberosIana.FlagIndex.EncTktInSkey), AdditionalTickets = [verifyingTgt] };
        return new(KdcRequestType.TicketGranting, body) { Renewal = renewal };
    }

    internal KdcRequest WithTgsPreauthentication(PrincipalName client, Ticket ticket, EncryptionKey sessionKey,
        TimeProvider? clock)
    {
        ArgumentNullException.ThrowIfNull(ticket);
        ArgumentNullException.ThrowIfNull(sessionKey);

        KerberosAuthenticator authenticator = KerberosAuthenticator.Create(ticket.Realm, client, clock) with
        {
            Checksum = KerberosCryptography.Checksum(Body.Encode(), sessionKey,
                KerberosIana.KeyUsage.TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR_CHKSUM)
        };
        var ap = ApplicationRequest.Create(ticket, sessionKey, authenticator);
        return this with
        {
            Preauthentication = [new(KerberosIana.PreauthenticationType.PA_TGS_REQ, ap.Encode()), .. Preauthentication]
        };
    }

    public static KdcRequest Decode(ReadOnlyMemory<byte> encoded)
    {
        int type = new AsnReader(encoded, AsnEncodingRules.DER).PeekTag().TagValue;
        if (type is not (10 or 12))
            throw new KerberosException(KerberosErrorCode.MessageType, "Expected AS-REQ or TGS-REQ.");
        AsnReader sequence = KerberosAsn.ReadApplication(encoded, type);
        int version = KerberosAsn.ReadInt(sequence, 1);
        if (KerberosAsn.ReadInt(sequence, 2) != type)
            throw new KerberosException(KerberosErrorCode.MessageType, "Unexpected KDC request message type.");
        var data = PreauthenticationData.ReadOptionalSequence(sequence, 3);
        var body = KerberosAsn.Read(sequence, 4, KdcRequestBody.Read);
        sequence.ThrowIfNotEmpty();
        return new((KdcRequestType)type, body) { Version = version, Preauthentication = data };
    }

    public byte[] Encode() => KerberosAsn.EncodeApplication((int)Type, writer =>
    {
        KerberosAsn.WriteInt(writer, 1, Version);
        KerberosAsn.WriteInt(writer, 2, (int)Type);
        PreauthenticationData.WriteOptionalSequence(writer, 3, preauthentication);
        KerberosAsn.Write(writer, 4, Body.Write);
    });
}

public sealed record KdcReply(KdcRequestType RequestType, string ClientRealm, PrincipalName Client, Ticket Ticket, EncryptedData EncryptedPart)
{
    private IReadOnlyList<PreauthenticationData>? preauthentication;

    public int Version { get; init; } = 5;

    /// <summary>Gets the PA-DATA entries. Set to <see langword="null"/> to omit the field or to an empty list to include an empty sequence.</summary>
    [AllowNull]
    public IReadOnlyList<PreauthenticationData> Preauthentication
    {
        get => preauthentication ?? [];
        init => preauthentication = value;
    }

    /// <summary>Whether the PA-DATA field is present, including an empty sequence.</summary>
    public bool HasPreauthentication => preauthentication is not null;

    public static KdcReply Decode(ReadOnlyMemory<byte> encoded)
    {
        int tag = new AsnReader(encoded, AsnEncodingRules.DER).PeekTag().TagValue;
        if (tag == 30)
            throw KerberosErrorMessage.Decode(encoded).ToException();
        if (tag is not (11 or 13))
            throw new KerberosException(KerberosErrorCode.MessageType, "Expected AS-REP or TGS-REP.");
        AsnReader sequence = KerberosAsn.ReadApplication(encoded, tag);
        int version = KerberosAsn.ReadInt(sequence, 0);
        if (KerberosAsn.ReadInt(sequence, 1) != tag)
            throw new KerberosException(KerberosErrorCode.MessageType, "Unexpected KDC reply message type.");
        var data = PreauthenticationData.ReadOptionalSequence(sequence, 2);
        string realm = KerberosAsn.ReadString(sequence, 3);
        var client = KerberosAsn.Read(sequence, 4, PrincipalName.Read);
        var ticket = KerberosAsn.Read(sequence, 5, field => Ticket.Decode(field.ReadEncodedValue()));
        var encrypted = KerberosAsn.Read(sequence, 6, EncryptedData.Read);
        sequence.ThrowIfNotEmpty();
        return new((KdcRequestType)(tag - 1), realm, client, ticket, encrypted)
        {
            Version = version, Preauthentication = data
        };
    }

    public byte[] Encode() => KerberosAsn.EncodeApplication((int)RequestType + 1, writer =>
    {
        KerberosAsn.WriteInt(writer, 0, Version);
        KerberosAsn.WriteInt(writer, 1, (int)RequestType + 1);
        PreauthenticationData.WriteOptionalSequence(writer, 2, preauthentication);
        KerberosAsn.WriteString(writer, 3, ClientRealm);
        KerberosAsn.Write(writer, 4, Client.Write);
        KerberosAsn.Write(writer, 5, field => field.WriteEncodedValue(Ticket.Encode()));
        KerberosAsn.Write(writer, 6, EncryptedPart.Write);
    });

    /// <summary>Verifies the bindings of an ordinary TGS reply against the request and its authenticated client.</summary>
    /// <param name="request">The TGS request that produced this reply.</param>
    /// <param name="decryptedPart">The successfully decrypted and decoded encrypted part of this reply.</param>
    /// <param name="configuration">The configuration supplying the allowed clock skew.</param>
    /// <param name="client">The authenticated client principal to use when the request body omits its client name.</param>
    /// <param name="clock">The clock to use for verification. Defaults to the system clock.</param>
    /// <exception cref="ArgumentException">The request body omits its client name and <paramref name="client"/> is absent.</exception>
    /// <exception cref="KerberosException">The messages are of the wrong type or a reply binding fails verification.</exception>
    public void VerifyTgsReply(KdcRequest request, KdcReplyPart decryptedPart, KerberosConfiguration configuration,
        PrincipalName? client = null, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(decryptedPart);
        ArgumentNullException.ThrowIfNull(configuration);
        if (request.Type != KdcRequestType.TicketGranting || RequestType != KdcRequestType.TicketGranting)
            throw new KerberosException(KerberosErrorCode.MessageType, "Expected a TGS request and reply.");

        VerifyRequestBindings(request, decryptedPart, client, configuration.Defaults.ClockSkew, clock ?? TimeProvider.System);
    }

    internal void VerifyRequestBindings(KdcRequest request, KdcReplyPart part, PrincipalName? client,
        TimeSpan skew, TimeProvider clock)
    {
        KdcRequestBody body = request.Body;
        PrincipalName expectedClient = body.Client ?? client ??
            throw new ArgumentException("Supply the authenticated client principal when the request omits it.", nameof(client));
        bool initial = request.Type == KdcRequestType.Authentication;
        if (!Client.Matches(expectedClient) || part.ServiceRealm != body.Realm ||
            (initial && (body.Service is null || !part.Service.Matches(body.Service))) ||
            (!initial && Ticket.Realm != body.Realm))
            throw new KerberosException(KerberosErrorCode.BadMatch, "KDC reply principal or realm does not match the request.");
        if (part.Nonce != body.Nonce)
            throw new KerberosException(KerberosErrorCode.BadMatch, "KDC reply nonce does not match the request.");
        if ((initial ? body.Addresses.Count > 0 : part.Addresses.Count > 0) &&
            !HostAddress.ListsMatch(part.Addresses, body.Addresses))
            throw new KerberosException(KerberosErrorCode.BadAddress, "KDC reply addresses do not match the request.");

        DateTimeOffset now = clock.GetUtcNow();
        if ((part.AuthTime - now).Duration() > skew &&
            (initial || part.StartTime is null || (part.StartTime.Value - now).Duration() > skew))
            throw new KerberosException(KerberosErrorCode.ClockSkew, "The KDC clock difference exceeds the configured tolerance.");
    }

    /// <summary>Authenticates and decrypts the encrypted part of a TGS reply with the session key used for the request.</summary>
    /// <param name="sessionKey">The established session key used to authenticate the TGS request.</param>
    /// <returns>A decoded reply part whose key, address and PA-DATA bytes belong to the caller.</returns>
    /// <remarks>Use <see cref="VerifyTgsReply"/> with the original request to check the reply bindings.</remarks>
    /// <exception cref="ArgumentNullException"><paramref name="sessionKey"/> is null.</exception>
    /// <exception cref="KerberosException">The reply type, encryption type, or ciphertext integrity check fails.</exception>
    /// <exception cref="AsnContentException">The authenticated reply part contains malformed ASN.1.</exception>
    public KdcReplyPart DecryptTgsReplyPart(EncryptionKey sessionKey)
    {
        ArgumentNullException.ThrowIfNull(sessionKey);
        if (RequestType != KdcRequestType.TicketGranting)
            throw new KerberosException(KerberosErrorCode.MessageType, "Expected a TGS reply.");
        if (EncryptedPart.Type != sessionKey.Type)
            throw new KerberosException(KerberosErrorCode.BadIntegrity, "The reply and session key have different encryption types.");

        return Decrypt(sessionKey, KerberosIana.KeyUsage.TGS_REP_ENCPART_SESSION_KEY);
    }

    internal KdcReplyPart DecryptAsReplyPart(EncryptionKey key)
        => Decrypt(key, KerberosIana.KeyUsage.AS_REP_ENCPART);

    private KdcReplyPart Decrypt(EncryptionKey key, uint usage)
    {
        byte[] plain = KerberosCryptography.Decrypt(EncryptedPart, key, usage);
        try { return KdcReplyPart.Decode(plain); }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }
}

public sealed record KdcLastRequest(int Type, DateTimeOffset Time);

/// <summary>The validated metadata of the encrypted reply part from a successful client exchange.</summary>
public sealed class KdcReplyMetadata
{
    internal KdcReplyMetadata(KdcReplyPart part)
    {
        ApplicationTag = part.ApplicationTag;
        Nonce = part.Nonce;
        ServiceRealm = part.ServiceRealm;
        Service = part.Service;
        Flags = part.Flags;
        LastRequests = part.LastRequests;
        KeyExpiration = part.KeyExpiration;
        AuthTime = part.AuthTime;
        StartTime = part.StartTime;
        EndTime = part.EndTime;
        RenewUntil = part.RenewUntil;
        Addresses = part.Addresses;
        HasPreauthentication = part.HasPreauthentication;
        Preauthentication = part.Preauthentication.Count == 0 ? [] : Array.AsReadOnly(part.Preauthentication
            .Select(static entry => entry with { Value = entry.Value.ToArray() })
            .ToArray());
    }

    public int ApplicationTag { get; }
    public uint Nonce { get; }
    public string ServiceRealm { get; }
    public PrincipalName Service { get; }
    public KerberosFlags Flags { get; }
    public IReadOnlyList<KdcLastRequest> LastRequests { get; }
    public DateTimeOffset? KeyExpiration { get; }
    public DateTimeOffset AuthTime { get; }
    public DateTimeOffset? StartTime { get; }
    public DateTimeOffset EndTime { get; }
    public DateTimeOffset? RenewUntil { get; }

    /// <summary>Gets the reply addresses. Their bytes belong to this result.</summary>
    public IReadOnlyList<HostAddress> Addresses { get; }

    /// <summary>Gets the encrypted PA-DATA entries in reply order. Their bytes belong to this result.</summary>
    /// <remarks>Use <see cref="HasPreauthentication"/> to distinguish an omitted field from an empty sequence.</remarks>
    public IReadOnlyList<PreauthenticationData> Preauthentication { get; }

    /// <summary>Whether the encrypted PA-DATA field is present, including an empty sequence.</summary>
    public bool HasPreauthentication { get; }
}

public sealed record KdcReplyPart(EncryptionKey Key, uint Nonce, KerberosFlags Flags, DateTimeOffset AuthTime,
    DateTimeOffset EndTime, string ServiceRealm, PrincipalName Service)
{
    private int applicationTag = KerberosIana.ApplicationTag.EncASRepPart;
    private int encodingApplicationTag = KerberosIana.ApplicationTag.EncASRepPart;
    private IReadOnlyList<HostAddress>? addresses;
    private IReadOnlyList<PreauthenticationData>? preauthentication;

    public IReadOnlyList<KdcLastRequest> LastRequests { get; init; } = [];
    public DateTimeOffset? KeyExpiration { get; init; }
    public DateTimeOffset? StartTime { get; init; }
    public DateTimeOffset? RenewUntil { get; init; }

    /// <summary>Gets the client addresses. Set to <see langword="null"/> to omit the field or to an empty list to include an empty sequence.</summary>
    [AllowNull]
    public IReadOnlyList<HostAddress> Addresses
    {
        get => addresses ?? [];
        init => addresses = value;
    }

    /// <summary>Whether the addresses field is present, including an empty sequence.</summary>
    public bool HasAddresses => addresses is not null;

    /// <summary>Gets the encrypted PA-DATA entries. Set to <see langword="null"/> to omit the field or to an empty list to include an empty sequence.</summary>
    [AllowNull]
    public IReadOnlyList<PreauthenticationData> Preauthentication
    {
        get => preauthentication ?? [];
        init => preauthentication = value;
    }

    /// <summary>Whether the encrypted PA-DATA field is present, including an empty sequence.</summary>
    public bool HasPreauthentication => preauthentication is not null;

    /// <summary>
    /// Gets the decoded or explicitly assigned application tag. Encoding defaults to tag 25 unless this property is set.
    /// </summary>
    public int ApplicationTag
    {
        get => applicationTag;
        init
        {
            applicationTag = value;
            encodingApplicationTag = value;
        }
    }

    public byte[] Encode() => KerberosAsn.EncodeApplication(encodingApplicationTag, writer =>
    {
        KerberosAsn.Write(writer, 0, Key.Write);
        using (writer.PushSequence(KerberosAsn.Context(1)))
        using (writer.PushSequence())
            foreach (KdcLastRequest request in LastRequests)
                using (writer.PushSequence())
                {
                    KerberosAsn.WriteInt(writer, 0, request.Type);
                    KerberosAsn.WriteTime(writer, 1, request.Time);
                }
        KerberosAsn.WriteInt(writer, 2, Nonce);
        if (KeyExpiration.HasValue)
            KerberosAsn.WriteTime(writer, 3, KeyExpiration.Value);
        KerberosAsn.WriteFlags(writer, 4, Flags);
        KerberosAsn.WriteTime(writer, 5, AuthTime);
        if (StartTime.HasValue)
            KerberosAsn.WriteTime(writer, 6, StartTime.Value);
        KerberosAsn.WriteTime(writer, 7, EndTime);
        if (RenewUntil.HasValue)
            KerberosAsn.WriteTime(writer, 8, RenewUntil.Value);
        KerberosAsn.WriteString(writer, 9, ServiceRealm);
        KerberosAsn.Write(writer, 10, Service.Write);
        if (addresses is { } clientAddresses)
            KerberosAsn.Write(writer, 11, field => HostAddress.WriteSequence(field, clientAddresses));
        PreauthenticationData.WriteOptionalSequence(writer, 12, preauthentication);
    });

    public static KdcReplyPart Decode(ReadOnlyMemory<byte> encoded)
    {
        int tag = new AsnReader(encoded, AsnEncodingRules.DER).PeekTag().TagValue;
        if (tag is not (25 or 26))
            throw new KerberosException(KerberosErrorCode.MessageType, "Expected the encrypted KDC reply part.");
        AsnReader sequence = KerberosAsn.ReadApplication(encoded, tag, allowPadding: true);
        ReadOnlyMemory<byte> encodedKey = KerberosAsn.Read(sequence, 0, static field => field.ReadEncodedValue());
        IReadOnlyList<KdcLastRequest> last = KerberosAsn.Read(sequence, 1, static reader =>
        {
            var result = new List<KdcLastRequest>();
            AsnReader values = reader.ReadSequence();
            while (values.HasData)
            {
                AsnReader value = values.ReadSequence();
                result.Add(new(KerberosAsn.ReadInt(value, 0), KerberosAsn.ReadTime(value, 1)));
                value.ThrowIfNotEmpty();
            }
            return result.AsReadOnly();
        });
        uint nonce = KerberosAsn.ReadUInt(sequence, 2);
        DateTimeOffset? keyExpiration = KerberosAsn.ReadOptionalTime(sequence, 3);
        KerberosFlags flags = KerberosAsn.ReadFlags(sequence, 4);
        DateTimeOffset auth = KerberosAsn.ReadTime(sequence, 5);
        DateTimeOffset? start = KerberosAsn.ReadOptionalTime(sequence, 6);
        DateTimeOffset end = KerberosAsn.ReadTime(sequence, 7);
        DateTimeOffset? renew = KerberosAsn.ReadOptionalTime(sequence, 8);
        string realm = KerberosAsn.ReadString(sequence, 9);
        PrincipalName service = KerberosAsn.Read(sequence, 10, PrincipalName.Read);
        IReadOnlyList<HostAddress>? addresses = HostAddress.ReadOptionalSequence(sequence, 11);
        var data = PreauthenticationData.ReadOptionalSequence(sequence, 12);
        sequence.ThrowIfNotEmpty();
        // Copy the session key only after validating the rest of the decrypted reply.
        EncryptionKey key = EncryptionKey.Decode(encodedKey);
        return new(key, nonce, flags, auth, end, realm, service)
        {
            LastRequests = last, KeyExpiration = keyExpiration, StartTime = start, RenewUntil = renew,
            Addresses = addresses, Preauthentication = data, applicationTag = tag
        };
    }
}

public sealed record KerberosErrorMessage(KerberosErrorCode Code, DateTimeOffset ServerTime, int ServerMicroseconds,
    string ServiceRealm, PrincipalName Service)
{
    public int Version { get; init; } = 5;
    public DateTimeOffset? ClientTime { get; init; }
    public int? ClientMicroseconds { get; init; }
    public string? ClientRealm { get; init; }
    public PrincipalName? Client { get; init; }
    public string? Text { get; init; }
    public byte[]? Data { get; init; }

    /// <summary>Creates a KRB-ERROR using the current UTC time and its microsecond component.</summary>
    public static KerberosErrorMessage Create(PrincipalName service, string serviceRealm, KerberosErrorCode code,
        string? text = null, TimeProvider? clock = null)
        => CreateAt(service, serviceRealm, code, text, (clock ?? TimeProvider.System).GetUtcNow());

    internal static KerberosErrorMessage CreateAt(PrincipalName service, string serviceRealm, KerberosErrorCode code,
        string? text, DateTimeOffset now)
    {
        now = now.ToUniversalTime();
        int microseconds = (int)(now.UtcTicks % TimeSpan.TicksPerSecond / TimeSpan.TicksPerMicrosecond);
        return new(code, now, microseconds, serviceRealm, service) { Text = text };
    }

    public static KerberosErrorMessage Decode(ReadOnlyMemory<byte> encoded)
    {
        AsnReader sequence = KerberosAsn.ReadApplication(encoded, 30);
        int version = KerberosAsn.ReadInt(sequence, 0);
        if (KerberosAsn.ReadInt(sequence, 1) != 30)
            throw new KerberosException(KerberosErrorCode.MessageType, "Expected KRB-ERROR.");
        DateTimeOffset? clientTime = KerberosAsn.ReadOptionalTime(sequence, 2);
        int? clientMicroseconds = KerberosAsn.HasField(sequence, 3) ? KerberosAsn.ReadInt(sequence, 3) : null;
        DateTimeOffset serverTime = KerberosAsn.ReadTime(sequence, 4);
        int serverMicroseconds = KerberosAsn.ReadInt(sequence, 5);
        var code = (KerberosErrorCode)KerberosAsn.ReadInt(sequence, 6);
        string? clientRealm = KerberosAsn.HasField(sequence, 7) ? KerberosAsn.ReadString(sequence, 7) : null;
        PrincipalName? client = KdcRequestBody.ReadOptionalPrincipal(sequence, 8);
        string serviceRealm = KerberosAsn.ReadString(sequence, 9);
        PrincipalName service = KerberosAsn.Read(sequence, 10, PrincipalName.Read);
        string? text = KerberosAsn.HasField(sequence, 11) ? KerberosAsn.ReadString(sequence, 11) : null;
        byte[]? data = KerberosAsn.HasField(sequence, 12) ? KerberosAsn.ReadOctets(sequence, 12) : null;
        sequence.ThrowIfNotEmpty();
        return new(code, serverTime, serverMicroseconds, serviceRealm, service)
        {
            Version = version, ClientTime = clientTime, ClientMicroseconds = clientMicroseconds,
            ClientRealm = clientRealm, Client = client, Text = text, Data = data
        };
    }

    public byte[] Encode() => KerberosAsn.EncodeApplication(30, writer =>
    {
        KerberosAsn.WriteInt(writer, 0, Version);
        KerberosAsn.WriteInt(writer, 1, 30);
        if (ClientTime is DateTimeOffset time && time != default)
            KerberosAsn.WriteTime(writer, 2, time);
        if (ClientMicroseconds is int microseconds && microseconds != 0)
            KerberosAsn.WriteInt(writer, 3, microseconds);
        KerberosAsn.WriteTime(writer, 4, ServerTime);
        KerberosAsn.WriteInt(writer, 5, ServerMicroseconds);
        KerberosAsn.WriteInt(writer, 6, (int)Code);
        if (ClientRealm is { Length: > 0 })
            KerberosAsn.WriteString(writer, 7, ClientRealm);
        if (Client is not null)
            KerberosAsn.Write(writer, 8, Client.Write);
        KerberosAsn.WriteString(writer, 9, ServiceRealm);
        KerberosAsn.Write(writer, 10, Service.Write);
        if (Text is { Length: > 0 })
            KerberosAsn.WriteString(writer, 11, Text);
        // A present, empty data field corresponds to a non-nil empty Go slice.
        if (Data is not null)
            KerberosAsn.WriteOctets(writer, 12, Data);
    });

    public KerberosException ToException()
    {
        string description = KerberosIana.ErrorCode.Lookup((int)Code);
        string message = Text is { Length: > 0 } ? $"KRB Error: {description} - {Text}" : $"KRB Error: {description}";
        return new(Code, message) { ProtocolError = this };
    }
}
