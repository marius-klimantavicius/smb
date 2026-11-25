using System.Formats.Asn1;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text;

namespace Smb.Kerberos;

public sealed record KerberosClientOptions
{
    public bool DisablePaFxFast { get; init; }
    public bool AssumePreauthentication { get; init; }
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
    public IKdcTransport? Transport { get; init; }
    public Action<string>? Logger { get; init; }
}

public sealed record KerberosServiceTicket(Ticket Ticket, EncryptionKey SessionKey, PrincipalName Client, string ClientRealm,
    DateTimeOffset AuthTime, DateTimeOffset StartTime, DateTimeOffset EndTime, DateTimeOffset? RenewUntil, KerberosFlags Flags);

public sealed record KerberosClientContext(byte[] Token, EncryptionKey SessionKey, KerberosAuthenticator Authenticator);

public sealed class KerberosClient : IDisposable
{
    private const int MaximumReferrals = 6;
    private readonly KerberosConfiguration configuration;
    private readonly KerberosClientOptions options;
    private readonly IKdcTransport transport;
    private Keytab? keytab;
    private string? password;
    private readonly SemaphoreSlim gate = new(1);
    private readonly Dictionary<string, KerberosServiceTicket> sessions = new(StringComparer.Ordinal);
    private readonly Dictionary<string, KerberosServiceTicket> tickets = new(StringComparer.Ordinal);
    private readonly Dictionary<string, EncryptionTypeInfo> preauthentication = new(StringComparer.Ordinal);
    private bool disposed;

    public PrincipalName Principal { get; }
    public string Realm { get; }

    private KerberosClient(PrincipalName principal, string realm, KerberosConfiguration configuration,
        KerberosClientOptions? options, string? password, Keytab? keytab)
    {
        Principal = principal;
        Realm = realm;
        this.configuration = configuration;
        this.options = options ?? new();
        this.password = password;
        this.keytab = keytab;
        transport = this.options.Transport ?? new KdcTransport(configuration);
    }

    public static KerberosClient WithPassword(string username, string realm, string password,
        KerberosConfiguration configuration, KerberosClientOptions? options = null)
        => new(new(PrincipalNameType.Principal, username), realm, configuration, options, password, null);

    public static KerberosClient WithKeytab(string username, string realm, Keytab keytab,
        KerberosConfiguration configuration, KerberosClientOptions? options = null)
        => new(new(PrincipalNameType.Principal, username), realm, configuration, options, null, keytab);

    public static KerberosClient FromCredentialCache(CredentialCache cache, KerberosConfiguration configuration,
        KerberosClientOptions? options = null)
    {
        RealmPrincipal principal = cache.DefaultPrincipal;
        var client = new KerberosClient(principal.Principal, principal.Realm, configuration, options, null, null);
        CredentialCacheEntry entry = cache.GetEntry(TgtPrincipal(principal.Realm))
            ?? throw new KerberosException(KerberosErrorCode.NoKey, "No ticket-granting ticket exists in the credential cache.");
        client.sessions[principal.Realm] = FromCacheEntry(entry);
        foreach (CredentialCacheEntry credential in cache.GetEntries())
            Store(client.tickets, credential.Service.Principal.ToString(), FromCacheEntry(credential));
        return client;
    }

    public async Task LoginAsync(CancellationToken cancellationToken = default)
    {
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (password is null && keytab is null)
            {
                if (!sessions.TryGetValue(Realm, out var existing) || existing.EndTime < Now)
                    throw new KerberosException(KerberosErrorCode.NoKey, "No valid ticket-granting ticket is available.");
                return;
            }

            KerberosServiceTicket session = await AuthenticateAsync(Realm, TgtPrincipal(Realm), cancellationToken).ConfigureAwait(false);
            Store(sessions, Realm, session);
        }
        finally { gate.Release(); }
    }

    public async Task AffirmLoginAsync(CancellationToken cancellationToken = default)
    {
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            await GetSessionAsync(Realm, cancellationToken).ConfigureAwait(false);
        }
        finally { gate.Release(); }
    }

    public async Task<KerberosServiceTicket> GetServiceTicketAsync(string servicePrincipal, CancellationToken cancellationToken = default)
    {
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (tickets.TryGetValue(servicePrincipal, out var cached))
            {
                DateTimeOffset now = Now;
                if (now > cached.StartTime && now < cached.EndTime)
                    return Copy(cached);
                if (cached.RenewUntil > now)
                {
                    try
                    {
                        var renewed = await RequestServiceAsync(cached.Ticket.Service, cached.Ticket.Realm, cached,
                            renewal: true, cancellationToken).ConfigureAwait(false);
                        Store(tickets, servicePrincipal, renewed);
                        return Copy(renewed);
                    }
                    catch (KerberosException ex)
                    {
                        options.Logger?.Invoke(ex.Message);
                    }
                }
            }

            var (service, explicitlyRequestedRealm) = PrincipalName.Parse(servicePrincipal);
            string realm = explicitlyRequestedRealm;
            if (realm.Length == 0)
                realm = configuration.ResolveRealm(service.Components[^1]);
            if (realm.Length == 0)
                realm = Realm;

            KerberosServiceTicket session = await GetSessionAsync(realm, cancellationToken).ConfigureAwait(false);
            KerberosServiceTicket ticket = await RequestServiceAsync(service, realm, session,
                renewal: false, cancellationToken).ConfigureAwait(false);
            Store(tickets, servicePrincipal, ticket);
            options.Logger?.Invoke($"Cached a Kerberos ticket for {service}.");
            return Copy(ticket);
        }
        finally { gate.Release(); }
    }

    public async Task<KerberosClientContext> CreateSpnegoTokenAsync(string servicePrincipal,
        GssContextFlags flags = GssContextFlags.Integrity | GssContextFlags.Confidentiality,
        bool useSubkey = false, bool wrapSpnego = true, CancellationToken cancellationToken = default)
    {
        KerberosServiceTicket service = await GetServiceTicketAsync(servicePrincipal, cancellationToken).ConfigureAwait(false);
        KerberosAuthenticator authenticator = KerberosAuthenticator.Create(service.ClientRealm, service.Client, options.TimeProvider) with
        {
            Checksum = Spnego.AuthenticatorChecksum(flags),
            Subkey = useSubkey ? EncryptionKey.Generate(service.SessionKey.Type) : null
        };
        var appOptions = default(KerberosFlags).With(2, flags.HasFlag(GssContextFlags.Mutual));
        ApplicationRequest request = ApplicationRequest.Create(service.Ticket, service.SessionKey, authenticator, appOptions);
        byte[] mechanism = Spnego.EncodeKerberosRequest(request);
        byte[] token = wrapSpnego ? new SpnegoInitialToken([Spnego.KerberosOid], mechanism).Encode() : mechanism;
        EncryptionKey key = authenticator.Subkey ?? service.SessionKey;
        if (authenticator.Subkey is not null)
            CryptographicOperations.ZeroMemory(service.SessionKey.Value);
        return new(token, key, authenticator);
    }

    public void RemoveCachedTicket(string servicePrincipal)
    {
        gate.Wait();
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (tickets.Remove(servicePrincipal, out KerberosServiceTicket? old))
                CryptographicOperations.ZeroMemory(old.SessionKey.Value);
        }
        finally { gate.Release(); }
    }

    public async Task<PasswordChangeResult> ChangePasswordAsync(string newPassword, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(newPassword);
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            var principal = new PrincipalName(PrincipalNameType.Principal, "kadmin/changepw");
            KerberosServiceTicket service = await AuthenticateAsync(Realm, principal, cancellationToken).ConfigureAwait(false);
            EncryptionKey subkey = EncryptionKey.Generate(service.SessionKey.Type);
            try
            {
                var authenticator = KerberosAuthenticator.Create(Realm, Principal, options.TimeProvider) with { Subkey = subkey };
                PasswordChangeRequest request = PasswordChangeRequest.Create(service, authenticator, newPassword);
                byte[] encoded = request.Encode();
                bool tcp = configuration.Defaults.UdpPreferenceLimit == 1 || encoded.Length > configuration.Defaults.UdpPreferenceLimit;
                KdcTransport passwordTransport = transport as KdcTransport ?? new(configuration);
                byte[] replyBytes = await passwordTransport.ExchangePasswordAsync(Realm, encoded, tcp, cancellationToken).ConfigureAwait(false);
                PasswordChangeReply reply = PasswordChangeReply.Decode(replyBytes);
                if (reply.Error is not null)
                    throw reply.Error.ToException();
                PasswordChangeResult result = reply.ReadResult(subkey);
                if (result.Status == PasswordChangeStatus.Success)
                {
                    password = newPassword;
                    keytab = null;
                }
                return result;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(subkey.Value);
                CryptographicOperations.ZeroMemory(service.SessionKey.Value);
            }
        }
        finally { gate.Release(); }
    }

    private async Task<KerberosServiceTicket> GetSessionAsync(string realm, CancellationToken cancellationToken)
    {
        if (sessions.TryGetValue(realm, out KerberosServiceTicket? session))
        {
            DateTimeOffset now = Now;
            if (now < session.EndTime)
                return session;
            if (session.RenewUntil > now)
            {
                try
                {
                    var renewed = await RequestServiceAsync(session.Ticket.Service, session.Ticket.Realm, session,
                        renewal: true, cancellationToken).ConfigureAwait(false);
                    Store(sessions, realm, renewed);
                    return renewed;
                }
                catch (KerberosException ex)
                {
                    options.Logger?.Invoke(ex.Message);
                }
            }
        }

        KerberosServiceTicket newSession;
        if (realm == Realm)
        {
            if (password is null && keytab is null)
                throw new KerberosException(KerberosErrorCode.NoKey, "No active ticket-granting session is available.");
            newSession = await AuthenticateAsync(realm, TgtPrincipal(realm), cancellationToken).ConfigureAwait(false);
        }
        else
        {
            KerberosServiceTicket local = await GetSessionAsync(Realm, cancellationToken).ConfigureAwait(false);
            newSession = await RequestServiceAsync(TgtPrincipal(realm), Realm, local, renewal: false, cancellationToken).ConfigureAwait(false);
        }

        Store(sessions, realm, newSession);
        return newSession;
    }

    private async Task<KerberosServiceTicket> AuthenticateAsync(string realm, PrincipalName service, CancellationToken cancellationToken)
    {
        var body = CreateBody(KdcRequestType.Authentication, realm, service, renewal: false);
        var request = new KdcRequest(KdcRequestType.Authentication, body);
        var data = new List<PreauthenticationData>();
        if (!options.DisablePaFxFast)
            data.Add(new(149, []));

        if (preauthentication.TryGetValue(realm, out EncryptionTypeInfo? hint))
            data.Add(CreateTimestamp(realm, hint));
        else if (options.AssumePreauthentication)
        {
            EncryptionType type = (EncryptionType)configuration.Defaults.PreferredPreauthenticationTypes.FirstOrDefault();
            data.Add(CreateTimestamp(realm, new(type, null, null)));
        }

        KdcReply? reply = null;
        string currentKdcRealm = realm;
        for (int referral = 0; referral <= MaximumReferrals; referral++)
        {
            request = request with { Preauthentication = data.ToArray() };
            try
            {
                reply = await SendAsync(currentKdcRealm, request, cancellationToken).ConfigureAwait(false);
                break;
            }
            catch (KerberosException ex) when (ex.Code is KerberosErrorCode.PreauthenticationRequired or KerberosErrorCode.PreauthenticationFailed
                && ex.ProtocolError?.Data is { Length: > 0 } methodData)
            {
                var methods = PreauthenticationData.DecodeSequence(methodData);
                hint = SelectEncryptionInfo(methods, null) ??
                    throw new KerberosException(KerberosErrorCode.EncryptionTypeUnsupported, "KDC did not supply usable encrypted timestamp parameters.", ex);
                preauthentication[realm] = hint;
                data.RemoveAll(element => element.Type == 2);
                if (!options.DisablePaFxFast)
                    data.Add(new(149, []));
                byte[]? cookie = methods.FirstOrDefault(method => method.Type == 133)?.Value;
                if (cookie is not null)
                    data.Add(new(133, cookie));
                data.Add(CreateTimestamp(realm, hint));
                request = request with { Preauthentication = data.ToArray() };
                reply = await SendAsync(currentKdcRealm, request, cancellationToken).ConfigureAwait(false);
                break;
            }
            catch (KerberosException ex) when (ex.Code == KerberosErrorCode.WrongRealm && ex.ProtocolError?.ClientRealm is { Length: > 0 } redirected)
            {
                currentKdcRealm = redirected;
            }
        }

        if (reply is null)
            throw new KerberosException(KerberosErrorCode.WrongRealm, "KDC authentication referral limit reached.");
        if (!reply.Client.Matches(Principal) || reply.ClientRealm != body.Realm)
            throw new KerberosException(KerberosErrorCode.BadMatch, "Client principal or realm differs from the AS request.");

        EncryptionTypeInfo parameters = SelectEncryptionInfo(reply.Preauthentication, reply.EncryptedPart.Type)
            ?? (hint?.Type == reply.EncryptedPart.Type ? hint : new(reply.EncryptedPart.Type, null, null));
        (EncryptionKey key, _) = GetLongTermKey(reply.Client, reply.ClientRealm, reply.EncryptedPart.KeyVersion, parameters);
        try
        {
            KdcReplyPart part = reply.Decrypt(key);
            VerifyReply(request, reply, part);
            VerifyFast(request, part, key);
            return ToServiceTicket(reply, part);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key.Value);
        }
    }

    private async Task<KerberosServiceTicket> RequestServiceAsync(PrincipalName service, string realm,
        KerberosServiceTicket grantingTicket, bool renewal, CancellationToken cancellationToken)
    {
        for (int referral = 0; referral <= MaximumReferrals; referral++)
        {
            KdcRequestBody body = CreateBody(KdcRequestType.TicketGranting, realm, service, renewal);
            KerberosAuthenticator authenticator = KerberosAuthenticator.Create(grantingTicket.Ticket.Realm, Principal, options.TimeProvider) with
            {
                Checksum = KerberosCryptography.Checksum(body.Encode(), grantingTicket.SessionKey, 6)
            };
            var ap = ApplicationRequest.Create(grantingTicket.Ticket, grantingTicket.SessionKey, authenticator);
            KdcRequest request = new(KdcRequestType.TicketGranting, body)
            {
                Preauthentication = [new(1, ap.Encode())]
            };

            KdcReply reply = await SendAsync(realm, request, cancellationToken).ConfigureAwait(false);
            KdcReplyPart part = reply.Decrypt(grantingTicket.SessionKey);
            VerifyReply(request, reply, part);
            KerberosServiceTicket ticket = ToServiceTicket(reply, part);
            IReadOnlyList<string> components = ticket.Ticket.Service.Components;
            if (components.Count < 2 || components[0] != "krbtgt" || ticket.Ticket.Service.Matches(service))
                return ticket;

            realm = components[^1];
            grantingTicket = ticket;
            Store(sessions, realm, ticket);
            options.Logger?.Invoke($"Following Kerberos ticket referral to {realm}.");
        }
        throw new KerberosException(KerberosErrorCode.WrongRealm, "KDC service ticket referral limit reached.");
    }

    private async Task<KdcReply> SendAsync(string realm, KdcRequest request, CancellationToken cancellationToken)
    {
        byte[] encoded = await transport.ExchangeAsync(realm, request.Encode(), cancellationToken).ConfigureAwait(false);
        KdcReply reply = KdcReply.Decode(encoded);
        if (reply.RequestType != request.Type)
            throw new KerberosException(KerberosErrorCode.MessageType, "KDC reply type does not match the request.");
        return reply;
    }

    private KdcRequestBody CreateBody(KdcRequestType requestType, string realm, PrincipalName service, bool renewal)
    {
        KerberosLibraryDefaults defaults = configuration.Defaults;
        bool initial = requestType == KdcRequestType.Authentication;
        IReadOnlyList<EncryptionType> types = initial ? defaults.GetInitialTicketTypes() : defaults.GetServiceTicketTypes();
        if (types.Count == 0)
            throw new KerberosException(KerberosErrorCode.EncryptionTypeUnsupported, "The configuration has no supported ticket encryption types.");

        DateTimeOffset now = Now;
        KerberosFlags flags = initial ? defaults.KdcDefaultOptions : default;
        if (defaults.Forwardable)
            flags = flags.With(1);
        if (defaults.Canonicalize)
            flags = flags.With(15);
        if (defaults.Proxiable)
            flags = flags.With(3);
        if (defaults.RenewLifetime != TimeSpan.Zero || renewal)
            flags = flags.With(8);
        if (renewal)
            flags = flags.With(30);

        return new(realm, now.Add(defaults.TicketLifetime), (uint)RandomNumberGenerator.GetInt32(int.MaxValue), types)
        {
            Options = flags,
            Client = Principal,
            Service = service,
            RenewUntil = defaults.RenewLifetime == TimeSpan.Zero ? null : now.Add(initial ? TimeSpan.FromDays(2) : defaults.RenewLifetime),
            Addresses = defaults.NoAddresses ? [] : GetLocalAddresses(defaults)
        };
    }

    private void VerifyReply(KdcRequest request, KdcReply reply, KdcReplyPart part)
    {
        KdcRequestBody body = request.Body;
        bool initial = request.Type == KdcRequestType.Authentication;
        if (body.Client is null || !reply.Client.Matches(body.Client) || part.ServiceRealm != body.Realm ||
            (initial && (body.Service is null || !part.Service.Matches(body.Service))) ||
            (!initial && reply.Ticket.Realm != body.Realm))
            throw new KerberosException(KerberosErrorCode.BadMatch, "KDC reply principal or realm does not match the request.");
        if (part.Nonce != body.Nonce)
            throw new KerberosException(KerberosErrorCode.BadMatch, "KDC reply nonce does not match the request.");
        if ((initial ? body.Addresses.Count > 0 : part.Addresses.Count > 0) &&
            (body.Addresses.Count != part.Addresses.Count || body.Addresses.Any(address => !part.Addresses.Any(address.Matches))))
            throw new KerberosException(KerberosErrorCode.BadAddress, "KDC reply addresses do not match the request.");

        DateTimeOffset now = Now;
        TimeSpan skew = configuration.Defaults.ClockSkew;
        if ((part.AuthTime - now).Duration() > skew &&
            (initial || part.StartTime is null || (part.StartTime.Value - now).Duration() > skew))
            throw new KerberosException(KerberosErrorCode.ClockSkew, "The KDC clock difference exceeds the configured tolerance.");
    }

    private static void VerifyFast(KdcRequest request, KdcReplyPart part, EncryptionKey key)
    {
        if (!request.Preauthentication.Any(element => element.Type == 149) || !part.Flags.IsSet(15))
            return;
        if (part.Preauthentication.Count < 2 || !part.Preauthentication.Any(element => element.Type == 136))
            throw new KerberosException(KerberosErrorCode.BadIntegrity, "The KDC reply lacks FAST negotiation data.");
        foreach (PreauthenticationData item in part.Preauthentication.Where(element => element.Type == 149))
        {
            AsnReader reader = new(item.Value, AsnEncodingRules.DER);
            KerberosChecksum checksum = KerberosChecksum.Read(reader);
            reader.ThrowIfNotEmpty();
            if (!KerberosCryptography.VerifyChecksum(request.Encode(), key, 56, checksum))
                throw new KerberosException(KerberosErrorCode.BadIntegrity, "The KDC reply FAST checksum failed verification.");
        }
    }

    private PreauthenticationData CreateTimestamp(string realm, EncryptionTypeInfo hint)
    {
        (EncryptionKey key, uint version) = GetLongTermKey(Principal, realm, 0, hint);
        try { return PreauthenticationData.EncryptedTimestamp(Now, key, version); }
        finally { CryptographicOperations.ZeroMemory(key.Value); }
    }

    private (EncryptionKey Key, uint KeyVersion) GetLongTermKey(PrincipalName principal, string realm, uint version, EncryptionTypeInfo hint)
    {
        if (keytab is not null)
            return keytab.GetEncryptionKey(principal, realm, version, hint.Type);
        if (password is null)
            throw new KerberosException(KerberosErrorCode.NoKey, "The client has no password or keytab.");
        string salt = string.IsNullOrEmpty(hint.Salt) ? principal.GetSalt(realm) : hint.Salt;
        return (KerberosCryptography.StringToKey(hint.Type, password, salt, hint.Iterations), 0);
    }

    private static EncryptionTypeInfo? SelectEncryptionInfo(IReadOnlyList<PreauthenticationData> data, EncryptionType? desiredType)
    {
        foreach (PreauthenticationData entry in data.OrderByDescending(item => item.Type))
        {
            if (entry.Type is not (19 or 11))
                continue;
            foreach (EncryptionTypeInfo hint in entry.DecodeEncryptionTypes())
                if (!desiredType.HasValue || desiredType.Value == hint.Type)
                    return hint;
        }
        byte[]? salt = data.FirstOrDefault(item => item.Type == 3)?.Value;
        return salt is not null && desiredType.HasValue ? new(desiredType.Value, Encoding.UTF8.GetString(salt), null) : null;
    }

    private static HostAddress[] GetLocalAddresses(KerberosLibraryDefaults defaults)
        => NetworkInterface.GetAllNetworkInterfaces()
            .Where(network => network.NetworkInterfaceType != NetworkInterfaceType.Loopback && network.OperationalStatus == OperationalStatus.Up)
            .SelectMany(network => network.GetIPProperties().UnicastAddresses.Select(address => address.Address))
            .Concat(defaults.ExtraAddresses).Select(HostAddress.FromIpAddress).ToArray();

    private static PrincipalName TgtPrincipal(string realm) => new(PrincipalNameType.ServiceInstance, new[] { "krbtgt", realm });

    private static KerberosServiceTicket ToServiceTicket(KdcReply reply, KdcReplyPart part)
        => new(reply.Ticket, part.Key, reply.Client, reply.ClientRealm, part.AuthTime, part.StartTime ?? part.AuthTime,
            part.EndTime, part.RenewUntil, part.Flags);

    private static KerberosServiceTicket FromCacheEntry(CredentialCacheEntry entry)
        => new(Ticket.Decode(entry.Ticket), new(entry.SessionKey.Type, entry.SessionKey.Value.ToArray()),
            entry.Client.Principal, entry.Client.Realm, entry.AuthTime, entry.StartTime, entry.EndTime, entry.RenewUntil, entry.Flags);

    private static KerberosServiceTicket Copy(KerberosServiceTicket ticket)
        => ticket with
        {
            Ticket = ticket.Ticket with { EncryptedPart = ticket.Ticket.EncryptedPart with { Cipher = ticket.Ticket.EncryptedPart.Cipher.ToArray() } },
            SessionKey = ticket.SessionKey with { Value = ticket.SessionKey.Value.ToArray() }
        };

    private static void Store(Dictionary<string, KerberosServiceTicket> target, string name, KerberosServiceTicket ticket)
    {
        if (target.Remove(name, out KerberosServiceTicket? previous) && !ReferenceEquals(previous, ticket))
            CryptographicOperations.ZeroMemory(previous.SessionKey.Value);
        target[name] = ticket;
    }

    private DateTimeOffset Now => options.TimeProvider.GetUtcNow();

    public void Dispose()
    {
        gate.Wait();
        try
        {
            if (disposed)
                return;
            disposed = true;
            password = null;
            foreach (var entry in sessions.Values.Concat(tickets.Values))
                CryptographicOperations.ZeroMemory(entry.SessionKey.Value);
            sessions.Clear();
            tickets.Clear();
            preauthentication.Clear();
        }
        finally { gate.Release(); }
    }
}
