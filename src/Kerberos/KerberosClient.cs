using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using static Smb.Kerberos.KerberosIana.PreauthenticationType;

namespace Smb.Kerberos;

public sealed record KerberosClientOptions
{
    public bool DisablePaFxFast { get; init; }
    public bool AssumePreauthentication { get; init; }
    public bool AutoRenewTickets { get; init; } = true;
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
    public IKdcTransport? Transport { get; init; }
    public Action<string>? Logger { get; init; }

    /// <summary>Returns the FAST and preauthentication settings as gokrb5-compatible JSON.</summary>
    public string ToJson() => GoJson.SerializeIndented(new
    {
        DisablePAFXFast = DisablePaFxFast,
        AssumePreAuthentication = AssumePreauthentication
    });
}

public sealed record KerberosServiceTicket(Ticket Ticket, EncryptionKey SessionKey, PrincipalName Client, string ClientRealm,
    DateTimeOffset AuthTime, DateTimeOffset StartTime, DateTimeOffset EndTime, DateTimeOffset? RenewUntil, KerberosFlags Flags);

public sealed record KerberosClientContext(byte[] Token, EncryptionKey SessionKey, KerberosAuthenticator Authenticator);

public sealed record KdcExchangeResult(KdcRequest Request, KdcReply Reply);

public sealed record KerberosTicketTimes(string Realm, string Service, DateTimeOffset AuthTime,
    DateTimeOffset StartTime, DateTimeOffset EndTime, DateTimeOffset? RenewUntil);

public sealed partial class KerberosClient : IDisposable, IAsyncDisposable
{
    private readonly record struct AcquiredTicket(KerberosServiceTicket Ticket, DateTimeOffset? KeyExpiration,
        DateTimeOffset? StartTime = null);
    private readonly record struct CachedServiceTicket(KerberosServiceTicket Ticket, string LookupRealm, DateTimeOffset? EncodedStartTime);

    private const int MaximumReferrals = 6;
    private static readonly TimeSpan MaximumTimerDelay = TimeSpan.FromDays(30);
    private readonly string username;
    private readonly KerberosConfiguration configuration;
    private readonly KerberosClientOptions options;
    private readonly IKdcTransport transport;
    private Keytab? keytab;
    private string? password;
    private readonly SemaphoreSlim gate = new(1);
    private readonly Dictionary<string, AcquiredTicket> sessions = new(StringComparer.Ordinal);
    private readonly Dictionary<string, CachedServiceTicket> tickets = new(StringComparer.Ordinal);
    private readonly Dictionary<string, EncryptionTypeInfo> preauthentication = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTimeOffset> pendingRenewals = new(StringComparer.Ordinal);
    private readonly CancellationTokenSource lifetime = new();
    private readonly CancellationToken lifetimeToken;
    private readonly ITimer? renewalTimer;
    private readonly TaskCompletionSource shutdownComplete = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int shutdownStarted;
    private bool disposed;

    public PrincipalName Principal { get; }
    public string Realm { get; }

    private KerberosClient(KerberosCredentials identity, KerberosConfiguration configuration,
        KerberosClientOptions? options, string? password, Keytab? keytab, bool fromCredentialCache = false)
    {
        username = identity.Username;
        Principal = identity.Principal;
        Realm = identity.Realm;
        diagnosticIdentity = identity;
        this.fromCredentialCache = fromCredentialCache;
        this.configuration = configuration;
        this.options = options ?? new();
        this.password = password;
        this.keytab = keytab;
        transport = this.options.Transport ?? new KdcTransport(configuration);
        lifetimeToken = lifetime.Token;
        if (this.options.AutoRenewTickets)
        {
            renewalTimer = this.options.TimeProvider.CreateTimer(
                static state => ((KerberosClient)state!).StartRenewal(), this,
                Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
        }
    }

    public static KerberosClient WithPassword(string username, string realm, string password,
        KerberosConfiguration configuration, KerberosClientOptions? options = null)
        => new(new(username, realm), configuration, options, password, null);

    public static KerberosClient WithKeytab(string username, string realm, Keytab keytab,
        KerberosConfiguration configuration, KerberosClientOptions? options = null)
        => new(new(username, realm), configuration, options, null, keytab);

    public static KerberosClient WithCredentials(KerberosCredentials credentials, KerberosConfiguration configuration,
        KerberosClientOptions? options = null)
    {
        (string? password, Keytab? keytab) = credentials.Secret;
        return new(CopyDiagnosticIdentity(credentials), configuration, options, password, keytab);
    }

    public static KerberosClient FromCredentialCache(CredentialCache cache, KerberosConfiguration configuration,
        KerberosClientOptions? options = null)
    {
        RealmPrincipal principal = cache.DefaultPrincipal;
        var client = new KerberosClient(cache.GetClientCredentials(), configuration, options, null, null, fromCredentialCache: true);
        CredentialCacheEntry entry = cache.GetEntry(TgtPrincipal(principal.Realm))
            ?? throw new KerberosException(KerberosErrorCode.NoKey, "No ticket-granting ticket exists in the credential cache.");
        client.sessions[principal.Realm] = new(FromCacheEntry(entry), null);
        foreach (CredentialCacheEntry credential in cache.GetEntries())
        {
            KerberosServiceTicket ticket = FromCacheEntry(credential);
            client.StoreServiceTicket(ticket, ticket.Ticket.Realm, ticket.StartTime);
        }
        return client;
    }

    public bool TryValidateConfiguration(out string? error)
    {
        gate.Wait();
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            error = ConfigurationError(checkKdcEndpoints: true);
            return error is null;
        }
        finally { gate.Release(); }
    }

    private bool HasLongTermCredentials => !string.IsNullOrEmpty(password) || keytab is { Entries.Count: > 0 };

    private string? ConfigurationError(bool checkKdcEndpoints)
    {
        if (string.IsNullOrEmpty(username))
            return "client does not have a username";
        if (Realm.Length == 0)
            return "client does not have a define realm";
        if (!HasLongTermCredentials && (!sessions.TryGetValue(Realm, out var session) || session.Ticket.AuthTime == default))
            return "client has neither a keytab nor a password set and no session";
        if (checkKdcEndpoints && !configuration.Defaults.DnsLookupKdc &&
            configuration.Realms.FirstOrDefault(realm => realm.Name == Realm) is { Kdcs.Count: 0 })
            return "client krb5 config does not have any defined KDCs for the default realm";
        return null;
    }

    private void EnsureExchangeConfiguration()
    {
        if (ConfigurationError(checkKdcEndpoints: options.Transport is null) is { } error)
            throw new KerberosException(KerberosErrorCode.Generic, error);
    }

    public async Task LoginAsync(CancellationToken cancellationToken = default)
    {
        using var operation = BeginOperation(cancellationToken);
        cancellationToken = operation.Token;
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            EnsureExchangeConfiguration();
            if (!HasLongTermCredentials)
            {
                if (!sessions.TryGetValue(Realm, out var existing) || existing.Ticket.EndTime < Now)
                    throw new KerberosException(KerberosErrorCode.NoKey, "No valid ticket-granting ticket is available.");
                return;
            }

            AcquiredTicket session = await AuthenticateAsync(Realm, TgtPrincipal(Realm), cancellationToken).ConfigureAwait(false);
            StoreSession(Realm, session);
        }
        finally { gate.Release(); }
    }

    public async Task AffirmLoginAsync(CancellationToken cancellationToken = default)
    {
        using var operation = BeginOperation(cancellationToken);
        cancellationToken = operation.Token;
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (!sessions.TryGetValue(Realm, out var session) || session.Ticket.EndTime < Now)
                await GetSessionAsync(Realm, cancellationToken).ConfigureAwait(false);
        }
        finally { gate.Release(); }
    }

    public async Task<KdcExchangeResult> AsExchangeAsync(KdcRequest request, string? kdcRealm = null,
        CancellationToken cancellationToken = default)
    {
        request = PrepareExchangeRequest(request, KdcRequestType.Authentication);
        using var operation = BeginOperation(cancellationToken);
        await gate.WaitAsync(operation.Token).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            EnsureExchangeConfiguration();
            string realm = request.Body.Realm;
            var (exchange, acquired) = await ExchangeAuthenticationAsync(request, kdcRealm ?? realm, operation.Token).ConfigureAwait(false);
            KerberosServiceTicket ticket = acquired.Ticket;
            if (ticket.Ticket.Service.Matches(TgtPrincipal(realm)))
                StoreSession(realm, acquired);
            else
                CryptographicOperations.ZeroMemory(ticket.SessionKey.Value);
            return CopyExchange(exchange);
        }
        finally { gate.Release(); }
    }

    public async Task<KdcExchangeResult> TgsExchangeAsync(KdcRequest request, string? kdcRealm = null,
        CancellationToken cancellationToken = default)
    {
        request = PrepareExchangeRequest(request, KdcRequestType.TicketGranting);
        using var operation = BeginOperation(cancellationToken);
        await gate.WaitAsync(operation.Token).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            string realm = kdcRealm ?? request.Body.Realm;
            PrincipalName service = request.Body.Service!;
            KerberosServiceTicket session;
            if (request.Body.Options.IsSet(KerberosIana.FlagIndex.Renew) && !service.Matches(TgtPrincipal(realm)))
            {
                if (!tickets.TryGetValue(service.ToString(), out var cached) || cached.LookupRealm != request.Body.Realm ||
                    cached.Ticket.RenewUntil is not { } until || until <= Now)
                    throw new KerberosException(KerberosErrorCode.NoKey, "No renewable ticket exists for the requested service.");
                session = cached.Ticket;
            }
            else
                session = await GetSessionAsync(realm, operation.Token).ConfigureAwait(false);

            var (exchange, acquired) = await ExchangeTicketAsync(request, realm, session, operation.Token).ConfigureAwait(false);
            if (service.Matches(TgtPrincipal(realm)))
                StoreSession(realm, acquired);
            else
                StoreServiceTicket(acquired.Ticket, request.Body.Realm, acquired.StartTime);
            return CopyExchange(exchange);
        }
        finally { gate.Release(); }
    }

    public Task<KdcExchangeResult> GenerateAndExchangeTgsAsync(PrincipalName service, string realm, bool renewal = false,
        CancellationToken cancellationToken = default)
        => TgsExchangeAsync(CreateTgsRequest(service, realm, renewal), cancellationToken: cancellationToken);

    /// <summary>Creates an AS request with an empty PA-DATA sequence.</summary>
    public KdcRequest CreateAsRequest(PrincipalName? service = null)
        => CreateAsRequest(Realm, service ?? TgtPrincipal(Realm));

    private KdcRequest CreateAsRequest(string realm, PrincipalName service)
        => new(KdcRequestType.Authentication, CreateBody(KdcRequestType.Authentication, realm, service, renewal: false))
        {
            Preauthentication = []
        };

    /// <summary>Creates a TGS request template. The TGS exchange adds the AP-REQ to PA-DATA.</summary>
    public KdcRequest CreateTgsRequest(PrincipalName service, string realm, bool renewal = false)
    {
        ArgumentNullException.ThrowIfNull(service);
        ArgumentException.ThrowIfNullOrWhiteSpace(realm);
        return new(KdcRequestType.TicketGranting, CreateBody(KdcRequestType.TicketGranting, realm, service, renewal));
    }

    private KdcRequest PrepareExchangeRequest(KdcRequest request, KdcRequestType type)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.Type != type || request.Version != 5)
            throw new ArgumentException("Expected a Kerberos 5 request for this exchange type.", nameof(request));
        request = KdcRequest.Decode(request.Encode());
        KdcRequestBody body = request.Body;
        if (string.IsNullOrWhiteSpace(body.Realm) || body.Service is null ||
            (body.Client is not null ? !body.Client.Matches(Principal) : type == KdcRequestType.Authentication))
            throw new ArgumentException("The request must specify a realm and service for this client principal.", nameof(request));
        if (type == KdcRequestType.Authentication && body.Realm != Realm)
            throw new ArgumentException("The authentication request realm must match the client's realm.", nameof(request));
        if (body.Options.IsSet(KerberosIana.FlagIndex.Forwarded) || body.Options.IsSet(KerberosIana.FlagIndex.Proxy) ||
            body.Options.IsSet(KerberosIana.FlagIndex.DisableTransitedCheck) || body.Options.IsSet(KerberosIana.FlagIndex.CNameInAdditionalTicket) ||
            body.Options.IsSet(KerberosIana.FlagIndex.EncTktInSkey) ||
            body.EncryptedAuthorizationData is not null || body.AdditionalTickets.Count > 0)
            throw new ArgumentException("This exchange accepts an ordinary request from the current client.", nameof(request));
        if (request.Preauthentication.Any(data => data.Type != PA_PAC_REQUEST &&
            (type != KdcRequestType.Authentication || data.Type is not (PA_ENC_TIMESTAMP or PA_FX_COOKIE or PA_REQ_ENC_PA_REP))))
            throw new ArgumentException("The request includes unsupported preauthentication data.", nameof(request));
        return request;
    }

    /// <summary>Gets a ticket for a literal slash-separated service principal, resolving its realm from the last component.</summary>
    public Task<KerberosServiceTicket> GetServiceTicketAsync(string servicePrincipal, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(servicePrincipal);
        var service = new PrincipalName(PrincipalNameType.Principal, servicePrincipal);
        return GetServiceTicketCoreAsync(service, ResolveServiceRealm(service), cancellationToken);
    }

    /// <summary>Gets a ticket for a slash-separated service principal and starts the lookup in the specified realm.</summary>
    public Task<KerberosServiceTicket> GetServiceTicketForRealmAsync(string servicePrincipal, string realm,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(servicePrincipal);
        ArgumentException.ThrowIfNullOrWhiteSpace(realm);
        return GetServiceTicketCoreAsync(new(PrincipalNameType.Principal, servicePrincipal), realm, cancellationToken);
    }

    private async Task<KerberosServiceTicket> GetServiceTicketCoreAsync(PrincipalName service, string realm,
        CancellationToken cancellationToken)
    {
        using var operation = BeginOperation(cancellationToken);
        cancellationToken = operation.Token;
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (await FindCachedTicketAsync(service.ToString(), cancellationToken, realm).ConfigureAwait(false) is { } cached)
                return Copy(cached);

            KerberosServiceTicket session = await GetSessionAsync(realm, cancellationToken).ConfigureAwait(false);
            var acquired = await RequestServiceAsync(service, realm, session,
                renewal: false, cancellationToken).ConfigureAwait(false);
            KerberosServiceTicket ticket = acquired.Ticket;
            StoreServiceTicket(ticket, realm, acquired.StartTime);
            options.Logger?.Invoke($"Cached a Kerberos ticket for {ticket.Ticket.Service}.");
            return Copy(ticket);
        }
        finally { gate.Release(); }
    }

    public async Task<KerberosServiceTicket?> GetCachedTicketAsync(string servicePrincipal,
        CancellationToken cancellationToken = default)
    {
        using var operation = BeginOperation(cancellationToken);
        await gate.WaitAsync(operation.Token).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            var ticket = await FindCachedTicketAsync(servicePrincipal, operation.Token).ConfigureAwait(false);
            return ticket is null ? null : Copy(ticket);
        }
        finally { gate.Release(); }
    }

    private async Task<KerberosServiceTicket?> FindCachedTicketAsync(string servicePrincipal, CancellationToken cancellationToken,
        string? lookupRealm = null)
    {
        if (!tickets.TryGetValue(servicePrincipal, out var entry) ||
            (lookupRealm is not null && entry.LookupRealm != lookupRealm))
            return null;
        KerberosServiceTicket cached = entry.Ticket;
        DateTimeOffset now = Now;
        if (now > cached.StartTime && now < cached.EndTime)
            return cached;
        if (cached.RenewUntil is not { } until || until <= now)
            return null;
        try
        {
            var renewed = await RequestServiceAsync(cached.Ticket.Service, cached.Ticket.Realm, cached,
                renewal: true, cancellationToken).ConfigureAwait(false);
            StoreServiceTicket(renewed.Ticket, entry.LookupRealm, renewed.StartTime);
            return renewed.Ticket;
        }
        catch (Exception exception) when (exception is KerberosException or AsnContentException or IOException or OverflowException)
        {
            options.Logger?.Invoke(exception.Message);
            return null;
        }
    }

    public async Task<KerberosServiceTicket> GetUserToUserTicketAsync(
        string servicePrincipal, Ticket verifyingTicketGrantingTicket, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(verifyingTicketGrantingTicket);
        using var operation = BeginOperation(cancellationToken);
        cancellationToken = operation.Token;
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            var (service, realm) = ResolveService(servicePrincipal);
            KerberosServiceTicket session = await GetSessionAsync(realm, cancellationToken).ConfigureAwait(false);
            var acquired = await RequestServiceAsync(service, realm, session, renewal: false, cancellationToken,
                verifyingTicketGrantingTicket).ConfigureAwait(false);
            return acquired.Ticket;
        }
        finally { gate.Release(); }
    }

    public async Task<Ticket> GetTicketGrantingTicketAsync(CancellationToken cancellationToken = default)
    {
        using var operation = BeginOperation(cancellationToken);
        await gate.WaitAsync(operation.Token).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            var session = await GetSessionAsync(Realm, operation.Token).ConfigureAwait(false);
            return CopyTicket(session.Ticket);
        }
        finally { gate.Release(); }
    }

    private (PrincipalName Service, string Realm) ResolveService(string servicePrincipal)
    {
        var (name, realm) = PrincipalName.Parse(servicePrincipal);
        if (realm.Length == 0)
            realm = configuration.ResolveRealm(name.Components[^1]);
        return (name, realm.Length == 0 ? Realm : realm);
    }

    private string ResolveServiceRealm(PrincipalName service)
    {
        string realm = configuration.ResolveRealm(service.Components[^1]);
        return realm.Length == 0 ? Realm : realm;
    }

    public async Task<KerberosClientContext> CreateSpnegoTokenAsync(string servicePrincipal,
        GssContextFlags flags = GssContextFlags.Integrity | GssContextFlags.Confidentiality,
        bool useSubkey = false, bool wrapSpnego = true, CancellationToken cancellationToken = default)
    {
        var (mechanism, key, authenticator) = await CreateApplicationContextAsync(servicePrincipal, flags, useSubkey,
            cancellationToken).ConfigureAwait(false);
        byte[] token = wrapSpnego ? SpnegoInitialToken.FromKerberos(mechanism).Encode() : mechanism.Encode();
        return new(token, key, authenticator);
    }

    internal async Task<(KerberosMechanismToken Token, EncryptionKey Key, KerberosAuthenticator Authenticator)>
        CreateApplicationContextAsync(string servicePrincipal, GssContextFlags flags, bool useSubkey, CancellationToken cancellationToken)
    {
        var (name, realm) = ResolveService(servicePrincipal);
        KerberosServiceTicket service = await GetServiceTicketCoreAsync(name, realm, cancellationToken).ConfigureAwait(false);
        KerberosAuthenticator authenticator = KerberosAuthenticator.Create(service.ClientRealm, service.Client, options.TimeProvider) with
        {
            Checksum = Spnego.AuthenticatorChecksum(flags),
            Subkey = useSubkey ? EncryptionKey.Generate(service.SessionKey.Type) : null
        };
        var appOptions = default(KerberosFlags).With(2, flags.HasFlag(GssContextFlags.Mutual));
        ApplicationRequest request = ApplicationRequest.Create(service.Ticket, service.SessionKey, authenticator, appOptions);
        EncryptionKey key = authenticator.Subkey ?? service.SessionKey;
        if (authenticator.Subkey is not null)
            CryptographicOperations.ZeroMemory(service.SessionKey.Value);
        return (new(request), key, authenticator);
    }

    public void RemoveCachedTicket(string servicePrincipal)
    {
        gate.Wait();
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (tickets.Remove(servicePrincipal, out var old))
                CryptographicOperations.ZeroMemory(old.Ticket.SessionKey.Value);
        }
        finally { gate.Release(); }
    }

    public bool TryGetCachedTicket(string servicePrincipal, out KerberosServiceTicket? ticket)
    {
        gate.Wait();
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            DateTimeOffset now = Now;
            if (tickets.TryGetValue(servicePrincipal, out var cached) && now > cached.Ticket.StartTime && now < cached.Ticket.EndTime)
            {
                ticket = Copy(cached.Ticket);
                return true;
            }
            ticket = null;
            return false;
        }
        finally { gate.Release(); }
    }

    public KerberosTicketTimes? GetSessionTimes(string realm)
    {
        gate.Wait();
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            return sessions.TryGetValue(realm, out var session) ? Describe(session.Ticket) : null;
        }
        finally { gate.Release(); }
    }

    /// <summary>Copies redacted metadata for the current service ticket cache, including expired entries.</summary>
    public KerberosServiceCacheMetadata GetServiceCacheMetadata()
    {
        gate.Wait();
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            return CopyServiceCacheMetadata();
        }
        finally { gate.Release(); }
    }

    private KerberosServiceCacheMetadata CopyServiceCacheMetadata()
        => new(tickets.Select(pair =>
        {
            KerberosServiceTicket ticket = pair.Value.Ticket;
            return KeyValuePair.Create(pair.Key, new KerberosServiceCacheEntry(pair.Key,
                ticket.AuthTime, pair.Value.EncodedStartTime.GetValueOrDefault(), ticket.EndTime, ticket.RenewUntil));
        }));

    public void WriteDiagnostics(TextWriter writer)
    {
        gate.Wait();
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            writer.WriteLine(JsonSerializer.Serialize(new
            {
                Identity = new { Principal = Principal.ToString(), Realm, HasPassword = password is not null, HasKeytab = keytab is not null },
                Sessions = sessions.Values.Select(session => Describe(session.Ticket)),
                ServiceTickets = tickets.Values.Select(Describe),
                Options = new { options.DisablePaFxFast, options.AssumePreauthentication, options.AutoRenewTickets },
                Configuration = configuration,
                KeytabEntries = keytab?.Entries.Select(entry => new
                {
                    Principal = entry.Principal.ToString(), entry.Realm, entry.Timestamp, entry.KeyVersion, entry.Key.Type
                })
            }, KerberosConfiguration.JsonOptions));
        }
        finally { gate.Release(); }

    }

    private static KerberosTicketTimes Describe(KerberosServiceTicket ticket) => new(ticket.Ticket.Realm, ticket.Ticket.Service.ToString(),
        ticket.AuthTime, ticket.StartTime, ticket.EndTime, ticket.RenewUntil);

    public async Task<PasswordChangeResult> ChangePasswordAsync(string newPassword, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(newPassword);
        using var operation = BeginOperation(cancellationToken);
        cancellationToken = operation.Token;
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            var principal = new PrincipalName(PrincipalNameType.Principal, "kadmin/changepw");
            var acquired = await AuthenticateAsync(Realm, principal, cancellationToken).ConfigureAwait(false);
            KerberosServiceTicket service = acquired.Ticket;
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
        if (sessions.TryGetValue(realm, out var existing))
        {
            KerberosServiceTicket session = existing.Ticket;
            DateTimeOffset now = Now;
            TimeSpan minimumRemaining = (session.EndTime - session.AuthTime) / 6;
            if (session.EndTime - now > minimumRemaining)
                return session;
            if (session.RenewUntil > now || HasLongTermCredentials || realm != Realm)
                return await RefreshSessionAsync(realm, session, cancellationToken).ConfigureAwait(false);
            if (now <= session.EndTime)
                return session;
        }

        return await OpenSessionAsync(realm, cancellationToken).ConfigureAwait(false);
    }

    private async Task<KerberosServiceTicket> RefreshSessionAsync(string realm, KerberosServiceTicket session,
        CancellationToken cancellationToken)
    {
        if (session.RenewUntil > Now)
        {
            var renewed = await RequestServiceAsync(session.Ticket.Service, session.Ticket.Realm, session,
                renewal: true, cancellationToken).ConfigureAwait(false);
            StoreSession(realm, renewed);
            return renewed.Ticket;
        }

        return await OpenSessionAsync(realm, cancellationToken).ConfigureAwait(false);
    }

    private async Task<KerberosServiceTicket> OpenSessionAsync(string realm, CancellationToken cancellationToken)
    {
        AcquiredTicket newSession;
        if (realm == Realm)
        {
            EnsureExchangeConfiguration();
            if (!HasLongTermCredentials)
                throw new KerberosException(KerberosErrorCode.NoKey, "No active ticket-granting session is available.");
            newSession = await AuthenticateAsync(realm, TgtPrincipal(realm), cancellationToken).ConfigureAwait(false);
        }
        else
        {
            KerberosServiceTicket local = await GetSessionAsync(Realm, cancellationToken).ConfigureAwait(false);
            newSession = await RequestServiceAsync(TgtPrincipal(realm), Realm, local, renewal: false, cancellationToken).ConfigureAwait(false);
        }

        StoreSession(realm, newSession);
        return newSession.Ticket;
    }

    private void StoreSession(string realm, AcquiredTicket acquired)
    {
        if (sessions.Remove(realm, out var previous) && !ReferenceEquals(previous.Ticket, acquired.Ticket))
            CryptographicOperations.ZeroMemory(previous.Ticket.SessionKey.Value);
        sessions[realm] = acquired;
        ScheduleRefresh(realm, acquired.Ticket, isRetry: false);
        SetRenewalTimer();
    }

    private void ScheduleRefresh(string realm, KerberosServiceTicket ticket, bool isRetry)
    {
        if (renewalTimer is null)
            return;
        DateTimeOffset now = Now;
        TimeSpan remaining = ticket.EndTime - now;
        if (remaining > TimeSpan.Zero)
        {
            TimeSpan delay = remaining / 6 * 5;
            if (isRetry && delay < TimeSpan.FromSeconds(1))
                delay = TimeSpan.FromSeconds(1);
            pendingRenewals[realm] = now.Add(delay);
        }
        else
            pendingRenewals.Remove(realm);
    }

    private void SetRenewalTimer()
    {
        if (renewalTimer is null || lifetimeToken.IsCancellationRequested)
            return;
        TimeSpan delay = Timeout.InfiniteTimeSpan;
        if (pendingRenewals.Count != 0)
        {
            delay = pendingRenewals.Values.Min() - Now;
            if (delay < TimeSpan.Zero)
                delay = TimeSpan.Zero;
            if (delay > MaximumTimerDelay)
                delay = MaximumTimerDelay;
        }
        renewalTimer.Change(delay, Timeout.InfiniteTimeSpan);
    }

    private void StartRenewal() => _ = RunRenewalsAsync();

    private async Task RunRenewalsAsync()
    {
        var messages = new List<string>();
        try
        {
            await gate.WaitAsync(lifetimeToken).ConfigureAwait(false);
            try
            {
                DateTimeOffset now = Now;
                string[] due = pendingRenewals.Where(pair => pair.Value <= now).Select(pair => pair.Key).ToArray();
                foreach (string realm in due)
                {
                    if (!sessions.TryGetValue(realm, out var existing))
                    {
                        pendingRenewals.Remove(realm);
                        continue;
                    }
                    KerberosServiceTicket session = existing.Ticket;
                    try { await RefreshSessionAsync(realm, session, lifetimeToken).ConfigureAwait(false); }
                    catch (Exception exception) when (exception is not OperationCanceledException || !lifetimeToken.IsCancellationRequested)
                    {
                        messages.Add($"Kerberos session refresh for {realm} failed. {exception.Message}");
                        ScheduleRefresh(realm, session, isRetry: true);
                    }
                }
            }
            finally
            {
                SetRenewalTimer();
                gate.Release();
            }
        }
        catch (OperationCanceledException) when (lifetimeToken.IsCancellationRequested)
        {
        }
        foreach (string message in messages)
            options.Logger?.Invoke(message);
    }

    private async Task<AcquiredTicket> AuthenticateAsync(string realm, PrincipalName service, CancellationToken cancellationToken)
    {
        KdcRequest request = CreateAsRequest(realm, service);
        var (_, ticket) = await ExchangeAuthenticationAsync(request, realm, cancellationToken).ConfigureAwait(false);
        return ticket;
    }

    private async Task<(KdcExchangeResult Exchange, AcquiredTicket Acquired)> ExchangeAuthenticationAsync(
        KdcRequest request, string currentKdcRealm, CancellationToken cancellationToken)
    {
        string realm = request.Body.Realm;
        var data = request.Preauthentication.ToList();
        if (!options.DisablePaFxFast)
            data.Add(new(PA_REQ_ENC_PA_REP, []));

        preauthentication.TryGetValue(realm, out EncryptionTypeInfo? hint);
        if (!data.Any(item => item.Type == PA_ENC_TIMESTAMP))
        {
            if (hint is not null)
                data.Add(CreateTimestamp(realm, hint));
            else if (options.AssumePreauthentication)
            {
                EncryptionType type = (EncryptionType)configuration.Defaults.PreferredPreauthenticationTypes.FirstOrDefault();
                data.Add(CreateTimestamp(realm, new(type, null, null)));
            }
        }

        if (data.Count > 0)
            request = request with { Preauthentication = data.ToArray() };

        KdcReply? reply = null;
        for (int referral = 0; referral <= MaximumReferrals; referral++)
        {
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
                data.RemoveAll(element => element.Type == PA_ENC_TIMESTAMP);
                if (!options.DisablePaFxFast)
                    data.Add(new(PA_REQ_ENC_PA_REP, []));
                byte[]? cookie = methods.FirstOrDefault(method => method.Type == PA_FX_COOKIE)?.Value;
                if (cookie is not null)
                    data.Add(new(PA_FX_COOKIE, cookie));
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
        if (!reply.Client.Matches(Principal) || reply.ClientRealm != realm)
            throw new KerberosException(KerberosErrorCode.BadMatch, "Client principal or realm differs from the AS request.");

        EncryptionTypeInfo parameters = SelectEncryptionInfo(reply.Preauthentication, reply.EncryptedPart.Type)
            ?? (hint?.Type == reply.EncryptedPart.Type ? hint : new(reply.EncryptedPart.Type, null, null));
        (EncryptionKey key, _) = GetLongTermKey(reply.Client, reply.ClientRealm, reply.EncryptedPart.KeyVersion, parameters);
        try
        {
            KdcReplyPart part = reply.Decrypt(key);
            try
            {
                VerifyReply(request, reply, part);
                VerifyFast(request, part, key);
                return (new(request, reply), ToAcquiredTicket(reply, part));
            }
            catch
            {
                CryptographicOperations.ZeroMemory(part.Key.Value);
                throw;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key.Value);
        }
    }

    private async Task<AcquiredTicket> RequestServiceAsync(PrincipalName service, string realm,
        KerberosServiceTicket grantingTicket, bool renewal, CancellationToken cancellationToken, Ticket? verifyingTicket = null)
    {
        KdcRequestBody body = CreateBody(KdcRequestType.TicketGranting, realm, service, renewal);
        if (verifyingTicket is not null)
            body = body with { Options = body.Options.With(KerberosIana.FlagIndex.EncTktInSkey), AdditionalTickets = [verifyingTicket] };
        var request = new KdcRequest(KdcRequestType.TicketGranting, body);
        var (_, ticket) = await ExchangeTicketAsync(request, realm, grantingTicket, cancellationToken).ConfigureAwait(false);
        return ticket;
    }

    private async Task<(KdcExchangeResult Exchange, AcquiredTicket Acquired)> ExchangeTicketAsync(KdcRequest requested,
        string realm, KerberosServiceTicket grantingTicket, CancellationToken cancellationToken)
    {
        KdcRequestBody body = requested.Body;
        PrincipalName service = body.Service!;
        for (int referral = 0; referral <= MaximumReferrals; referral++)
        {
            KerberosAuthenticator authenticator = KerberosAuthenticator.Create(grantingTicket.Ticket.Realm, Principal, options.TimeProvider) with
            {
                Checksum = KerberosCryptography.Checksum(body.Encode(), grantingTicket.SessionKey, 6)
            };
            var ap = ApplicationRequest.Create(grantingTicket.Ticket, grantingTicket.SessionKey, authenticator);
            KdcRequest request = requested with
            {
                Body = body,
                Preauthentication = [new(PA_TGS_REQ, ap.Encode()), .. requested.Preauthentication]
            };

            KdcReply reply = await SendAsync(realm, request, cancellationToken).ConfigureAwait(false);
            KdcReplyPart part = reply.Decrypt(grantingTicket.SessionKey);
            try { VerifyReply(request, reply, part); }
            catch
            {
                CryptographicOperations.ZeroMemory(part.Key.Value);
                throw;
            }
            AcquiredTicket acquired = ToAcquiredTicket(reply, part);
            KerberosServiceTicket ticket = acquired.Ticket;
            IReadOnlyList<string> components = ticket.Ticket.Service.Components;
            if (components.Count < 2 || components[0] != "krbtgt" || ticket.Ticket.Service.Matches(service))
                return (new(request, reply), acquired);

            if (referral == MaximumReferrals)
            {
                CryptographicOperations.ZeroMemory(ticket.SessionKey.Value);
                break;
            }
            realm = components[^1];
            grantingTicket = ticket;
            StoreSession(realm, acquired);
            options.Logger?.Invoke($"Following Kerberos ticket referral to {realm}.");
            body = body with { Realm = realm, Nonce = (uint)RandomNumberGenerator.GetInt32(int.MaxValue) };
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
        if (!reply.Client.Matches(body.Client ?? Principal) || part.ServiceRealm != body.Realm ||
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
        if (keytab is { Entries.Count: > 0 })
            return keytab.GetEncryptionKey(principal, realm, version, hint.Type);
        if (string.IsNullOrEmpty(password))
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
        => [.. HostAddress.GetLocalAddresses(), .. defaults.ExtraAddresses.Select(HostAddress.FromIpAddress)];

    private static PrincipalName TgtPrincipal(string realm) => new(PrincipalNameType.ServiceInstance, new[] { "krbtgt", realm });

    private static AcquiredTicket ToAcquiredTicket(KdcReply reply, KdcReplyPart part)
        => new(new(reply.Ticket, part.Key, reply.Client, reply.ClientRealm, part.AuthTime, part.StartTime ?? part.AuthTime,
            part.EndTime, part.RenewUntil, part.Flags), part.KeyExpiration, part.StartTime);

    private static KerberosServiceTicket FromCacheEntry(CredentialCacheEntry entry)
        => new(Ticket.Decode(entry.Ticket), new(entry.SessionKey.Type, entry.SessionKey.Value.ToArray()),
            entry.Client.Principal, entry.Client.Realm, entry.AuthTime, entry.StartTime, entry.EndTime, entry.RenewUntil, entry.Flags);

    private static KerberosServiceTicket Copy(KerberosServiceTicket ticket)
        => ticket with
        {
            Ticket = CopyTicket(ticket.Ticket),
            SessionKey = ticket.SessionKey with { Value = ticket.SessionKey.Value.ToArray() }
        };

    private static Ticket CopyTicket(Ticket ticket)
        => ticket with { EncryptedPart = ticket.EncryptedPart with { Cipher = ticket.EncryptedPart.Cipher.ToArray() } };

    private static KdcExchangeResult CopyExchange(KdcExchangeResult exchange)
        => new(exchange.Request, exchange.Reply with { Ticket = CopyTicket(exchange.Reply.Ticket) });

    private void StoreServiceTicket(KerberosServiceTicket ticket, string lookupRealm, DateTimeOffset? startTime)
    {
        string spn = ticket.Ticket.Service.ToString();
        if (tickets.TryGetValue(spn, out var previous) && !ReferenceEquals(previous.Ticket, ticket))
            CryptographicOperations.ZeroMemory(previous.Ticket.SessionKey.Value);
        tickets[spn] = new(ticket, lookupRealm, startTime);
    }

    private static KerberosTicketTimes Describe(CachedServiceTicket entry) => Describe(entry.Ticket);

    private DateTimeOffset Now => options.TimeProvider.GetUtcNow();

    private CancellationTokenSource BeginOperation(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref shutdownStarted) != 0, this);
        return CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, lifetimeToken);
    }

    public void Dispose() => DisposeAsync().AsTask().GetAwaiter().GetResult();

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref shutdownStarted, 1) != 0)
        {
            await shutdownComplete.Task.ConfigureAwait(false);
            return;
        }
        try
        {
            await lifetime.CancelAsync().ConfigureAwait(false);
            if (renewalTimer is not null)
                await renewalTimer.DisposeAsync().ConfigureAwait(false);
            await gate.WaitAsync().ConfigureAwait(false);
            try
            {
                disposed = true;
                password = null;
                keytab = null;
                foreach (var entry in sessions.Values.Select(session => session.Ticket).Concat(tickets.Values.Select(entry => entry.Ticket)))
                    CryptographicOperations.ZeroMemory(entry.SessionKey.Value);
                sessions.Clear();
                tickets.Clear();
                preauthentication.Clear();
                pendingRenewals.Clear();
            }
            finally { gate.Release(); }
        }
        finally
        {
            lifetime.Dispose();
            shutdownComplete.TrySetResult();
        }
    }
}
