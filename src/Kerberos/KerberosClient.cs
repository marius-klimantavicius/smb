using System.Formats.Asn1;
using System.Security.Cryptography;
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

    /// <summary>Receives client log lines with a trailing line feed.</summary>
    /// <remarks>Automatic events are delivered after releasing the client lock. Callback exceptions from
    /// automatic events are ignored. Concurrent operations can invoke the callback concurrently.</remarks>
    public Action<string>? Logger { get; init; }

    /// <summary>Returns the FAST and preauthentication settings as gokrb5-compatible JSON.</summary>
    public string ToJson() => GoJson.SerializeIndented(new
    {
        DisablePAFXFast = DisablePaFxFast,
        AssumePreAuthentication = AssumePreauthentication
    });
}

public sealed record KerberosServiceTicket(Ticket Ticket, EncryptionKey SessionKey, PrincipalName Client, string ClientRealm,
    DateTimeOffset AuthTime, DateTimeOffset StartTime, DateTimeOffset EndTime, DateTimeOffset? RenewUntil, KerberosFlags Flags)
{
    public DateTimeOffset StartTime
    {
        get;
        init
        {
            field = value;
            HasStartTime = true;
        }
    } = StartTime;

    /// <summary>Whether the authenticated metadata includes an explicit start time.</summary>
    /// <remarks>For a KDC reply that omits the start time, <see cref="StartTime"/> reports <see cref="AuthTime"/>.</remarks>
    public bool HasStartTime { get; init; } = true;

    /// <summary>Checks the lifetime and invalid flag of already authenticated ticket metadata.</summary>
    /// <param name="maxClockSkew">The allowed difference between the clock and either lifetime boundary.</param>
    /// <param name="clock">The clock to use for validation. Defaults to the system clock.</param>
    /// <exception cref="KerberosException">The ticket is not yet valid, is flagged invalid, or has expired.</exception>
    public void ValidateLifetime(TimeSpan maxClockSkew, TimeProvider? clock = null)
        => Ticket.ValidateLifetime(HasStartTime ? StartTime : null, EndTime, Flags, maxClockSkew,
            (clock ?? TimeProvider.System).GetUtcNow());
}

public sealed record KerberosClientContext(byte[] Token, EncryptionKey SessionKey, KerberosAuthenticator Authenticator);

public sealed record KdcExchangeResult(KdcRequest Request, KdcReply Reply)
{
    /// <summary>Gets the validated reply metadata returned by the client exchange.</summary>
    /// <remarks>This property is null on results created with the public constructor.</remarks>
    public KdcReplyMetadata? ReplyMetadata { get; internal init; }

    public bool Equals(KdcExchangeResult? other)
        => other is not null && Request == other.Request && Reply == other.Reply;

    public override int GetHashCode() => HashCode.Combine(Request, Reply);
}

public sealed record KerberosTicketTimes(string Realm, string Service, DateTimeOffset AuthTime,
    DateTimeOffset StartTime, DateTimeOffset EndTime, DateTimeOffset? RenewUntil);

public sealed partial class KerberosClient : IDisposable, IAsyncDisposable
{
    private readonly record struct AcquiredTicket(KerberosServiceTicket Ticket, DateTimeOffset? KeyExpiration,
        DateTimeOffset? StartTime = null);
    private readonly record struct CachedServiceTicket(KerberosServiceTicket Ticket, string LookupRealm, DateTimeOffset? EncodedStartTime);
    private readonly record struct ClientLogEntry(string Format, string Value, DateTimeOffset? EndTime);

    private const int MaximumReferrals = 6;
    private static readonly TimeSpan MaximumTimerDelay = TimeSpan.FromDays(30);
    private readonly string username;
    private KerberosConfiguration configuration;
    private readonly KerberosClientOptions options;
    private Keytab? keytab;
    private string? password;
    private readonly SemaphoreSlim gate = new(1);
    private readonly Dictionary<string, AcquiredTicket> sessions = new(StringComparer.Ordinal);
    private readonly Dictionary<string, CachedServiceTicket> tickets = new(StringComparer.Ordinal);
    private readonly Dictionary<string, EncryptionTypeInfo> preauthentication = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTimeOffset> pendingRenewals = new(StringComparer.Ordinal);
    private List<ClientLogEntry>? pendingLogs;
    private readonly CancellationTokenSource lifetime = new();
    private readonly CancellationToken lifetimeToken;
    private readonly ITimer? renewalTimer;
    private readonly TaskCompletionSource shutdownComplete = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int shutdownStarted;
    private bool disposed;

    public PrincipalName Principal { get; }
    public string Realm { get; }

    /// <summary>Gets or replaces the live Kerberos configuration used by this client.</summary>
    /// <remarks>Each operation uses one configuration reference. Assigning a new instance leaves existing sessions and cached tickets in place.</remarks>
    public KerberosConfiguration Config
    {
        get => Volatile.Read(ref configuration);
        set
        {
            ArgumentNullException.ThrowIfNull(value);
            Volatile.Write(ref configuration, value);
        }
    }

    /// <summary>Writes a line to the configured client logger.</summary>
    /// <remarks>Uses invariant composite formatting when arguments are supplied and ensures a final line feed.</remarks>
    public void Log(string format, params object?[] arguments)
        => KerberosLog.Write(options.Logger, format, arguments);

    // The caller holds gate. Capture only the data needed for the message.
    private void RecordLog(string format, string value, DateTimeOffset? endTime = null)
    {
        if (options.Logger is not null)
            (pendingLogs ??= []).Add(new(format, value, endTime));
    }

    private List<ClientLogEntry>? ReleaseGateWithLogs()
    {
        var messages = pendingLogs;
        pendingLogs = null;
        gate.Release();
        return messages;
    }

    private void ReleaseAndLog() => WriteRecordedLogs(ReleaseGateWithLogs());

    private void WriteRecordedLogs(List<ClientLogEntry>? messages)
    {
        if (messages is null)
            return;

        foreach (var entry in messages)
        {
            if (entry.EndTime is { } endTime)
                WriteAutomaticLog(entry.Format, entry.Value,
                    FormattableString.Invariant($"{endTime.UtcDateTime:yyyy-MM-dd HH:mm:ss.FFFFFFF} +0000 UTC"));
            else
                WriteAutomaticLog(entry.Format, entry.Value);
        }
    }

    internal void WriteAutomaticLog(string format, params object?[] arguments)
    {
        try { Log(format, arguments); }
        catch (Exception)
        {
            // A log callback must not change the outcome of a Kerberos operation.
        }
    }

    private KerberosClient(KerberosCredentials identity, KerberosConfiguration configuration,
        KerberosClientOptions? options, string? password, Keytab? keytab, bool fromCredentialCache = false)
    {
        username = identity.Username;
        Principal = identity.Principal;
        Realm = identity.Realm;
        diagnosticIdentity = identity;
        this.fromCredentialCache = fromCredentialCache;
        this.configuration = configuration ?? throw new ArgumentNullException(nameof(configuration));
        this.options = options ?? new();
        this.password = password;
        this.keytab = keytab;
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
            client.StoreServiceTicket(ticket, ticket.Ticket.Realm, ticket.StartTime, logInsert: false);
        }
        return client;
    }

    /// <summary>Checks whether the client has sufficient configuration and credentials to log in.</summary>
    /// <remarks>A disposed client reports a configuration error because its credentials and sessions have been cleared.</remarks>
    public bool TryValidateConfiguration(out string? error)
    {
        gate.Wait();
        try
        {
            error = ConfigurationError(Config, checkKdcEndpoints: true);
            return error is null;
        }
        finally { gate.Release(); }
    }

    private bool HasLongTermCredentials => !string.IsNullOrEmpty(password) || keytab is { Entries.Count: > 0 };

    private string? ConfigurationError(KerberosConfiguration configuration, bool checkKdcEndpoints)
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

    private void EnsureExchangeConfiguration(KerberosConfiguration configuration)
    {
        if (ConfigurationError(configuration, checkKdcEndpoints: options.Transport is null) is { } error)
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
            KerberosConfiguration configuration = Config;
            EnsureExchangeConfiguration(configuration);
            if (!HasLongTermCredentials)
            {
                if (!sessions.TryGetValue(Realm, out var existing) || existing.Ticket.EndTime < Now)
                    throw new KerberosException(KerberosErrorCode.NoKey, "No valid ticket-granting ticket is available.");
                return;
            }

            AcquiredTicket session = await AuthenticateAsync(configuration, CreateAsRequest(configuration), cancellationToken)
                .ConfigureAwait(false);
            StoreSession(Realm, session);
        }
        finally { ReleaseAndLog(); }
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
                await GetSessionAsync(Config, Realm, cancellationToken).ConfigureAwait(false);
        }
        finally { ReleaseAndLog(); }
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
            KerberosConfiguration configuration = Config;
            EnsureExchangeConfiguration(configuration);
            string realm = request.Body.Realm;
            var (exchange, acquired) = await ExchangeAuthenticationAsync(configuration, request, kdcRealm ?? realm, operation.Token,
                captureMetadata: true).ConfigureAwait(false);
            KerberosServiceTicket ticket = acquired.Ticket;
            if (ticket.Ticket.Service.Matches(TgtPrincipal(realm)))
                StoreSession(realm, acquired);
            else
                CryptographicOperations.ZeroMemory(ticket.SessionKey.Value);
            return CopyExchange(exchange);
        }
        finally { ReleaseAndLog(); }
    }

    public Task<KdcExchangeResult> TgsExchangeAsync(KdcRequest request, string? kdcRealm = null,
        CancellationToken cancellationToken = default)
        => TgsExchangeAsync(Config, request, kdcRealm, cancellationToken);

    private async Task<KdcExchangeResult> TgsExchangeAsync(KerberosConfiguration configuration, KdcRequest request,
        string? kdcRealm, CancellationToken cancellationToken)
    {
        request = PrepareExchangeRequest(request, KdcRequestType.TicketGranting);
        using var operation = BeginOperation(cancellationToken);
        await gate.WaitAsync(operation.Token).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            string realm = kdcRealm ?? request.Body.Realm;
            PrincipalName service = request.Body.Service!;
            bool isTgt = service.Matches(TgtPrincipal(realm));
            bool renewal = request.Body.Options.IsSet(KerberosIana.FlagIndex.Renew);
            KerberosServiceTicket session;
            if (renewal && !isTgt)
            {
                if (!tickets.TryGetValue(service.ToString(), out var cached) || cached.LookupRealm != request.Body.Realm ||
                    cached.Ticket.RenewUntil is not { } until || until <= Now)
                    throw new KerberosException(KerberosErrorCode.NoKey, "No renewable ticket exists for the requested service.");
                session = cached.Ticket;
            }
            else
                session = await GetSessionAsync(configuration, realm, operation.Token).ConfigureAwait(false);

            var (exchange, acquired) = await ExchangeTicketAsync(configuration, request, realm, session, operation.Token,
                captureMetadata: true).ConfigureAwait(false);
            if (isTgt)
                StoreSession(realm, acquired, renewed: renewal);
            else
                StoreServiceTicket(acquired.Ticket, request.Body.Realm, acquired.StartTime);
            return CopyExchange(exchange);
        }
        finally { ReleaseAndLog(); }
    }

    public Task<KdcExchangeResult> GenerateAndExchangeTgsAsync(PrincipalName service, string realm, bool renewal = false,
        CancellationToken cancellationToken = default)
    {
        KerberosConfiguration configuration = Config;
        KdcRequest request = CreateTgsRequestTemplate(configuration, service, realm, renewal);
        return TgsExchangeAsync(configuration, request, kdcRealm: null, cancellationToken);
    }

    /// <summary>Creates an AS request with an empty PA-DATA sequence.</summary>
    public KdcRequest CreateAsRequest(PrincipalName? service = null)
        => CreateAsRequest(Config, service);

    private KdcRequest CreateAsRequest(KerberosConfiguration configuration, PrincipalName? service = null)
        => KdcRequest.CreateAsRequest(KdcRequestBody.Create(KdcRequestType.Authentication, Realm, configuration.Defaults,
            Principal, service ?? TgtPrincipal(Realm), options.TimeProvider));

    /// <summary>Creates a TGS request template. The TGS exchange adds the AP-REQ to PA-DATA.</summary>
    public KdcRequest CreateTgsRequest(PrincipalName service, string realm, bool renewal = false)
        => CreateTgsRequestTemplate(Config, service, realm, renewal);

    private KdcRequest PrepareExchangeRequest(KdcRequest request, KdcRequestType type)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.Type != type || request.Version != 5)
            throw new ArgumentException("Expected a Kerberos 5 request for this exchange type.", nameof(request));
        request = KdcRequest.Decode(request.Encode()) with { Renewal = request.Renewal };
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
        if (!body.EncryptionTypes.Any(KerberosCryptography.IsSupported))
            throw new KerberosException(KerberosErrorCode.EncryptionTypeUnsupported, "The request has no supported ticket encryption types.");
        return request;
    }

    /// <summary>Gets a ticket for a literal slash-separated service principal, resolving its realm from the last component.</summary>
    public Task<KerberosServiceTicket> GetServiceTicketAsync(string servicePrincipal, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(servicePrincipal);
        var service = new PrincipalName(PrincipalNameType.Principal, servicePrincipal);
        return GetServiceTicketCoreAsync(service, realm: null, cancellationToken);
    }

    /// <summary>Gets a ticket for a slash-separated service principal and starts the lookup in the specified realm.</summary>
    public Task<KerberosServiceTicket> GetServiceTicketForRealmAsync(string servicePrincipal, string realm,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(servicePrincipal);
        ArgumentException.ThrowIfNullOrWhiteSpace(realm);
        return GetServiceTicketCoreAsync(new(PrincipalNameType.Principal, servicePrincipal), realm, cancellationToken);
    }

    private async Task<KerberosServiceTicket> GetServiceTicketCoreAsync(PrincipalName service, string? realm,
        CancellationToken cancellationToken)
    {
        using var operation = BeginOperation(cancellationToken);
        cancellationToken = operation.Token;
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            KerberosConfiguration configuration = Config;
            realm ??= ResolveServiceRealm(configuration, service);
            if (await FindCachedTicketAsync(configuration, service.ToString(), cancellationToken, realm).ConfigureAwait(false) is { } cached)
                return Copy(cached);

            KerberosServiceTicket session = await GetSessionAsync(configuration, realm, cancellationToken).ConfigureAwait(false);
            var acquired = await RequestServiceAsync(configuration, service, realm, session,
                renewal: false, cancellationToken).ConfigureAwait(false);
            KerberosServiceTicket ticket = acquired.Ticket;
            StoreServiceTicket(ticket, realm, acquired.StartTime);
            return Copy(ticket);
        }
        finally { ReleaseAndLog(); }
    }

    public async Task<KerberosServiceTicket?> GetCachedTicketAsync(string servicePrincipal,
        CancellationToken cancellationToken = default)
    {
        using var operation = BeginOperation(cancellationToken);
        await gate.WaitAsync(operation.Token).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            var ticket = await FindCachedTicketAsync(Config, servicePrincipal, operation.Token).ConfigureAwait(false);
            return ticket is null ? null : Copy(ticket);
        }
        finally { ReleaseAndLog(); }
    }

    private async Task<KerberosServiceTicket?> FindCachedTicketAsync(KerberosConfiguration configuration,
        string servicePrincipal, CancellationToken cancellationToken, string? lookupRealm = null)
    {
        if (!tickets.TryGetValue(servicePrincipal, out var entry) ||
            (lookupRealm is not null && entry.LookupRealm != lookupRealm))
            return null;
        KerberosServiceTicket cached = entry.Ticket;
        DateTimeOffset now = Now;
        if (now > cached.StartTime && now < cached.EndTime)
        {
            RecordLog("ticket received from cache for {0}", servicePrincipal);
            return cached;
        }
        if (cached.RenewUntil is not { } until || until <= now)
            return null;
        try
        {
            var renewed = await RequestServiceAsync(configuration, cached.Ticket.Service, cached.Ticket.Realm, cached,
                renewal: true, cancellationToken).ConfigureAwait(false);
            StoreServiceTicket(renewed.Ticket, entry.LookupRealm, renewed.StartTime);
            RecordLog("ticket renewed for {0} (EndTime: {1})", servicePrincipal, renewed.Ticket.EndTime);
            return renewed.Ticket;
        }
        catch (Exception exception) when (exception is KerberosException or AsnContentException or IOException or OverflowException)
        {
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
            KerberosConfiguration configuration = Config;
            var (service, realm) = PrincipalName.Parse(servicePrincipal);
            if (realm.Length == 0)
                realm = ResolveServiceRealm(configuration, service);
            KerberosServiceTicket session = await GetSessionAsync(configuration, realm, cancellationToken).ConfigureAwait(false);
            var acquired = await RequestServiceAsync(configuration, service, realm, session, renewal: false, cancellationToken,
                verifyingTicketGrantingTicket).ConfigureAwait(false);
            return acquired.Ticket;
        }
        finally { ReleaseAndLog(); }
    }

    public async Task<Ticket> GetTicketGrantingTicketAsync(CancellationToken cancellationToken = default)
    {
        using var operation = BeginOperation(cancellationToken);
        await gate.WaitAsync(operation.Token).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            var session = await GetSessionAsync(Config, Realm, operation.Token).ConfigureAwait(false);
            return CopyTicket(session.Ticket);
        }
        finally { ReleaseAndLog(); }
    }

    private string ResolveServiceRealm(KerberosConfiguration configuration, PrincipalName service)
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
        var (name, realm) = PrincipalName.Parse(servicePrincipal);
        KerberosServiceTicket service = await GetServiceTicketCoreAsync(name, realm.Length == 0 ? null : realm, cancellationToken)
            .ConfigureAwait(false);
        KerberosAuthenticator authenticator = KerberosAuthenticator.Create(service.ClientRealm, service.Client, options.TimeProvider) with
        {
            Checksum = Spnego.AuthenticatorChecksum(flags),
            Subkey = useSubkey ? KerberosCryptography.GenerateKey(service.SessionKey.Type) : null
        };
        var appOptions = default(KerberosFlags).With(2, flags.HasFlag(GssContextFlags.Mutual));
        ApplicationRequest request = ApplicationRequest.Create(service.Ticket, service.SessionKey, authenticator, appOptions);
        EncryptionKey key = authenticator.Subkey ?? service.SessionKey;
        if (authenticator.Subkey is not null)
            CryptographicOperations.ZeroMemory(service.SessionKey.Value);
        return (new(request), key, authenticator);
    }

    /// <summary>Removes the cached service ticket with the exact issued SPN.</summary>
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

    /// <summary>Clears the service ticket cache while retaining ticket-granting sessions.</summary>
    public void ClearCachedTickets()
    {
        gate.Wait();
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            ClearServiceTickets();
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
                RecordLog("ticket received from cache for {0}", servicePrincipal);
                return true;
            }
            ticket = null;
            return false;
        }
        finally { ReleaseAndLog(); }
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
                Configuration = Config,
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

    /// <summary>Changes the client's password and returns the successful server result.</summary>
    /// <exception cref="KerberosPasswordChangeException">The authenticated reply reports a nonzero password change status.</exception>
    public async Task<PasswordChangeResult> ChangePasswordAsync(string newPassword, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(newPassword);
        using var operation = BeginOperation(cancellationToken);
        cancellationToken = operation.Token;
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            KerberosConfiguration configuration = Config;
            KdcRequest asRequest = CreateAsRequest(configuration, KdcRequest.CreatePasswordChangeService());
            var acquired = await AuthenticateAsync(configuration, asRequest, cancellationToken).ConfigureAwait(false);
            KerberosServiceTicket service = acquired.Ticket;
            EncryptionKey? subkey = null;
            try
            {
                (var request, subkey) = PasswordChangeRequest.Create(Principal, Realm,
                    newPassword, service.Ticket, service.SessionKey, options.TimeProvider);
                byte[] encoded = request.Encode();
                int udpLimit = configuration.Defaults.UdpPreferenceLimit;
                bool tcp = udpLimit == 1 || encoded.Length > udpLimit;
                KdcTransport passwordTransport = options.Transport as KdcTransport ?? new(configuration);
                byte[] replyBytes = await passwordTransport.ExchangePasswordAsync(Realm, encoded, tcp, cancellationToken).ConfigureAwait(false);
                PasswordChangeReply reply = PasswordChangeReply.Decode(replyBytes);
                if (reply.Error is not null)
                    throw reply.Error.ToException();
                PasswordChangeResult result = reply.ReadResult(subkey);
                if (result.Status != PasswordChangeStatus.Success)
                    throw new KerberosPasswordChangeException(result);

                password = newPassword;
                keytab = null;
                return result;
            }
            finally
            {
                if (subkey is not null)
                    CryptographicOperations.ZeroMemory(subkey.Value);
                CryptographicOperations.ZeroMemory(service.SessionKey.Value);
            }
        }
        finally { gate.Release(); }
    }

    private async Task<KerberosServiceTicket> GetSessionAsync(KerberosConfiguration configuration, string realm,
        CancellationToken cancellationToken)
    {
        if (sessions.TryGetValue(realm, out var existing))
        {
            KerberosServiceTicket session = existing.Ticket;
            DateTimeOffset now = Now;
            TimeSpan minimumRemaining = (session.EndTime - session.AuthTime) / 6;
            if (session.EndTime - now > minimumRemaining)
                return session;
            if (session.RenewUntil > now || HasLongTermCredentials || realm != Realm)
                return await RefreshSessionAsync(configuration, realm, session, cancellationToken).ConfigureAwait(false);
            if (now <= session.EndTime)
                return session;
        }

        return await OpenSessionAsync(configuration, realm, cancellationToken).ConfigureAwait(false);
    }

    private async Task<KerberosServiceTicket> RefreshSessionAsync(KerberosConfiguration configuration, string realm,
        KerberosServiceTicket session, CancellationToken cancellationToken)
    {
        RecordLog("refreshing TGT session for {0}", realm);
        if (session.RenewUntil > Now)
        {
            var renewed = await RequestServiceAsync(configuration, session.Ticket.Service, session.Ticket.Realm, session,
                renewal: true, cancellationToken).ConfigureAwait(false);
            StoreSession(realm, renewed, renewed: true);
            return renewed.Ticket;
        }

        return await OpenSessionAsync(configuration, realm, cancellationToken).ConfigureAwait(false);
    }

    private async Task<KerberosServiceTicket> OpenSessionAsync(KerberosConfiguration configuration, string realm,
        CancellationToken cancellationToken)
    {
        AcquiredTicket newSession;
        if (realm == Realm)
        {
            EnsureExchangeConfiguration(configuration);
            if (!HasLongTermCredentials)
                throw new KerberosException(KerberosErrorCode.NoKey, "No active ticket-granting session is available.");
            newSession = await AuthenticateAsync(configuration, CreateAsRequest(configuration), cancellationToken).ConfigureAwait(false);
        }
        else
        {
            KerberosServiceTicket local = await GetSessionAsync(configuration, Realm, cancellationToken).ConfigureAwait(false);
            newSession = await RequestServiceAsync(configuration, TgtPrincipal(realm), Realm, local, renewal: false, cancellationToken)
                .ConfigureAwait(false);
        }

        StoreSession(realm, newSession);
        return newSession.Ticket;
    }

    private void StoreSession(string realm, AcquiredTicket acquired, bool renewed = false)
    {
        if (sessions.Remove(realm, out var previous) && !ReferenceEquals(previous.Ticket, acquired.Ticket))
            CryptographicOperations.ZeroMemory(previous.Ticket.SessionKey.Value);
        sessions[realm] = acquired;
        ScheduleRefresh(realm, acquired.Ticket, isRetry: false);
        SetRenewalTimer();
        RecordLog(renewed ? "TGT session renewed for {0} (EndTime: {1})" : "TGT session added for {0} (EndTime: {1})",
            realm, acquired.Ticket.EndTime);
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
        try
        {
            await gate.WaitAsync(lifetimeToken).ConfigureAwait(false);
            try
            {
                DateTimeOffset now = Now;
                KerberosConfiguration configuration = Config;
                string[] due = pendingRenewals.Where(pair => pair.Value <= now).Select(pair => pair.Key).ToArray();
                foreach (string realm in due)
                {
                    if (!sessions.TryGetValue(realm, out var existing))
                    {
                        pendingRenewals.Remove(realm);
                        continue;
                    }
                    KerberosServiceTicket session = existing.Ticket;
                    try { await RefreshSessionAsync(configuration, realm, session, lifetimeToken).ConfigureAwait(false); }
                    catch (Exception exception) when (exception is not OperationCanceledException || !lifetimeToken.IsCancellationRequested)
                    {
                        RecordLog("error refreshing session: {0}", exception.Message);
                        ScheduleRefresh(realm, session, isRetry: true);
                    }
                }
            }
            finally
            {
                SetRenewalTimer();
                var messages = ReleaseGateWithLogs();
                if (messages is not null)
                {
                    // Leave the timer callback before invoking a logger that could dispose the client.
                    await Task.CompletedTask.ConfigureAwait(ConfigureAwaitOptions.ForceYielding);
                    WriteRecordedLogs(messages);
                }
            }
        }
        catch (OperationCanceledException) when (lifetimeToken.IsCancellationRequested)
        {
        }
    }

    private async Task<AcquiredTicket> AuthenticateAsync(KerberosConfiguration configuration, KdcRequest request,
        CancellationToken cancellationToken)
    {
        var (_, ticket) = await ExchangeAuthenticationAsync(configuration, request, request.Body.Realm, cancellationToken)
            .ConfigureAwait(false);
        return ticket;
    }

    private async Task<(KdcExchangeResult Exchange, AcquiredTicket Acquired)> ExchangeAuthenticationAsync(
        KerberosConfiguration configuration, KdcRequest request, string currentKdcRealm, CancellationToken cancellationToken,
        bool captureMetadata = false)
    {
        string realm = request.Body.Realm;
        var data = request.Preauthentication.ToList();
        if (!options.DisablePaFxFast)
            data.Add(new(PA_REQ_ENC_PA_REP, []));

        preauthentication.TryGetValue(realm, out EncryptionTypeInfo? hint);
        if (!PreauthenticationData.ContainsType(data, PA_ENC_TIMESTAMP))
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

        IKdcTransport transport = options.Transport ?? new KdcTransport(configuration);
        KdcReply? reply = null;
        for (int referral = 0; referral <= MaximumReferrals; referral++)
        {
            try
            {
                reply = await SendAsync(transport, currentKdcRealm, request, cancellationToken).ConfigureAwait(false);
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
                reply = await SendAsync(transport, currentKdcRealm, request, cancellationToken).ConfigureAwait(false);
                break;
            }
            catch (KerberosException ex) when (ex.Code == KerberosErrorCode.WrongRealm && ex.ProtocolError?.ClientRealm is { Length: > 0 } redirected)
            {
                currentKdcRealm = redirected;
            }
        }

        if (reply is null)
            throw new KerberosException(KerberosErrorCode.WrongRealm, "KDC authentication referral limit reached.");
        AcquiredTicket acquired = VerifyAuthenticationReply(configuration, request, reply, hint, captureMetadata, out var metadata);
        return (new(request, reply) { ReplyMetadata = metadata }, acquired);
    }

    private async Task<AcquiredTicket> RequestServiceAsync(KerberosConfiguration configuration, PrincipalName service, string realm,
        KerberosServiceTicket grantingTicket, bool renewal, CancellationToken cancellationToken, Ticket? verifyingTicket = null)
    {
        KdcRequest request = CreateTgsRequestTemplate(configuration, service, realm, renewal, verifyingTicket);
        var (_, ticket) = await ExchangeTicketAsync(configuration, request, realm, grantingTicket, cancellationToken)
            .ConfigureAwait(false);
        return ticket;
    }

    private async Task<(KdcExchangeResult Exchange, AcquiredTicket Acquired)> ExchangeTicketAsync(
        KerberosConfiguration configuration, KdcRequest template, string realm, KerberosServiceTicket grantingTicket,
        CancellationToken cancellationToken, bool captureMetadata = false)
    {
        IKdcTransport transport = options.Transport ?? new KdcTransport(configuration);
        PrincipalName service = template.Body.Service!;
        for (int referral = 0; referral <= MaximumReferrals; referral++)
        {
            KdcRequestBody body = template.Body;
            KdcRequest request = template.WithTgsPreauthentication(Principal, grantingTicket.Ticket,
                grantingTicket.SessionKey, options.TimeProvider);

            KdcReply reply = await SendAsync(transport, realm, request, cancellationToken).ConfigureAwait(false);
            KdcReplyPart part = reply.DecryptTgsReplyPart(grantingTicket.SessionKey);
            AcquiredTicket acquired;
            IReadOnlyList<string> components;
            try
            {
                VerifyReply(configuration, request, reply, part);
                acquired = ToAcquiredTicket(reply, part);
                components = reply.Ticket.Service.Components;
                if (components.Count < 2 || components[0] != "krbtgt" || reply.Ticket.Service.Matches(service))
                    return (new(request, reply) { ReplyMetadata = captureMetadata ? new(part) : null }, acquired);
            }
            catch
            {
                CryptographicOperations.ZeroMemory(part.Key.Value);
                throw;
            }
            finally { ClearReplyPreauthentication(part); }

            if (referral == MaximumReferrals)
            {
                CryptographicOperations.ZeroMemory(part.Key.Value);
                break;
            }
            realm = components[^1];
            grantingTicket = acquired.Ticket;
            StoreSession(realm, acquired);
            // User-to-user referrals carry the verifying ticket in the original template.
            template = body.AdditionalTickets.Count == 0
                ? CreateTgsRequestTemplate(configuration, service, realm, template.Renewal)
                : template with { Body = body with { Realm = realm, Nonce = (uint)RandomNumberGenerator.GetInt32(int.MaxValue) } };
        }
        throw new KerberosException(KerberosErrorCode.WrongRealm, "KDC service ticket referral limit reached.");
    }

    private static async Task<KdcReply> SendAsync(IKdcTransport transport, string realm, KdcRequest request,
        CancellationToken cancellationToken)
    {
        byte[] encoded = await transport.ExchangeAsync(realm, request.Encode(), cancellationToken).ConfigureAwait(false);
        KdcReply reply = KdcReply.Decode(encoded);
        if (reply.RequestType != request.Type)
            throw new KerberosException(KerberosErrorCode.MessageType, "KDC reply type does not match the request.");
        return reply;
    }

    private KdcRequest CreateTgsRequestTemplate(KerberosConfiguration configuration, PrincipalName service, string realm,
        bool renewal, Ticket? verifyingTicket = null)
        => KdcRequest.CreateTgsRequestTemplate(realm, configuration, Principal, service, renewal,
            options.TimeProvider, requireSupportedEncryptionTypes: true, verifyingTicket);

    private void VerifyReply(KerberosConfiguration configuration, KdcRequest request, KdcReply reply, KdcReplyPart part)
        => reply.VerifyRequestBindings(request, part, Principal, configuration.Defaults.ClockSkew, options.TimeProvider);

    private static void ClearReplyPreauthentication(KdcReplyPart part)
    {
        foreach (PreauthenticationData data in part.Preauthentication)
            CryptographicOperations.ZeroMemory(data.Value);
    }

    private PreauthenticationData CreateTimestamp(string realm, EncryptionTypeInfo hint)
    {
        (EncryptionKey key, uint version) = GetLongTermKey(Principal, realm, 0, hint);
        try { return PreauthenticationData.EncryptedTimestamp(PreauthenticationTimestamp.Create(options.TimeProvider), key, version); }
        finally { CryptographicOperations.ZeroMemory(key.Value); }
    }

    private (EncryptionKey Key, uint KeyVersion) GetLongTermKey(PrincipalName principal, string realm, uint version, EncryptionTypeInfo hint)
    {
        if (keytab is { Entries.Count: > 0 })
            return keytab.GetEncryptionKey(principal, realm, version, hint.Type);
        if (string.IsNullOrEmpty(password))
            throw new KerberosException(KerberosErrorCode.NoKey, "The client has no password or keytab.");
        EncryptionKey key = hint.SaltBytes is { } salt
            ? KerberosCryptography.StringToKey(hint.Type, password, salt.Span, hint.Iterations)
            : KerberosCryptography.StringToKey(hint.Type, password, hint.Salt ?? principal.GetSalt(realm), hint.Iterations);
        return (key, 0);
    }

    private static EncryptionTypeInfo? SelectEncryptionInfo(IReadOnlyList<PreauthenticationData> data, EncryptionType? desiredType)
    {
        foreach (PreauthenticationData entry in data.OrderByDescending(item => item.Type))
        {
            if (entry.Type is not (PA_ETYPE_INFO2 or PA_ETYPE_INFO))
                continue;
            foreach (EncryptionTypeInfo hint in entry.DecodeEncryptionTypes())
                if (!desiredType.HasValue || desiredType.Value == hint.Type)
                    return hint;
        }
        byte[]? salt = data.FirstOrDefault(item => item.Type == PA_PW_SALT)?.Value;
        return salt is not null && desiredType.HasValue ? new(desiredType.Value, null, null) { SaltBytes = salt } : null;
    }

    private static PrincipalName TgtPrincipal(string realm) => new(PrincipalNameType.ServiceInstance, new[] { "krbtgt", realm });

    private static AcquiredTicket ToAcquiredTicket(KdcReply reply, KdcReplyPart part)
        => new(new(reply.Ticket, part.Key, reply.Client, reply.ClientRealm, part.AuthTime, part.StartTime ?? part.AuthTime,
            part.EndTime, part.RenewUntil, part.Flags) { HasStartTime = part.StartTime.HasValue },
            part.KeyExpiration, part.StartTime);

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
        => exchange with { Reply = exchange.Reply with { Ticket = CopyTicket(exchange.Reply.Ticket) } };

    private void StoreServiceTicket(KerberosServiceTicket ticket, string lookupRealm, DateTimeOffset? startTime,
        bool logInsert = true)
    {
        string spn = ticket.Ticket.Service.ToString();
        if (tickets.TryGetValue(spn, out var previous) && !ReferenceEquals(previous.Ticket, ticket))
            CryptographicOperations.ZeroMemory(previous.Ticket.SessionKey.Value);
        tickets[spn] = new(ticket, lookupRealm, startTime);
        if (logInsert)
            RecordLog("ticket added to cache for {0} (EndTime: {1})", spn, ticket.EndTime);
    }

    private void ClearServiceTickets()
    {
        foreach (var entry in tickets.Values)
            CryptographicOperations.ZeroMemory(entry.Ticket.SessionKey.Value);
        tickets.Clear();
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
                foreach (var session in sessions.Values)
                    CryptographicOperations.ZeroMemory(session.Ticket.SessionKey.Value);
                sessions.Clear();
                ClearServiceTickets();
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
        WriteAutomaticLog("client destroyed");
    }
}
