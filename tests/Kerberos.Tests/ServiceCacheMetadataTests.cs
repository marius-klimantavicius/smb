using System.Text;
using Smb.Kerberos;

internal static class ServiceCacheMetadataTests
{
    private const string Realm = "TEST.GOKRB5";
    private const string ForeignRealm = "OTHER.FIXTURE";
    private const string Service = "HTTP/host.test.gokrb5";
    private const string QualifiedService = $"{Service}@{Realm}";
    private const string CanonicalAlias = "HTTP/alias.test.gokrb5";
    private const string Username = "fixture-user";
    private const string Password = "synthetic-cache-password";

    internal static async Task RunAsync()
    {
        CheckStandaloneJson();
        CheckFileImport();
        await CheckClientLifecycleAsync();
        await CheckExchangePreauthenticationAsync();
        await CheckPinnedEntriesAsync();
    }

    private static async Task CheckExchangePreauthenticationAsync()
    {
        foreach (string line in File.ReadLines(Reference("kdc-preauthentication.txt")))
        {
            string[] fields = line.Split(' ', 3);
            if (fields[0] != "encrypted-reply-part")
                continue;

            KdcReplyPart expected = KdcReplyPart.Decode(Convert.FromHexString(fields[2]));
            var clock = new ManualClock(expected.AuthTime);
            var transport = new FixtureKdc(clock)
            {
                ReplyPreauthentication = expected.HasPreauthentication ? expected.Preauthentication : null
            };
            await using var client = KerberosClient.WithPassword(Username, Realm, Password, new(),
                new() { AutoRenewTickets = false, DisablePaFxFast = true, TimeProvider = clock, Transport = transport });
            KdcExchangeResult authentication = await client.AsExchangeAsync(client.CreateAsRequest());
            KdcRequest request = client.CreateTgsRequest(new(PrincipalNameType.Principal, Service), Realm);
            KdcExchangeResult grant = await client.TgsExchangeAsync(request);

            Check(authentication, expected);
            Check(grant, expected);
            if (authentication.ReplyMetadata!.Preauthentication is [var first, ..])
            {
                first.Value[0] ^= 1;
                Check(grant, expected);
                if (first.Value[0] == expected.Preauthentication[0].Value[0])
                    throw new InvalidOperationException("Editing AS reply metadata changed the fixture PA-DATA bytes.");
            }
        }

        static void Check(KdcExchangeResult exchange, KdcReplyPart expected)
        {
            if (exchange.ReplyMetadata is not { } metadata || metadata.HasPreauthentication != expected.HasPreauthentication ||
                !PreauthenticationData.EncodeSequence(metadata.Preauthentication).AsSpan()
                    .SequenceEqual(PreauthenticationData.EncodeSequence(expected.Preauthentication)))
                throw new InvalidOperationException($"Encrypted PA-DATA differs from pinned Go for {exchange.Request.Type}.");
        }
    }

    private static void CheckStandaloneJson()
    {
        AssertFixture("empty", new KerberosServiceCacheMetadata().ToJson());

        var east = new DateTimeOffset(2026, 11, 25, 9, 8, 7, TimeSpan.FromMinutes(345));
        var west = new DateTimeOffset(2026, 11, 26, 18, 17, 16, TimeSpan.FromMinutes(-210));
        var entries = new Dictionary<string, KerberosServiceCacheEntry>(StringComparer.Ordinal)
        {
            ["key/😀"] = new("service/a", east.AddTicks(1_234_567), east.AddMinutes(1), east.AddHours(1), east.AddDays(1)),
            ["key/\ue000"] = new("service/É<&>😀\u2028\u2029", west.AddMilliseconds(120), default,
                new DateTimeOffset(2026, 11, 27, 1, 0, 0, west.Offset)),
            ["key/early"] = new("service/z\"\\u003c\n", new DateTimeOffset(east.DateTime, TimeSpan.Zero),
                default, default)
        };
        var metadata = new KerberosServiceCacheMetadata(entries);
        entries.Clear();
        AssertFixture("populated", metadata.ToJson());
        if (metadata.RemoveEntry("service/É<&>😀\u2028\u2029") || !metadata.RemoveEntry("key/\ue000"))
            throw new InvalidOperationException("Service cache removal did not use the lookup key.");
        AssertFixture("removed", metadata.ToJson());
        metadata.RemoveEntry("key/early");
        metadata.RemoveEntry("key/😀");
        AssertFixture("empty", metadata.ToJson());
    }

    private static void CheckFileImport()
    {
        byte[] fileBytes = Convert.FromHexString(File.ReadAllText(Reference("ccache.hex")).Trim());
        var cache = CredentialCache.Decode(fileBytes);
        const string service = "HTTP/host.test.gokrb5";
        var clock = new ManualClock(cache.GetEntry(PrincipalName.Parse(service).Name)!.StartTime.AddMinutes(1));
        using var client = KerberosClient.FromCredentialCache(cache, new(), new() { AutoRenewTickets = false, TimeProvider = clock });
        AssertFixture("file", client.GetServiceCacheMetadata().ToJson());
        if (!client.TryGetCachedTicket(service, out _))
            throw new InvalidOperationException("The imported service ticket was unavailable in its validity interval.");

        client.RemoveCachedTicket(service);
        client.RemoveCachedTicket($"krbtgt/{client.Realm}");
        AssertFixture("empty", client.GetServiceCacheMetadata().ToJson());
        if (client.TryGetCachedTicket(service, out _) || client.GetSessionTimes(client.Realm) is null)
            throw new InvalidOperationException("Removing imported service cache entries changed the wrong cache.");
    }

    private static async Task CheckClientLifecycleAsync()
    {
        var clock = new ManualClock(new(2026, 11, 25, 9, 8, 7, TimeSpan.Zero));
        var transport = new FixtureKdc(clock);
        await using var client = KerberosClient.WithPassword(Username, Realm, Password, new(),
            new() { AutoRenewTickets = false, TimeProvider = clock, Transport = transport });
        AssertFixture("empty", client.GetServiceCacheMetadata().ToJson());
        await client.LoginAsync();
        AssertFixture("empty", client.GetServiceCacheMetadata().ToJson());

        KerberosServiceTicket ticket = await client.GetServiceTicketAsync(Service);
        if (ticket.HasStartTime || ticket.StartTime != ticket.AuthTime)
            throw new InvalidOperationException("Ticket metadata did not preserve the omitted KDC start time.");
        var beforeAuth = new ManualClock(ticket.AuthTime.AddTicks(-1));
        ticket.ValidateLifetime(TimeSpan.Zero, beforeAuth);
        var withStart = ticket with { StartTime = ticket.AuthTime };
        if (!withStart.HasStartTime)
            throw new InvalidOperationException("An assigned start time must be present in the copied ticket.");
        KerberosServiceCacheMetadata snapshot = client.GetServiceCacheMetadata();
        string originalJson = AssertTicketMetadata(ticket, snapshot, startTime: default);
        if (snapshot.RemoveEntry(QualifiedService) || !snapshot.RemoveEntry(Service) || transport.ServiceRequests != 1)
            throw new InvalidOperationException("The service cache snapshot did not use the issued service name.");
        AssertFixture("empty", snapshot.ToJson());
        if (!client.TryGetCachedTicket(Service, out _) || client.TryGetCachedTicket(QualifiedService, out _) ||
            client.GetServiceCacheMetadata().ToJson() != originalJson)
            throw new InvalidOperationException("Removing snapshot metadata affected the client cache.");

        await ExpectUnknownServiceAsync(client.GetServiceTicketAsync(QualifiedService), QualifiedService);
        await ExpectUnknownServiceAsync(client.GetServiceTicketForRealmAsync(Service, ForeignRealm), $"krbtgt/{ForeignRealm}");
        KerberosServiceTicket explicitTicket = await client.GetServiceTicketForRealmAsync(Service, Realm);
        if (transport.ServiceRequests != 3 || explicitTicket.EndTime != ticket.EndTime ||
            client.GetServiceCacheMetadata().ToJson() != originalJson)
            throw new InvalidOperationException("A literal or foreign-realm request used or replaced the ordinary cache entry.");

        clock.UtcNow = ticket.EndTime;
        if (client.TryGetCachedTicket(Service, out _) || client.GetServiceCacheMetadata().ToJson() != originalJson ||
            transport.ServiceRequests != 3)
            throw new InvalidOperationException("Reading expired ticket metadata changed service ticket validity or triggered renewal.");
        KerberosServiceTicket renewed = await client.GetCachedTicketAsync(Service)
            ?? throw new InvalidOperationException("The cached service ticket was not renewed.");
        AssertTicketMetadata(renewed, client.GetServiceCacheMetadata(), renewed.StartTime);
        if (!renewed.HasStartTime || renewed.EndTime <= ticket.EndTime || transport.ServiceRequests != 4)
            throw new InvalidOperationException("Service ticket renewal did not advance the cached expiration.");

        client.RemoveCachedTicket(Service);
        AssertFixture("empty", client.GetServiceCacheMetadata().ToJson());
        if (client.TryGetCachedTicket(Service, out _))
            throw new InvalidOperationException("The removed service ticket remains available.");

        KerberosServiceTicket canonical = await client.GetServiceTicketAsync(CanonicalAlias);
        AssertTicketMetadata(canonical, client.GetServiceCacheMetadata(), default);
        if (canonical.Ticket.Service.ToString() != Service || client.TryGetCachedTicket(CanonicalAlias, out _) ||
            !client.TryGetCachedTicket(Service, out _))
            throw new InvalidOperationException("A canonicalized ticket was not cached under the KDC's service name.");
    }

    private static async Task CheckPinnedEntriesAsync()
    {
        var clock = new ManualClock(DateTimeOffset.UnixEpoch.AddSeconds(19.5));
        var transport = new FixtureKdc(clock, usePinnedEntries: true);
        await using var client = KerberosClient.WithPassword(Username, Realm, Password, new(),
            new() { AutoRenewTickets = false, TimeProvider = clock, Transport = transport });
        await AcquireAsync(0, 3);
        AssertFixture("pinned", client.GetServiceCacheMetadata().ToJson());
        ClientInteropTests.Passed("TestCache_JSON", "exact upstream three-entry JSON");

        await AcquireAsync(3, 7);
        await VerifyEntriesAsync(evensRemoved: false);
        await RemoveAsync(Enumerable.Range(0, 10).Where(i => i % 2 == 0));
        await VerifyEntriesAsync(evensRemoved: true);
        await RemoveAsync(Enumerable.Range(0, 10).Where(i => i % 2 != 0));
        if (Enumerable.Range(0, 10).Any(i => client.TryGetCachedTicket(PinnedService(i), out _)) ||
            client.TryGetCachedTicket(PinnedService(11), out _) || transport.ServiceRequests != 10)
            throw new InvalidOperationException("The client cache still contained a ticket after removing all entries.");
        AssertFixture("empty", client.GetServiceCacheMetadata().ToJson());
        ClientInteropTests.Passed("TestCache_addEntry_getEntry_remove_clear", "ten concurrent entries, exact fields, even removal and empty result");

        Task AcquireAsync(int start, int count) => Task.WhenAll(Enumerable.Range(start, count).Select(i => Task.Run(async () =>
        {
            KerberosServiceTicket ticket = await client.GetServiceTicketAsync(PinnedService(i));
            AssertEntry(i, ticket);
        })));

        Task VerifyEntriesAsync(bool evensRemoved) => Task.WhenAll(Enumerable.Range(0, 10).Select(i => Task.Run(() =>
        {
            bool found = client.TryGetCachedTicket(PinnedService(i), out var ticket);
            if (found != (!evensRemoved || i % 2 != 0))
                throw new InvalidOperationException($"Unexpected cache membership for {PinnedService(i)}.");
            if (ticket is not null)
                AssertEntry(i, ticket);
        })));

        Task RemoveAsync(IEnumerable<int> entries)
            => Task.WhenAll(entries.Select(i => Task.Run(() => client.RemoveCachedTicket(PinnedService(i)))));

        static void AssertEntry(int i, KerberosServiceTicket ticket)
        {
            DateTimeOffset auth = DateTimeOffset.UnixEpoch.AddSeconds(i);
            if (ticket.Ticket.Service.ToString() != PinnedService(i) ||
                !ticket.Ticket.Service.Components.SequenceEqual([i.ToString(System.Globalization.CultureInfo.InvariantCulture), "test.cache"]) ||
                ticket.AuthTime != auth || ticket.StartTime != auth.AddSeconds(10) || ticket.EndTime != auth.AddSeconds(20) ||
                ticket.RenewUntil != auth.AddSeconds(30) || (int)ticket.SessionKey.Type != 1 ||
                ticket.SessionKey.Value is not [var value] || value != i)
                throw new InvalidOperationException($"The cached ticket fields differ for {PinnedService(i)}.");
        }
    }

    private static string PinnedService(int index) => FormattableString.Invariant($"{index}/test.cache");

    private static async Task ExpectUnknownServiceAsync(Task<KerberosServiceTicket> lookup, string expectedService)
    {
        try { await lookup; }
        catch (KerberosException error) when (error.Code == KerberosErrorCode.ServicePrincipalUnknown &&
            error.ProtocolError?.Service.ToString() == expectedService)
        {
            return;
        }
        throw new InvalidOperationException($"Expected the KDC to reject {expectedService}.");
    }

    private static string AssertTicketMetadata(KerberosServiceTicket ticket, KerberosServiceCacheMetadata snapshot,
        DateTimeOffset startTime)
    {
        var expected = new KerberosServiceCacheMetadata([KeyValuePair.Create(Service, new KerberosServiceCacheEntry(Service,
            ticket.AuthTime, startTime, ticket.EndTime, ticket.RenewUntil))]);
        string actual = snapshot.ToJson();
        if (actual != expected.ToJson())
            throw new InvalidOperationException("The service cache metadata differs from the cached ticket.");
        return actual;
    }

    private static string Reference(string name) => Path.Combine(AppContext.BaseDirectory, "Reference", name);

    private static void AssertFixture(string name, string actual)
    {
        byte[] expected = File.ReadAllBytes(Reference($"service-cache-json-{name}.json"));
        if (name == "file")
            expected = Encoding.UTF8.GetBytes(CredentialCacheIdentityTests.LocalizeCacheFixtureTimes(Encoding.UTF8.GetString(expected)));
        if (!expected.AsSpan().SequenceEqual(Encoding.UTF8.GetBytes(actual)))
            throw new InvalidOperationException($"Service cache JSON differs from the Go fixture for {name}.");
    }

    private sealed class ManualClock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset UtcNow { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => UtcNow;
    }

    private sealed class FixtureKdc(ManualClock clock, bool usePinnedEntries = false) : IKdcTransport
    {
        private static readonly EncryptionKey TicketGrantingKey = new(EncryptionType.Aes128CtsHmacSha1, new byte[16]);
        private static readonly EncryptionKey ServiceKey = new(EncryptionType.Aes128CtsHmacSha1, Enumerable.Repeat((byte)1, 16).ToArray());

        public int ServiceRequests { get; private set; }
        internal IReadOnlyList<PreauthenticationData>? ReplyPreauthentication { get; init; }

        public ValueTask<byte[]> ExchangeAsync(string realm, ReadOnlyMemory<byte> encoded, CancellationToken cancellationToken)
        {
            KdcRequest request = KdcRequest.Decode(encoded);
            bool initial = request.Type == KdcRequestType.Authentication;
            bool renewal = request.Body.Options.IsSet(KerberosIana.FlagIndex.Renew);
            if (!initial)
                ServiceRequests++;
            if (realm != Realm || (!initial && !usePinnedEntries && (ServiceRequests == 4) != renewal))
                throw new InvalidOperationException("Unexpected request in the service cache lifecycle.");

            PrincipalName principal = request.Body.Client!;
            PrincipalName service = request.Body.Service!;
            DateTimeOffset now = clock.UtcNow;
            if (!initial)
            {
                switch (service.ToString())
                {
                    case QualifiedService:
                    case $"krbtgt/{ForeignRealm}":
                        return ValueTask.FromResult(new KerberosErrorMessage(KerberosErrorCode.ServicePrincipalUnknown,
                            now, 0, realm, service).Encode());
                    case CanonicalAlias:
                        service = new(PrincipalNameType.Principal, Service);
                        break;
                    case Service:
                        break;
                    case var name when usePinnedEntries && name.EndsWith("/test.cache", StringComparison.Ordinal):
                        break;
                    default:
                        throw new InvalidOperationException($"Unexpected service principal {service}.");
                }
            }
            EncryptionKey encryptionKey = initial
                ? KerberosCryptography.StringToKey(TicketGrantingKey.Type, Password, principal.GetSalt(realm))
                : renewal ? ServiceKey : TicketGrantingKey;
            var part = new KdcReplyPart(initial ? TicketGrantingKey : ServiceKey, request.Body.Nonce, default, now.AddSeconds(-1),
                now.AddMinutes(initial ? 60 : 2), realm, service)
            {
                StartTime = renewal ? now.AddSeconds(-1) : null,
                RenewUntil = initial || renewal ? null : now.AddMinutes(15),
                ApplicationTag = initial ? 25 : 26,
                Preauthentication = ReplyPreauthentication
            };
            if (usePinnedEntries && !initial)
            {
                byte index = byte.Parse(service.Components[0], System.Globalization.CultureInfo.InvariantCulture);
                DateTimeOffset auth = DateTimeOffset.UnixEpoch.AddSeconds(index);
                part = part with
                {
                    Key = new((EncryptionType)1, [index]), AuthTime = auth, StartTime = auth.AddSeconds(10),
                    EndTime = auth.AddSeconds(20), RenewUntil = auth.AddSeconds(30)
                };
            }
            var ticket = new Ticket(5, realm, service, new(TicketGrantingKey.Type, 1, [1, 2, 3]));
            var reply = new KdcReply(request.Type, realm, principal, ticket,
                KerberosCryptography.Encrypt(part.Encode(), encryptionKey, initial ? 3u : 8u));
            return ValueTask.FromResult(reply.Encode());
        }
    }
}
