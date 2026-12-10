using System.Text;
using Smb.Kerberos;

public static class ServiceCacheMetadataTests
{
    private const string Realm = "TEST.GOKRB5";
    private const string ForeignRealm = "OTHER.FIXTURE";
    private const string Service = "HTTP/host.test.gokrb5";
    private const string QualifiedService = $"{Service}@{Realm}";
    private const string CanonicalAlias = "HTTP/alias.test.gokrb5";
    private const string Username = "fixture-user";
    private const string Password = "synthetic-cache-password";

    [Fact]
    public static async Task ReportsTgtRenewalAndFailureAsync()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var clock = new ClientLifecycleTests.ManualClock(new DateTimeOffset(2026, 11, 25, 9, 8, 7, TimeSpan.Zero));
        var transport = new FixtureKdc(clock) { RenewableTgt = true };
        var messages = new List<string>();
        var renewed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var failed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var client = KerberosClient.WithPassword(Username, Realm, Password, new KerberosConfiguration(), new KerberosClientOptions
        {
            TimeProvider = clock,
            Transport = transport,
            Logger = message =>
            {
                messages.Add(message);
                if (message.StartsWith("TGT session renewed", StringComparison.Ordinal))
                    renewed.TrySetResult();
                if (message.StartsWith("error refreshing session", StringComparison.Ordinal))
                    failed.TrySetResult();
            },
        });
        await client.LoginAsync(deadline.Token);
        clock.FireScheduledTimer();
        await renewed.Task.WaitAsync(deadline.Token);
        transport.RejectRenewal = true;
        clock.FireScheduledTimer();
        await failed.Task.WaitAsync(deadline.Token);
        await client.DisposeAsync();

        if (messages is not
            [
                $"TGT session added for {Realm} (EndTime: 2026-11-25 10:08:07 +0000 UTC)\n",
                $"refreshing TGT session for {Realm}\n",
                $"TGT session renewed for {Realm} (EndTime: 2026-11-25 10:58:07 +0000 UTC)\n",
                $"refreshing TGT session for {Realm}\n",
                var error,
                "client destroyed\n",
            ] || !error.StartsWith("error refreshing session: ", StringComparison.Ordinal) || !error.EndsWith('\n'))
        {
            throw new InvalidOperationException($"Unexpected TGT refresh log lines.\n{string.Concat(messages)}");
        }
    }

    [Fact]
    public static async Task PersistsAndReusesFileTicketsAsync()
    {
        var directory = Directory.CreateTempSubdirectory("kerberos-file-cache-");
        try
        {
            var path = Path.Combine(directory.FullName, "tickets");
            var clock = new ManualClock(DateTimeOffset.UtcNow);
            var options = new KerberosClientOptions
            {
                CredentialCachePath = "FILE:" + path,
                AutoRenewTickets = false,
                TimeProvider = clock,
                Transport = new FixtureKdc(clock) { RenewableTgt = true },
            };

            using var writer = KerberosClient.WithPassword(Username, Realm, Password, new KerberosConfiguration(), options);
            Assert.False(File.Exists(path));
            await writer.LoginAsync();

            var tgt = (await writer.GetTicketGrantingTicketAsync()).Encode();
            Assert.Equal(tgt, Assert.Single(CredentialCache.Load(path).Entries).Ticket);
            if (!OperatingSystem.IsWindows())
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));

            using var second = KerberosClient.WithPassword(Username, Realm, Password, new KerberosConfiguration(), options);
            var acquired = await writer.GetServiceTicketAsync(Service);
            Assert.Equal(2, CredentialCache.Load(path).Entries.Count);

            var offline = options with { CredentialCachePath = path, Transport = null };
            using var reader = KerberosClient.WithPassword(Username, Realm, "", new KerberosConfiguration(), offline);
            await reader.AffirmLoginAsync();

            var reused = await reader.GetServiceTicketAsync(Service);
            Assert.Equal(acquired.Ticket.Encode(), reused.Ticket.Encode());
            Assert.Equal(acquired.SessionKey.Value, reused.SessionKey.Value);
            Assert.Equal(tgt, (await reader.GetTicketGrantingTicketAsync()).Encode());

            var before = File.ReadAllBytes(path);
            Assert.Throws<KerberosException>(() => KerberosClient.WithPassword("another-user", Realm, Password, new KerberosConfiguration(), options));
            Assert.Equal(before, File.ReadAllBytes(path));

            // This client opened before the service ticket was added. Its TGT update must preserve that ticket.
            await second.LoginAsync();
            Assert.Equal(2, CredentialCache.Load(path).Entries.Count);
            second.RemoveCachedTicket(Service);
            Assert.Equal(tgt, Assert.Single(CredentialCache.Load(path).Entries).Ticket);
            await second.GetServiceTicketAsync(Service);

            var validCache = File.ReadAllBytes(path);
            File.WriteAllBytes(path, [5, 4]);
            Assert.Throws<FormatException>(() => reader.ClearCachedTickets());
            Assert.True(reader.TryGetCachedTicket(Service, out _));
            File.WriteAllBytes(path, validCache);
            reader.ClearCachedTickets();

            var original = Assert.Single(CredentialCache.Load(path).Entries);
            Assert.Equal(tgt, original.Ticket);
            clock.UtcNow = original.EndTime.AddMinutes(-1);
            await writer.GetTicketGrantingTicketAsync();

            var renewed = Assert.Single(CredentialCache.Load(path).Entries);
            Assert.True(renewed.EndTime > original.EndTime);
            Assert.Equal(writer.GetSessionTimes(Realm)!.EndTime.ToUnixTimeSeconds(), renewed.EndTime.ToUnixTimeSeconds());
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public static async Task PreservesExchangePreauthenticationAsync()
    {
        foreach (var line in File.ReadLines(Reference("kdc-preauthentication.txt")))
        {
            var fields = line.Split(' ', 3);
            if (fields[0] != "encrypted-reply-part")
                continue;

            var expected = KdcReplyPart.Decode(Convert.FromHexString(fields[2]));
            var clock = new ManualClock(expected.AuthTime);
            var transport = new FixtureKdc(clock) { ReplyPreauthentication = expected.HasPreauthentication ? expected.Preauthentication : null };
            await using var client = KerberosClient.WithPassword(Username, Realm, Password, new KerberosConfiguration(),
                new KerberosClientOptions { AutoRenewTickets = false, DisablePaFxFast = true, TimeProvider = clock, Transport = transport });
            var authentication = await client.AsExchangeAsync(client.CreateAsRequest());
            var request = client.CreateTgsRequest(new PrincipalName(PrincipalNameType.Principal, Service), Realm);
            var grant = await client.TgsExchangeAsync(request);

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
                !PreauthenticationData.EncodeSequence(metadata.Preauthentication).AsSpan().SequenceEqual(PreauthenticationData.EncodeSequence(expected.Preauthentication)))
            {
                throw new InvalidOperationException($"Encrypted PA-DATA differs from pinned Go for {exchange.Request.Type}.");
            }
        }
    }

    [Fact]
    public static void MatchesStandaloneServiceCacheJson()
    {
        AssertFixture("empty", new KerberosServiceCacheMetadata().ToJson());

        var east = new DateTimeOffset(2026, 11, 25, 9, 8, 7, TimeSpan.FromMinutes(345));
        var west = new DateTimeOffset(2026, 11, 26, 18, 17, 16, TimeSpan.FromMinutes(-210));
        var entries = new Dictionary<string, KerberosServiceCacheEntry>(StringComparer.Ordinal)
        {
            ["key/😀"] = new KerberosServiceCacheEntry("service/a", east.AddTicks(1_234_567), east.AddMinutes(1), east.AddHours(1), east.AddDays(1)),
            ["key/\ue000"] = new KerberosServiceCacheEntry("service/É<&>😀\u2028\u2029", west.AddMilliseconds(120), default, new DateTimeOffset(2026, 11, 27, 1, 0, 0, west.Offset)),
            ["key/early"] = new KerberosServiceCacheEntry("service/z\"\\u003c\n", new DateTimeOffset(east.DateTime, TimeSpan.Zero), default, default),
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

    [Fact]
    public static void ImportsFileServiceCache()
    {
        var fileBytes = Convert.FromHexString(File.ReadAllText(Reference("ccache.hex")).Trim());
        var cache = CredentialCache.Decode(fileBytes);
        const string service = "HTTP/host.test.gokrb5";

        var clock = new ManualClock(cache.GetEntry(PrincipalName.Parse(service).Name)!.StartTime.AddMinutes(1));
        var messages = new List<string>();
        using var client = KerberosClient.FromCredentialCache(cache, new KerberosConfiguration(), new KerberosClientOptions { AutoRenewTickets = false, TimeProvider = clock, Logger = messages.Add });
        AssertFixture("file", client.GetServiceCacheMetadata().ToJson());
        if (messages.Count != 0)
            throw new InvalidOperationException("Importing a FILE cache generated client log lines.");
        if (!client.TryGetCachedTicket(service, out _))
            throw new InvalidOperationException("The imported service ticket was unavailable in its validity interval.");
        if (!messages.SequenceEqual([$"ticket received from cache for {service}\n"]))
            throw new InvalidOperationException("The imported service ticket did not log a normal cache hit.");

        client.RemoveCachedTicket(service);
        client.RemoveCachedTicket($"krbtgt/{client.Realm}");
        AssertFixture("empty", client.GetServiceCacheMetadata().ToJson());
        if (client.TryGetCachedTicket(service, out _) || client.GetSessionTimes(client.Realm) is null)
            throw new InvalidOperationException("Removing imported service cache entries changed the wrong cache.");
    }

    [Fact]
    public static Task UpdatesServiceCacheDuringClientLifecycleAsync() => Task.Run(CheckClientLifecycleAsync).WaitAsync(TimeSpan.FromSeconds(10));

    [Fact]
    public static async Task MatchesPinnedServiceCacheEntriesAsync()
    {
        var clock = new ManualClock(DateTimeOffset.UnixEpoch.AddSeconds(19.5));
        var transport = new FixtureKdc(clock, usePinnedEntries: true);
        await using var client = KerberosClient.WithPassword(Username, Realm, Password, new KerberosConfiguration(), new KerberosClientOptions { AutoRenewTickets = false, TimeProvider = clock, Transport = transport });
        await AcquireAsync(0, 3);
        AssertFixture("pinned", client.GetServiceCacheMetadata().ToJson());
        ClientInteropTests.Passed("TestCache_JSON", "exact upstream three-entry JSON");

        await AcquireAsync(3, 7);
        await VerifyEntriesAsync(evensRemoved: false);
        await RemoveAsync(Enumerable.Range(0, 10).Where(i => i % 2 == 0));
        await VerifyEntriesAsync(evensRemoved: true);
        await RemoveAsync(Enumerable.Range(0, 10).Where(i => i % 2 != 0));
        if (Enumerable.Range(0, 10).Any(i => client.TryGetCachedTicket(PinnedService(i), out _)) || client.TryGetCachedTicket(PinnedService(11), out _) || transport.ServiceRequests != 10)
            throw new InvalidOperationException("The client cache still contained a ticket after removing all entries.");

        AssertFixture("empty", client.GetServiceCacheMetadata().ToJson());
        ClientInteropTests.Passed("TestCache_addEntry_getEntry_remove_clear", "ten concurrent entries, exact fields, even removal and empty result");

        Task AcquireAsync(int start, int count) => Task.WhenAll(Enumerable.Range(start, count).Select(i => Task.Run(async () =>
        {
            var ticket = await client.GetServiceTicketAsync(PinnedService(i));
            AssertEntry(i, ticket);
        })));

        Task VerifyEntriesAsync(bool evensRemoved) => Task.WhenAll(Enumerable.Range(0, 10).Select(i => Task.Run(() =>
        {
            var found = client.TryGetCachedTicket(PinnedService(i), out var ticket);
            if (found != (!evensRemoved || i % 2 != 0))
                throw new InvalidOperationException($"Unexpected cache membership for {PinnedService(i)}.");
            if (ticket is not null)
                AssertEntry(i, ticket);
        })));

        Task RemoveAsync(IEnumerable<int> entries) => Task.WhenAll(entries.Select(i => Task.Run(() => client.RemoveCachedTicket(PinnedService(i)))));

        static void AssertEntry(int i, KerberosServiceTicket ticket)
        {
            var auth = DateTimeOffset.UnixEpoch.AddSeconds(i);
            if (ticket.Ticket.Service.ToString() != PinnedService(i) || !ticket.Ticket.Service.Components.SequenceEqual([i.ToString(System.Globalization.CultureInfo.InvariantCulture), "test.cache"]) ||
                ticket.AuthTime != auth || ticket.StartTime != auth.AddSeconds(10) || ticket.EndTime != auth.AddSeconds(20) ||
                ticket.RenewUntil != auth.AddSeconds(30) || (int)ticket.SessionKey.Type != 1 ||
                ticket.SessionKey.Value is not [var value] || value != i)
            {
                throw new InvalidOperationException($"The cached ticket fields differ for {PinnedService(i)}.");
            }
        }
    }

    private static async Task CheckClientLifecycleAsync()
    {
        var clock = new ManualClock(new DateTimeOffset(2026, 11, 25, 9, 8, 7, TimeSpan.Zero));
        var transport = new FixtureKdc(clock);
        var messages = new List<string>();
        var metadataReads = 0;
        var destroyed = false;
        KerberosClient client = null!;
        client = KerberosClient.WithPassword(Username, Realm, Password, new KerberosConfiguration(), new KerberosClientOptions
        {
            AutoRenewTickets = false,
            TimeProvider = clock,
            Transport = transport,
            Logger = message =>
            {
                messages.Add(message);
                if (message == "client destroyed\n")
                {
                    destroyed = !client.TryValidateConfiguration(out _);
                    return;
                }

                if (client.GetSessionTimes(Realm) is not null)
                {
                    _ = client.GetServiceCacheMetadata();
                    metadataReads++;
                }

                if (message.StartsWith("ticket received from cache", StringComparison.Ordinal))
                    throw new InvalidOperationException("Fixture logger failed.");
            },
        });

        await using var ownedClient = client;
        AssertFixture("empty", client.GetServiceCacheMetadata().ToJson());
        await client.LoginAsync();
        await client.AffirmLoginAsync();
        AssertFixture("empty", client.GetServiceCacheMetadata().ToJson());

        var ticket = await client.GetServiceTicketAsync(Service);
        if (ticket.HasStartTime || ticket.StartTime != ticket.AuthTime)
            throw new InvalidOperationException("Ticket metadata did not preserve the omitted KDC start time.");

        var beforeAuth = new ManualClock(ticket.AuthTime.AddTicks(-1));
        ticket.ValidateLifetime(TimeSpan.Zero, beforeAuth);

        var withStart = ticket with { StartTime = ticket.AuthTime };
        if (!withStart.HasStartTime)
            throw new InvalidOperationException("An assigned start time must be present in the copied ticket.");

        var snapshot = client.GetServiceCacheMetadata();
        var originalJson = AssertTicketMetadata(ticket, snapshot, startTime: default);
        if (snapshot.RemoveEntry(QualifiedService) || !snapshot.RemoveEntry(Service) || transport.ServiceRequests != 1)
            throw new InvalidOperationException("The service cache snapshot did not use the issued service name.");

        AssertFixture("empty", snapshot.ToJson());
        if (!client.TryGetCachedTicket(Service, out _) || client.TryGetCachedTicket(QualifiedService, out _) || client.GetServiceCacheMetadata().ToJson() != originalJson)
            throw new InvalidOperationException("Removing snapshot metadata affected the client cache.");
        if (await client.GetCachedTicketAsync(Service) is null)
            throw new InvalidOperationException("The original ticket was unavailable through the asynchronous cache lookup.");

        await ExpectUnknownServiceAsync(client.GetServiceTicketAsync(QualifiedService), QualifiedService);
        await ExpectUnknownServiceAsync(client.GetServiceTicketForRealmAsync(Service, ForeignRealm), $"krbtgt/{ForeignRealm}");

        var explicitTicket = await client.GetServiceTicketForRealmAsync(Service, Realm);
        if (transport.ServiceRequests != 3 || explicitTicket.EndTime != ticket.EndTime || client.GetServiceCacheMetadata().ToJson() != originalJson)
            throw new InvalidOperationException("A literal or foreign-realm request used or replaced the ordinary cache entry.");

        clock.UtcNow = ticket.EndTime;
        if (client.TryGetCachedTicket(Service, out _) || client.GetServiceCacheMetadata().ToJson() != originalJson || transport.ServiceRequests != 3)
            throw new InvalidOperationException("Reading expired ticket metadata changed service ticket validity or triggered renewal.");

        var renewed = await client.GetCachedTicketAsync(Service) ?? throw new InvalidOperationException("The cached service ticket was not renewed.");
        AssertTicketMetadata(renewed, client.GetServiceCacheMetadata(), renewed.StartTime);
        if (!renewed.HasStartTime || renewed.EndTime <= ticket.EndTime || transport.ServiceRequests != 4)
            throw new InvalidOperationException("Service ticket renewal did not advance the cached expiration.");

        client.RemoveCachedTicket(Service);
        AssertFixture("empty", client.GetServiceCacheMetadata().ToJson());
        if (client.TryGetCachedTicket(Service, out _))
            throw new InvalidOperationException("The removed service ticket remains available.");

        var canonical = await client.GetServiceTicketAsync(CanonicalAlias);
        AssertTicketMetadata(canonical, client.GetServiceCacheMetadata(), default);
        if (canonical.Ticket.Service.ToString() != Service || client.TryGetCachedTicket(CanonicalAlias, out _) || !client.TryGetCachedTicket(Service, out _))
            throw new InvalidOperationException("A canonicalized ticket was not cached under the KDC's service name.");

        clock.UtcNow = canonical.EndTime;
        transport.RejectRenewal = true;
        if (await client.GetCachedTicketAsync(Service) is not null)
            throw new InvalidOperationException("The failed renewal returned a cached service ticket.");

        await client.DisposeAsync();
        await client.DisposeAsync();
        string[] expected =
        [
            $"TGT session added for {Realm} (EndTime: 2026-11-25 10:08:07 +0000 UTC)\n",
            $"ticket added to cache for {Service} (EndTime: 2026-11-25 09:10:07 +0000 UTC)\n",
            $"ticket received from cache for {Service}\n",
            $"ticket received from cache for {Service}\n",
            $"ticket received from cache for {Service}\n",
            $"ticket added to cache for {Service} (EndTime: 2026-11-25 09:12:07 +0000 UTC)\n",
            $"ticket renewed for {Service} (EndTime: 2026-11-25 09:12:07 +0000 UTC)\n",
            $"ticket added to cache for {Service} (EndTime: 2026-11-25 09:12:07 +0000 UTC)\n",
            $"ticket received from cache for {Service}\n",
            "client destroyed\n",
        ];
        if (!messages.SequenceEqual(expected) || metadataReads != expected.Length - 1 || !destroyed)
            throw new InvalidOperationException($"Unexpected client lifecycle log lines.\n{string.Concat(messages)}");
    }

    private static string PinnedService(int index) => FormattableString.Invariant($"{index}/test.cache");

    private static async Task ExpectUnknownServiceAsync(Task<KerberosServiceTicket> lookup, string expectedService)
    {
        try
        {
            await lookup;
        }
        catch (KerberosException error) when (error.Code == KerberosErrorCode.ServicePrincipalUnknown && error.ProtocolError?.Service.ToString() == expectedService)
        {
            return;
        }

        throw new InvalidOperationException($"Expected the KDC to reject {expectedService}.");
    }

    private static string AssertTicketMetadata(KerberosServiceTicket ticket, KerberosServiceCacheMetadata snapshot, DateTimeOffset startTime)
    {
        var expected = new KerberosServiceCacheMetadata([KeyValuePair.Create(Service, new KerberosServiceCacheEntry(Service, ticket.AuthTime, startTime, ticket.EndTime, ticket.RenewUntil))]);
        var actual = snapshot.ToJson();
        if (actual != expected.ToJson())
            throw new InvalidOperationException("The service cache metadata differs from the cached ticket.");

        return actual;
    }

    private static string Reference(string name) => Path.Combine(AppContext.BaseDirectory, "Reference", name);

    private static void AssertFixture(string name, string actual)
    {
        var expected = File.ReadAllBytes(Reference($"service-cache-json-{name}.json"));
        if (name == "file")
            expected = Encoding.UTF8.GetBytes(CredentialCacheIdentityTests.LocalizeCacheFixtureTimes(Encoding.UTF8.GetString(expected)));
        if (!expected.AsSpan().SequenceEqual(Encoding.UTF8.GetBytes(actual)))
            throw new InvalidOperationException($"Service cache JSON differs from the Go fixture for {name}.");
    }

    private sealed class ManualClock : TimeProvider
    {
        public DateTimeOffset UtcNow { get; set; }

        public ManualClock(DateTimeOffset now)
        {
            UtcNow = now;
        }
        public override DateTimeOffset GetUtcNow() => UtcNow;
    }

    private sealed class FixtureKdc : IKdcTransport
    {
        private static readonly EncryptionKey TicketGrantingKey = new EncryptionKey(EncryptionType.Aes128CtsHmacSha1, new byte[16]);
        private static readonly EncryptionKey ServiceKey = new EncryptionKey(EncryptionType.Aes128CtsHmacSha1, Enumerable.Repeat((byte)1, 16).ToArray());

        private readonly TimeProvider _clock;
        private readonly bool _usePinnedEntries;

        public int ServiceRequests { get; private set; }
        internal IReadOnlyList<PreauthenticationData>? ReplyPreauthentication { get; init; }
        public bool RejectRenewal { get; set; }
        public bool RenewableTgt { get; init; }

        public FixtureKdc(TimeProvider clock, bool usePinnedEntries = false)
        {
            _clock = clock;
            _usePinnedEntries = usePinnedEntries;
        }

        public ValueTask<byte[]> ExchangeAsync(string realm, ReadOnlyMemory<byte> encoded, CancellationToken cancellationToken)
        {
            var request = KdcRequest.Decode(encoded);
            var initial = request.Type == KdcRequestType.Authentication;
            var renewal = request.Body.Options.IsSet(KerberosIana.FlagIndex.Renew);
            var renewTgt = RenewableTgt && renewal && request.Body.Service!.ToString() == $"krbtgt/{Realm}";
            var now = _clock.GetUtcNow();
            if (!initial)
                ServiceRequests++;
            if (renewal && RejectRenewal)
                return ValueTask.FromResult(new KerberosErrorMessage(KerberosErrorCode.BadIntegrity, now, 0, realm, request.Body.Service!).Encode());
            if (realm != Realm || (!initial && !_usePinnedEntries && !renewTgt && (ServiceRequests == 4) != renewal))
                throw new InvalidOperationException("Unexpected request in the service cache lifecycle.");

            var principal = request.Body.Client!;
            var service = request.Body.Service!;
            if (!initial)
            {
                switch (service.ToString())
                {
                    case QualifiedService:
                    case $"krbtgt/{ForeignRealm}":
                        return ValueTask.FromResult(new KerberosErrorMessage(KerberosErrorCode.ServicePrincipalUnknown, now, 0, realm, service).Encode());

                    case CanonicalAlias:
                        service = new PrincipalName(PrincipalNameType.Principal, Service);
                        break;

                    case Service:
                    case $"krbtgt/{Realm}" when renewTgt:
                        break;
                    case var name when _usePinnedEntries && name.EndsWith("/test.cache", StringComparison.Ordinal):
                        break;
                    default:
                        throw new InvalidOperationException($"Unexpected service principal {service}.");
                }
            }

            var encryptionKey = initial ? KerberosCryptography.StringToKey(TicketGrantingKey.Type, Password, principal.GetSalt(realm)) : renewal && !renewTgt ? ServiceKey : TicketGrantingKey;
            var tgt = initial || renewTgt;
            var part = new KdcReplyPart(tgt ? TicketGrantingKey : ServiceKey, request.Body.Nonce, default, now.AddSeconds(-1), now.AddMinutes(tgt ? 60 : 2), realm, service)
            {
                StartTime = renewal ? now.AddSeconds(-1) : null,
                RenewUntil = tgt && RenewableTgt ? now.AddHours(2) : tgt || renewal ? null : now.AddMinutes(15),
                ApplicationTag = initial ? 25 : 26,
                Preauthentication = ReplyPreauthentication,
            };
            if (_usePinnedEntries && !initial)
            {
                var index = byte.Parse(service.Components[0], System.Globalization.CultureInfo.InvariantCulture);
                var auth = DateTimeOffset.UnixEpoch.AddSeconds(index);
                part = part with { Key = new EncryptionKey((EncryptionType)1, [index]), AuthTime = auth, StartTime = auth.AddSeconds(10), EndTime = auth.AddSeconds(20), RenewUntil = auth.AddSeconds(30) };
            }

            var ticket = new Ticket(5, realm, service, new EncryptedData(TicketGrantingKey.Type, 1, [1, 2, 3]));
            var reply = new KdcReply(request.Type, realm, principal, ticket, KerberosCryptography.Encrypt(part.Encode(), encryptionKey, initial ? 3u : 8u));
            return ValueTask.FromResult(reply.Encode());
        }
    }
}
