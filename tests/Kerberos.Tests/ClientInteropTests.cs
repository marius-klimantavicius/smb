using System.Net;
using System.Net.Sockets;
using Smb.Kerberos;
using CredentialCache = Smb.Kerberos.CredentialCache;

internal static class ClientInteropTests
{
    private const string Realm = "TEST.GOKRB5";
    private const string Username = "testuser1";
    private const string Password = "passwordvalue";
    private const string Service = "HTTP/host.test.gokrb5";
    private const string Aes256 = "aes256-cts-hmac-sha1-96";

    internal static async Task RunAsync(string fixtureDirectory)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        var token = deadline.Token;
        var keytab = FixtureKeytab("testuser1");
        var preauthKeytab = FixtureKeytab("testuser2");
        var normal = Setting("DEFAULT_TCP");
        var normalUdp = Setting("DEFAULT_UDP");
        var older = Setting("OLDER_UDP");
        var latest = Setting("LATEST_UDP");
        var serviceUri = new Uri(new Uri(Setting("HTTP")), "/modgssapi/index.html");
        using var http = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false, UseProxy = false });

        foreach (var (label, endpoint) in new[] { ("default", normalUdp), ("older", older), ("latest", latest) })
        {
            var configuration = Configuration(endpoint);
            await using var keytabClient = KeytabClient(configuration);
            await LoginAsync(keytabClient, token);
            Passed("TestClient_SuccessfulLogin_Keytab", $"{label} UDP");
            await using var passwordClient = KerberosClient.WithPassword(Username, Realm, Password, configuration);
            await LoginAsync(passwordClient, token);
            Passed("TestClient_SuccessfulLogin_Password", $"{label} UDP");
        }

        await using (var client = KeytabClient(Configuration(normal, tcpOnly: true)))
            await LoginAsync(client, token);
        Passed("TestClient_SuccessfulLogin_TCPOnly", "default TCP");

        var wrongKeytab = FixtureKeytab("wrong-password");
        await using (var wrongClient = KerberosClient.WithKeytab(Username, Realm, wrongKeytab, Configuration(normalUdp)))
        {
            await ExpectAsync(() => wrongClient.LoginAsync(token),
                error => error.Code is KerberosErrorCode.BadIntegrity or KerberosErrorCode.PreauthenticationFailed,
                "The wrong keytab did not fail authentication.");
            if (wrongClient.GetSessionTimes(Realm) is not null)
                throw new InvalidOperationException("A failed login created a session.");
        }
        Passed("TestClient_FailedLogin", "upstream wrong keytab rejected");

        foreach (var tcpOnly in new[] { false, true })
        {
            var endpoint = tcpOnly ? normal : normalUdp;
            var transport = tcpOnly ? "TCP" : "UDP";
            var configuration = Configuration(endpoint, tcpOnly);
            var observer = new RecordingTransport(new KdcTransport(configuration));
            await using var client = KerberosClient.WithKeytab("testuser2", Realm, preauthKeytab, configuration,
                new KerberosClientOptions { Transport = observer });
            await LoginAsync(client, token);
            if (!observer.PreauthenticationRequired || !observer.EncryptedTimestampSent)
                throw new InvalidOperationException("The preauthentication account did not complete the encrypted timestamp retry.");
            Passed(tcpOnly ? "TestClient_SuccessfulLogin_UserRequiringPreAuth_TCPOnly" :
                "TestClient_SuccessfulLogin_UserRequiringPreAuth", $"default {transport}");

            await VerifyKdcFailureAsync(endpoint, keytab, tcpOnly, token);
        }

        foreach (var canonicalize in new[] { false, true })
        {
            var configuration = Configuration(normalUdp);
            configuration = configuration with { Defaults = configuration.Defaults with { Canonicalize = canonicalize } };
            await using var client = KeytabClient(configuration);
            await LoginAsync(client, token);
            await AssertServiceAndCacheAsync(client, token);
            Passed(canonicalize ? "TestClient_GetServiceTicket_CanonicalizeTrue" : "TestClient_GetServiceTicket",
                "SPN, AES-256, repeated cipher and key bytes");
        }

        await using (var client = KeytabClient(Configuration(normalUdp)))
        {
            await LoginAsync(client, token);
            await ExpectAsync(() => client.GetServiceTicketAsync("host.test.gokrb5", token),
                error => error.Code == KerberosErrorCode.ServicePrincipalUnknown &&
                    error.Message.Contains("KDC_ERR_S_PRINCIPAL_UNKNOWN", StringComparison.Ordinal),
                "The unknown SPN did not return the pinned KDC error.");
        }
        Passed("TestClient_GetServiceTicket_InvalidSPN", "host.test.gokrb5, KDC_ERR_S_PRINCIPAL_UNKNOWN");

        await using (var client = KeytabClient(Configuration(older)))
        {
            await LoginAsync(client, token);
            AssertService(await client.GetServiceTicketAsync(Service, token));
        }
        Passed("TestClient_GetServiceTicket_OlderKDC", "older UDP, SPN and AES-256");

        await using (var client = KeytabClient(Configuration(normalUdp)))
        {
            await Task.WhenAll(Enumerable.Range(0, 5).Select(_ => LoginAsync(client, token)));
            await Task.WhenAll(Enumerable.Range(0, 5).Select(_ => CheckHttpAsync(client, checkChallenge: true)));
        }
        Passed("TestMultiThreadedClientUse", "five shared-client logins and five Apache HTTP 401/200 pairs");

        await VerifyCacheHttpAsync(fixtureDirectory, Configuration(normalUdp), CheckHttpAsync, token);
        await VerifyPasswordChangeAsync(KeytabClient, Setting("PASSWORD_TCP"), Setting("PASSWORD_KDC_TCP"), token);
        await ClientLifecycleTests.CrossRealmAsync(normal, Setting("RESOURCE_TCP"),
            Path.Combine(fixtureDirectory, "testuser1.keytab"), Path.Combine(fixtureDirectory, "resource.keytab"));
        Passed("TestClient_GetServiceTicket_Trusted_Resource_Domain", "RESDOM.GOKRB5 SPN, AES-256 and keytab acceptance");

        await VerifyDnsLoginAsync(normalUdp, keytab, token);
        await KdcProfileTests.RunAsync(Setting("LATEST_TCP"), Realm, Username, Password,
            Path.Combine(fixtureDirectory, "testuser1.keytab"), Path.Combine(fixtureDirectory, "service.keytab"), Service);
        Passed("TestClient_ASExchange_TGSExchange_EncTypes_Keytab", "latest: six profiles");
        Passed("TestClient_ASExchange_TGSExchange_EncTypes_Password", "latest: six profiles");

        await ClientLifecycleTests.SharedSessionAndDisposalAsync(normal, keytab, token);
        await ClientLifecycleTests.ShortTicketAsync(Setting("SHORT_TCP"),
            Path.Combine(fixtureDirectory, "testuser2.keytab"), Path.Combine(fixtureDirectory, "service.keytab"));

        KerberosClient KeytabClient(KerberosConfiguration config) => KerberosClient.WithKeytab(Username, Realm, keytab, config);
        Keytab FixtureKeytab(string name) => Keytab.Load(Path.Combine(fixtureDirectory, name + ".keytab"));

        async Task CheckHttpAsync(KerberosClient client, bool checkChallenge)
        {
            if (checkChallenge)
            {
                using var initial = await http.GetAsync(serviceUri, token);
                if (initial.StatusCode != HttpStatusCode.Unauthorized)
                    throw new InvalidOperationException($"Apache returned {initial.StatusCode} without a Negotiate header.");
            }

            using var request = new HttpRequestMessage(HttpMethod.Get, serviceUri);
            await KerberosHttp.SetAuthorizationAsync(request, client, Service, token);
            using var response = await http.SendAsync(request, token);
            if (response.StatusCode != HttpStatusCode.OK)
                throw new InvalidOperationException($"Apache returned {response.StatusCode} for an authenticated request.");
        }
    }

    internal static string Setting(string name)
        => Environment.GetEnvironmentVariable("KERBEROS_TEST_CLIENT_" + name)
            ?? throw new InvalidOperationException($"Missing client integration setting {name}.");

    internal static void Passed(string name, string detail) => Console.WriteLine($"PASS {name} [{detail}]");

    internal static async Task VerifySystemDnsLoginAsync(string keytabPath)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var configuration = Configuration(null);
        configuration = configuration with
        {
            Defaults = configuration.Defaults with { DnsLookupKdc = true, NoAddresses = false },
        };
        await using var client = KerberosClient.WithKeytab(Username, Realm, Keytab.Load(keytabPath), configuration);
        await LoginAsync(client, deadline.Token);
        Passed("TestClient_Login_DNSKDCs", "system resolver, no configured KDCs or explicit DNS resolvers, valid MIT realm session");
    }

    private static KerberosConfiguration Configuration(string? endpoint, bool tcpOnly = false) =>
        new KerberosConfiguration
    {
        Defaults = new KerberosLibraryDefaults
        {
            DefaultRealm = Realm, DnsLookupKdc = false, Forwardable = true, NoAddresses = true,
            TicketLifetime = TimeSpan.FromDays(1),
            UdpPreferenceLimit = tcpOnly ? 1 : new KerberosLibraryDefaults().UdpPreferenceLimit,
            DefaultInitialTicketEncryptionTypes = [Aes256], DefaultServiceTicketEncryptionTypes = [Aes256],
        },
        Realms = endpoint is null ? null : [new KerberosRealmConfiguration(Realm) { Kdcs = [endpoint] }],
    };

    private static async Task LoginAsync(KerberosClient client, CancellationToken token)
    {
        await client.LoginAsync(token);
        if (client.GetSessionTimes(Realm) is not { Realm: Realm } session || session.EndTime <= DateTimeOffset.UtcNow)
            throw new InvalidOperationException("Login did not establish a valid realm session.");
    }

    private static void AssertService(KerberosServiceTicket ticket)
    {
        if (ticket.Ticket.Service.ToString() != Service || ticket.Ticket.Realm != Realm ||
            ticket.SessionKey.Type != EncryptionType.Aes256CtsHmacSha1)
            throw new InvalidOperationException("The issued SPN, realm or session enctype differs from the fixture.");
    }

    private static async Task AssertServiceAndCacheAsync(KerberosClient client, CancellationToken token)
    {
        var first = await client.GetServiceTicketAsync(Service, token);
        AssertService(first);
        var second = await client.GetServiceTicketAsync(Service, token);
        if (!first.Ticket.EncryptedPart.Cipher.AsSpan().SequenceEqual(second.Ticket.EncryptedPart.Cipher) ||
            !first.SessionKey.Value.AsSpan().SequenceEqual(second.SessionKey.Value))
            throw new InvalidOperationException("A repeated service lookup returned different cipher or session key bytes.");
    }

    private static async Task VerifyCacheHttpAsync(string directory, KerberosConfiguration configuration,
        Func<KerberosClient, bool, Task> checkHttp, CancellationToken token)
    {
        var tgtOnly = CredentialCache.Load(Path.Combine(directory, "tgt.ccache"));
        await using (var client = KerberosClient.FromCredentialCache(tgtOnly, configuration))
        {
            if (client.TryGetCachedTicket(Service, out _))
                throw new InvalidOperationException("The TGT-only FILE cache already contained the HTTP service ticket.");
            await AssertServiceAndCacheAsync(client, token);
            await checkHttp(client, false);
        }
        Passed("TestGetServiceTicketFromCCacheTGT", "private MIT kinit cache, repeated ticket and Apache HTTP 200");

        var cache = CredentialCache.Load(Path.Combine(directory, "service.ccache"));
        var offline = new KerberosConfiguration { Defaults = configuration.Defaults };
        await using (var client = KerberosClient.FromCredentialCache(cache, offline,
            new KerberosClientOptions { AutoRenewTickets = false, Transport = new NoKdcTransport() }))
        {
            if (!client.TryGetCachedTicket(Service, out var ticket))
                throw new InvalidOperationException("The offline MIT FILE cache did not contain the HTTP service ticket.");
            AssertService(ticket!);
            await checkHttp(client, false);
        }
        Passed("TestGetServiceTicketFromCCacheWithoutKDC", "private MIT kvno cache, zero KDC exchanges, Apache HTTP 200");
    }

    private static async Task VerifyPasswordChangeAsync(Func<KerberosConfiguration, KerberosClient> keytabClient,
        string passwordEndpoint, string endpoint, CancellationToken token)
    {
        const string changed = "temporary-fixture-password";
        var configuration = Configuration(endpoint, tcpOnly: true) with
        {
            Realms = [new KerberosRealmConfiguration(Realm) { Kdcs = [endpoint], PasswordServers = [passwordEndpoint] }],
        };
        await using var client = keytabClient(configuration);
        if ((await client.ChangePasswordAsync(changed, token)).Status != PasswordChangeStatus.Success)
            throw new InvalidOperationException("Keytab-initiated password change failed.");
        await using var updated = KerberosClient.WithPassword(Username, Realm, changed, configuration);
        if ((await updated.ChangePasswordAsync(Password, token)).Status != PasswordChangeStatus.Success)
            throw new InvalidOperationException("Password-authenticated restoration failed.");
        await using var restored = KerberosClient.WithPassword(Username, Realm, Password, configuration);
        await LoginAsync(restored, token);
        Passed("TestClient_ChangePasswd", "keytab change, password restoration and login");
    }

    private static async Task VerifyKdcFailureAsync(string endpoint, Keytab keytab, bool tcpOnly, CancellationToken token)
    {
        // An open listening socket without a response exercises a timeout instead of connection refusal.
        using var tcp = new TcpListener(IPAddress.Loopback, 0);
        tcp.Start();
        var sink = (IPEndPoint)tcp.LocalEndpoint;
        using var udp = new UdpClient(sink);
        var timeout = TimeSpan.FromMilliseconds(200);
        var configuration = Configuration(sink.ToString(), tcpOnly);
        await using (var client = KerberosClient.WithKeytab(Username, Realm, keytab, configuration,
            new KerberosClientOptions { Transport = new KdcTransport(configuration) { Timeout = timeout } }))
        {
            await ExpectAsync(() => client.LoginAsync(token),
                error => error.Code == KerberosErrorCode.Generic && error.InnerException is OperationCanceledException,
                "Login did not fail with the KDC endpoint timeout.");
            var receivedTcp = tcp.Pending();
            var receivedUdp = udp.Available > 0;
            if (!receivedTcp || receivedUdp != !tcpOnly)
                throw new InvalidOperationException($"Unexpected KDC attempts for tcpOnly={tcpOnly}: TCP={receivedTcp}, UDP={receivedUdp}.");
        }
        var transport = tcpOnly ? "TCP" : "UDP with TCP fallback";
        Passed("TestClient_NetworkTimeout", transport);

        var configuredRetry = configuration with
        {
            Realms = [new KerberosRealmConfiguration(Realm) { Kdcs = [sink.ToString(), sink.ToString(), endpoint] }],
        };
        await using (var client = KerberosClient.WithKeytab(Username, Realm, keytab, configuredRetry,
            new KerberosClientOptions { Transport = new KdcTransport(configuredRetry) { Timeout = timeout } }))
        {
            await LoginAsync(client, token);
            await LoginAsync(client, token);
        }

        var first = new KerberosEndpoint(sink.Address.ToString(), sink.Port);
        var second = KerberosEndpoint.Parse(endpoint, 88);
        await DnsDiscoveryTests.WithKdcRecordsAsync(Realm, tcpOnly, [first, second], async resolver =>
        {
            // Drain previous probes before observing a guaranteed distinct failover attempt.
            while (tcp.Pending())
            {
                using var accepted = await tcp.AcceptTcpClientAsync(token);
            }
            while (udp.Available > 0)
                _ = await udp.ReceiveAsync(token);

            var retry = configuration with
            {
                Defaults = configuration.Defaults with { DnsLookupKdc = true },
                Realms = [],
                DnsResolvers = [resolver],
            };
            await using var client = KerberosClient.WithKeytab(Username, Realm, keytab, retry,
                new KerberosClientOptions { Transport = new KdcTransport(retry) { Timeout = timeout } });
            await LoginAsync(client, token);
            if (tcpOnly ? !tcp.Pending() : udp.Available == 0)
                throw new InvalidOperationException("Login did not try the first, unresponsive KDC.");
        }, token);
        Passed("TestClient_NetworkTryNextKDC", $"{(tcpOnly ? "TCP" : "UDP")} two configured logins and forced SRV failover");
    }

    private static async Task VerifyDnsLoginAsync(string endpoint, Keytab keytab, CancellationToken token)
    {
        await DnsDiscoveryTests.WithKdcRecordsAsync(Realm, tcp: false, [KerberosEndpoint.Parse(endpoint, 88)], async resolver =>
        {
            var configuration = Configuration(null) with { DnsResolvers = [resolver] };
            configuration = configuration with { Defaults = configuration.Defaults with { DnsLookupKdc = true } };
            await using var client = KerberosClient.WithKeytab(Username, Realm, keytab, configuration);
            await LoginAsync(client, token);
        }, token);
        Passed("DNS login control", "explicit UDP SRV resolver, no configured KDCs");
    }

    private static async Task ExpectAsync(Func<Task> operation, Func<KerberosException, bool> expected, string failure)
    {
        try { await operation(); }
        catch (KerberosException error) when (expected(error)) { return; }
        throw new InvalidOperationException(failure);
    }

    private sealed class RecordingTransport : IKdcTransport
    {
        private readonly KdcTransport _transport;

        public bool PreauthenticationRequired { get; private set; }
        public bool EncryptedTimestampSent { get; private set; }

        public RecordingTransport(KdcTransport transport)
        {
            _transport = transport;
        }

        public async ValueTask<byte[]> ExchangeAsync(string realm, ReadOnlyMemory<byte> request, CancellationToken cancellationToken)
        {
            var message = KdcRequest.Decode(request);
            EncryptedTimestampSent |= message.Preauthentication.Any(data => data.Type == KerberosIana.PreauthenticationType.PA_ENC_TIMESTAMP);
            try { return await _transport.ExchangeAsync(realm, request, cancellationToken); }
            catch (KerberosException error) when (error.Code == KerberosErrorCode.PreauthenticationRequired)
            {
                PreauthenticationRequired = true;
                throw;
            }
        }
    }

    private sealed class NoKdcTransport : IKdcTransport
    {
        public ValueTask<byte[]> ExchangeAsync(string realm, ReadOnlyMemory<byte> request, CancellationToken cancellationToken)
            => throw new InvalidOperationException("The preloaded service-ticket cache attempted a KDC exchange.");
    }
}
