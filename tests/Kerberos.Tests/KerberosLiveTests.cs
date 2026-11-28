using System.Net;
using System.Net.Sockets;
using System.Text;
using Smb.Kerberos;
using CredentialCache = Smb.Kerberos.CredentialCache;
using static KerberosTestFixtures;

[Trait("Category", "Integration")]
public static class KerberosLiveTests
{
    private static bool ExpectPac => Environment.GetEnvironmentVariable("KERBEROS_TEST_EXPECT_PAC") == "1";

    [Fact]
    public static void ReadsNativeMitCredentialCaches()
    {
        var fixtures = OptInSetting("KERBEROS_TEST_NATIVE_FILES");
        CredentialFileCacheTests.RunNative(fixtures);
    }

    [Fact]
    public static void ReadsNativeMitKeytab()
    {
        var fixtures = OptInSetting("KERBEROS_TEST_NATIVE_FILES");
        KeytabFormatTests.RunNative(fixtures);
    }

    [Fact]
    public static async Task AcceptsPasswordSpnegoAndRejectsReplayAsync()
    {
        var (realm, configuration) = LiveConfiguration();
        var username = Setting("KERBEROS_TEST_USERNAME");
        var password = Setting("KERBEROS_TEST_PASSWORD");
        var spn = Setting("KERBEROS_TEST_SERVICE");
        var acceptorKeytab = Keytab.Load(Setting("KERBEROS_TEST_SERVICE_KEYTAB"));
        var acceptor = CreateAcceptor(acceptorKeytab);
        await using var client = KerberosClient.WithPassword(username, realm, password, configuration);
        await client.LoginAsync();
        var first = await client.CreateSpnegoTokenAsync(spn);
        var accepted = acceptor.Accept(first.Token);
        Assert.Equal(username, accepted.Username);
        Assert.Equal(realm, accepted.Realm);
        Bytes(first.SessionKey.Value, accepted.SessionKey);
        if (ExpectPac)
        {
            if (!accepted.Groups.Any(static sid => sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) &&
                sid.EndsWith("-513", StringComparison.Ordinal)))
                throw new InvalidOperationException("Expected the AD Domain Users SID in the verified PAC.");
            Console.WriteLine($"Verified PAC with {accepted.Groups.Count} group SIDs.");
        }
        Fails(KerberosErrorCode.Repeat, () => acceptor.Accept(first.Token));
        Fails(KerberosErrorCode.Repeat, () => new KerberosService(acceptorKeytab).Accept(first.Token));
        var second = await client.CreateSpnegoTokenAsync(spn, useSubkey: true, wrapSpnego: false);
        Bytes(second.SessionKey.Value, acceptor.Accept(second.Token).SessionKey);
    }

    [Fact]
    public static async Task RejectsServiceTicketWithPartialPacAsync()
    {
        Assert.SkipUnless(Environment.GetEnvironmentVariable("KERBEROS_TEST_EXPECT_PARTIAL_PAC") == "1",
            "Set KERBEROS_TEST_EXPECT_PARTIAL_PAC=1 to run this test.");
        var (realm, configuration) = LiveConfiguration();
        var username = Setting("KERBEROS_TEST_USERNAME");
        var password = Setting("KERBEROS_TEST_PASSWORD");
        var spn = Setting("KERBEROS_TEST_SERVICE");
        var acceptorKeytab = Keytab.Load(Setting("KERBEROS_TEST_SERVICE_KEYTAB"));
        await using var client = KerberosClient.WithPassword(username, realm, password, configuration);
        await client.LoginAsync();
        var partial = await client.CreateSpnegoTokenAsync(spn);
        Fails(KerberosErrorCode.BadIntegrity, () => new KerberosService(acceptorKeytab).Accept(partial.Token));
    }

    [Fact]
    public static async Task AuthenticatesWithClientKeytabAsync()
    {
        var clientKeytab = OptInSetting("KERBEROS_TEST_CLIENT_KEYTAB");
        var (realm, configuration) = LiveConfiguration();
        var username = Setting("KERBEROS_TEST_USERNAME");
        var spn = Setting("KERBEROS_TEST_SERVICE");
        var acceptor = CreateAcceptor(Keytab.Load(Setting("KERBEROS_TEST_SERVICE_KEYTAB")));
        await using var keytabClient = KerberosClient.WithKeytab(username, realm, Keytab.Load(clientKeytab), configuration);
        await keytabClient.LoginAsync();
        var context = await keytabClient.CreateSpnegoTokenAsync(spn);
        Bytes(context.SessionKey.Value, acceptor.Accept(context.Token).SessionKey);
    }

    [Fact]
    public static async Task AuthenticatesWithNativeFileCacheAsync()
    {
        var cachePath = OptInSetting("KERBEROS_TEST_CCACHE");
        var (realm, configuration) = LiveConfiguration();
        var username = Setting("KERBEROS_TEST_USERNAME");
        var spn = Setting("KERBEROS_TEST_SERVICE");
        var acceptorKeytab = Keytab.Load(Setting("KERBEROS_TEST_SERVICE_KEYTAB"));
        var acceptor = CreateAcceptor(acceptorKeytab);
        await using var cached = KerberosClient.FromCredentialCache(CredentialCache.Load(cachePath), configuration);
        await cached.LoginAsync();
        var context = await cached.CreateSpnegoTokenAsync(spn);
        Bytes(context.SessionKey.Value, acceptor.Accept(context.Token).SessionKey);
        await KerberosServiceTests.RunLiveAsync(cached, acceptorKeytab, spn, username, realm);
    }

    [Fact]
    public static async Task MatchesPinnedClientLogsAsync()
    {
        var oracle = OptInSetting("KERBEROS_TEST_CLIENT_LOG_ORACLE");
        var (realm, configuration) = LiveConfiguration();
        var username = Setting("KERBEROS_TEST_USERNAME");
        var password = Setting("KERBEROS_TEST_PASSWORD");
        var spn = Setting("KERBEROS_TEST_SERVICE");
        var acceptor = CreateAcceptor(Keytab.Load(Setting("KERBEROS_TEST_SERVICE_KEYTAB")));
        await ClientLifecycleTests.CompareLiveLogsAsync(username, realm, password, spn, configuration, acceptor, oracle);
    }

    [Fact]
    public static async Task MatchesNativeApplicationRequestMetadataAsync()
    {
        var oracle = OptInSetting("KERBEROS_TEST_SERVICE_METADATA_ORACLE");
        _ = OptInSetting("KERBEROS_TEST_KDC");
        var keytabPath = Setting("KERBEROS_TEST_SERVICE_KEYTAB");
        await KerberosServiceTests.RunNativeAsync(oracle, Keytab.Load(keytabPath), keytabPath, ExpectPac);
    }

    [Fact]
    public static async Task AuthenticatesHttpUsingNegotiateAsync()
    {
        var (realm, configuration) = LiveConfiguration();
        var username = Setting("KERBEROS_TEST_USERNAME");
        var password = Setting("KERBEROS_TEST_PASSWORD");
        var spn = Setting("KERBEROS_TEST_SERVICE");
        var acceptor = CreateAcceptor(Keytab.Load(Setting("KERBEROS_TEST_SERVICE_KEYTAB")));
        await using var client = KerberosClient.WithPassword(username, realm, password, configuration);
        await client.LoginAsync();

        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var reservePort = new TcpListener(IPAddress.Loopback, 0);
        reservePort.Start();
        var port = ((IPEndPoint)reservePort.LocalEndpoint).Port;
        reservePort.Stop();
        var address = new Uri($"http://127.0.0.1:{port}/");
        using var listener = new HttpListener();
        listener.Prefixes.Add(address.AbsoluteUri);
        listener.Start();
        var httpServer = Task.Run(async () =>
        {
            for (var i = 0; i < 2; i++)
            {
                var request = await listener.GetContextAsync().WaitAsync(deadline.Token);
                using var response = request.Response;
                await KerberosHttp.AuthenticateAsync(request, acceptor, async (_, identity, token) =>
                {
                    var value = Encoding.UTF8.GetBytes(identity.Username);
                    response.ContentLength64 = value.Length;
                    await response.OutputStream.WriteAsync(value, token);
                }, cancellationToken: deadline.Token);
            }
        }, deadline.Token);
        using var http = new KerberosHttpClient(client, spn);
        using var authenticated = await http.GetAsync(address, deadline.Token);
        Assert.Equal(HttpStatusCode.OK, authenticated.StatusCode);
        Assert.Equal(username, await authenticated.Content.ReadAsStringAsync(deadline.Token));
        await httpServer;
    }

    [Fact]
    public static async Task ValidatesServiceTicketsFromLiveClientAsync()
    {
        var (realm, configuration) = LiveConfiguration();
        var username = Setting("KERBEROS_TEST_USERNAME");
        var password = Setting("KERBEROS_TEST_PASSWORD");
        var spn = Setting("KERBEROS_TEST_SERVICE");
        var acceptorKeytab = Keytab.Load(Setting("KERBEROS_TEST_SERVICE_KEYTAB"));
        await using var client = KerberosClient.WithPassword(username, realm, password, configuration);
        await client.LoginAsync();
        await KerberosServiceTests.RunLiveAsync(client, acceptorKeytab, spn, username, realm);
    }

    [Fact]
    public static async Task AuthenticatesHttpAndReusesSessionCookiesAsync()
    {
        var (realm, configuration) = LiveConfiguration();
        var username = Setting("KERBEROS_TEST_USERNAME");
        var password = Setting("KERBEROS_TEST_PASSWORD");
        var spn = Setting("KERBEROS_TEST_SERVICE");
        var acceptorKeytab = Keytab.Load(Setting("KERBEROS_TEST_SERVICE_KEYTAB"));
        var acceptor = CreateAcceptor(acceptorKeytab);
        await using var client = KerberosClient.WithPassword(username, realm, password, configuration);
        await client.LoginAsync();
        await KerberosHttpTests.RunLiveAsync(client, acceptor, acceptorKeytab, spn, username);
    }

    [Fact]
    public static async Task AuthenticatesHttpUsingBasicAsync()
    {
        var (realm, configuration) = LiveConfiguration();
        var username = Setting("KERBEROS_TEST_USERNAME");
        var password = Setting("KERBEROS_TEST_PASSWORD");
        var spn = Setting("KERBEROS_TEST_SERVICE");
        var acceptor = CreateAcceptor(Keytab.Load(Setting("KERBEROS_TEST_SERVICE_KEYTAB")));
        var basicHeader = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes($"{username}:{password}"));
        var basic = new KerberosBasicAuthenticator(basicHeader, spn, configuration, acceptor);
        Assert.Equal("Kerberos Basic", basic.Mechanism);
        var basicIdentity = await basic.AuthenticateAsync();
        Assert.Equal(username, basicIdentity.Username);
        Assert.Equal(realm, basicIdentity.Realm);
        Assert.True(basicIdentity.Credentials?.Authenticated);
    }

    [Fact]
    public static async Task ChangesAndRestoresAccountPasswordAsync()
    {
        _ = OptInSetting("KERBEROS_TEST_KPASSWD");
        var (realm, configuration) = LiveConfiguration();
        var account = Setting("KERBEROS_TEST_KPASSWD_USERNAME");
        var original = Setting("KERBEROS_TEST_KPASSWD_PASSWORD");
        var replacement = Setting("KERBEROS_TEST_KPASSWD_REPLACEMENT");
        await using var changing = KerberosClient.WithPassword(account, realm, original, configuration);
        Assert.Equal(PasswordChangeStatus.Success, (await changing.ChangePasswordAsync(replacement)).Status);
        try
        {
            await using var verification = KerberosClient.WithPassword(account, realm, replacement, configuration);
            await verification.LoginAsync();
        }
        finally
        {
            Assert.Equal(PasswordChangeStatus.Success, (await changing.ChangePasswordAsync(original)).Status);
        }

        await using var restored = KerberosClient.WithPassword(account, realm, original, configuration);
        await restored.LoginAsync();
        Console.WriteLine("Kerberos password change and restoration passed.");
    }

    [Fact]
    public static async Task RenewsScheduledClientSessionAsync()
    {
        Assert.SkipUnless(Environment.GetEnvironmentVariable("KERBEROS_TEST_RENEW") == "1",
            "Set KERBEROS_TEST_RENEW=1 to run this test.");
        var (realm, configuration) = LiveConfiguration();
        var username = Setting("KERBEROS_TEST_USERNAME");
        var password = Setting("KERBEROS_TEST_PASSWORD");
        await ClientLifecycleTests.RenewAsync(username, realm, password, configuration);
        Console.WriteLine("Kerberos scheduled client renewal passed.");
    }

    [Fact]
    public static async Task AcquiresUserToUserTicketAsync()
    {
        Assert.SkipUnless(Environment.GetEnvironmentVariable("KERBEROS_TEST_U2U") == "1",
            "Set KERBEROS_TEST_U2U=1 to run this test.");
        var (realm, configuration) = LiveConfiguration();
        var username = Setting("KERBEROS_TEST_USERNAME");
        var password = Setting("KERBEROS_TEST_PASSWORD");
        await using var client = KerberosClient.WithPassword(username, realm, password, configuration);
        await client.LoginAsync();
        var verifyingTicket = await client.GetTicketGrantingTicketAsync();
        var userTicket = await client.GetUserToUserTicketAsync(username, verifyingTicket);
        Assert.Equal(username, userTicket.Ticket.Service.ToString());
        Assert.Equal(realm, userTicket.Ticket.Realm);
        Console.WriteLine("Kerberos user-to-user ticket acquisition passed.");
    }

    [Fact]
    public static async Task AcquiresAndAcceptsTrustedRealmTicketAsync()
    {
        var trustedKdc = OptInSetting("KERBEROS_TEST_TRUSTED_KDC");
        await ClientLifecycleTests.CrossRealmAsync(trustedKdc, Setting("KERBEROS_TEST_TRUSTED_RESOURCE_KDC"),
            Setting("KERBEROS_TEST_TRUSTED_CLIENT_KEYTAB"), Setting("KERBEROS_TEST_TRUSTED_SERVICE_KEYTAB"));
        Console.WriteLine("Kerberos trusted-realm acquisition and acceptance passed.");
    }

    [Fact]
    public static async Task RenewsUpstreamShortTicketAsync()
    {
        var shortKdc = OptInSetting("KERBEROS_TEST_SHORT_KDC");
        await ClientLifecycleTests.ShortTicketAsync(shortKdc, Setting("KERBEROS_TEST_SHORT_CLIENT_KEYTAB"),
            Setting("KERBEROS_TEST_SHORT_SERVICE_KEYTAB"));
        Console.WriteLine("Kerberos upstream short-ticket renewal passed.");
    }

    [Fact]
    public static async Task AuthenticatesWithAllSupportedEncryptionProfilesAsync()
    {
        var profileKdc = OptInSetting("KERBEROS_TEST_PROFILE_KDC");
        await KdcProfileTests.RunAsync(profileKdc, Setting("KERBEROS_TEST_PROFILE_REALM"),
            Setting("KERBEROS_TEST_PROFILE_USERNAME"), Setting("KERBEROS_TEST_PROFILE_PASSWORD"),
            Setting("KERBEROS_TEST_PROFILE_CLIENT_KEYTAB"), Setting("KERBEROS_TEST_PROFILE_SERVICE_KEYTAB"),
            Setting("KERBEROS_TEST_PROFILE_SERVICE"));
    }

    [Fact]
    public static async Task MatchesLiveAsAndTgsExchangeMetadataAsync()
    {
        var exchangeMetadataReference = OptInSetting("KERBEROS_TEST_EXCHANGE_METADATA");
        var metadataKdc = Environment.GetEnvironmentVariable("KERBEROS_TEST_CLIENT_LATEST_TCP")
            ?? throw new InvalidOperationException("Missing the MIT fixture endpoint for the exchange metadata comparison.");
        await ExchangeMetadataTests.RunAsync(metadataKdc, exchangeMetadataReference);
    }

    [Fact]
    public static async Task MatchesLiveMitClientFixturesAsync()
    {
        var fixtureDirectory = OptInSetting("KERBEROS_TEST_CLIENT_FIXTURES");
        await ClientInteropTests.RunAsync(fixtureDirectory);
    }

    [Fact]
    public static async Task DiscoversKdcUsingSystemDnsAsync()
    {
        var keytab = OptInSetting("KERBEROS_TEST_CLIENT_DNS_KEYTAB");
        await ClientInteropTests.VerifySystemDnsLoginAsync(keytab);
    }

    [Fact]
    public static async Task MatchesLiveAdClientFixturesAsync()
    {
        var endpoint = OptInSetting("KERBEROS_TEST_CLIENT_AD_TCP");
        Assert.SkipWhen(Environment.GetEnvironmentVariable("KERBEROS_TEST_CLIENT_AD_KEYTAB") is not null,
            "Unset KERBEROS_TEST_CLIENT_AD_KEYTAB to run the AD fixture matrix.");
        await ClientAdInteropTests.RunAsync(endpoint);
    }

    [Fact]
    public static async Task LogsInWithAdPreauthenticationExemptKeytabAsync()
    {
        var endpoint = OptInSetting("KERBEROS_TEST_CLIENT_AD_TCP");
        var keytab = OptInSetting("KERBEROS_TEST_CLIENT_AD_KEYTAB");
        var realm = Setting("KERBEROS_TEST_CLIENT_AD_REALM");
        await ClientAdInteropTests.VerifyExemptLoginAsync(endpoint, realm, keytab);
    }

    private static string OptInSetting(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        Assert.SkipUnless(value is not null, $"Set {name} to run this test.");
        return value;
    }

    private static string Setting(string name) => Environment.GetEnvironmentVariable(name)
        ?? throw new InvalidOperationException($"Missing integration setting {name}.");

    private static (string Realm, KerberosConfiguration Configuration) LiveConfiguration()
    {
        var endpoint = OptInSetting("KERBEROS_TEST_KDC");
        var realm = Setting("KERBEROS_TEST_REALM");
        var passwordEndpoint = Environment.GetEnvironmentVariable("KERBEROS_TEST_KPASSWD");
        var udp = Environment.GetEnvironmentVariable("KERBEROS_TEST_UDP") == "1";
        var configuration = KerberosConfiguration.Parse($$"""
            [libdefaults]
            default_realm = {{realm}}
            udp_preference_limit = {{(udp ? 32700 : 1)}}
            [realms]
            {{realm}} = {
                kdc = {{endpoint}}
                kpasswd_server = {{passwordEndpoint ?? endpoint}}
            }
            """);
        return (realm, configuration);
    }

    private static KerberosService CreateAcceptor(Keytab keytab)
        => new KerberosService(keytab, new KerberosServiceOptions { RequireValidPac = ExpectPac });
}
