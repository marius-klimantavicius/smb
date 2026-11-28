using System.Security.Cryptography;
using Smb.Kerberos;

internal static class ClientAdInteropTests
{
    private const string Realm = "USER.GOKRB5";
    private const string First = "testuser1";
    private const string Second = "testuser2";
    private const string Third = "testuser3";
    private const string Service = "HTTP/user2.user.gokrb5";
    private const string Aes256 = "aes256-cts-hmac-sha1-96";

    internal static async Task RunAsync(string endpoint)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var token = deadline.Token;
        string[] rc4 = ["rc4-hmac"];

        var configuration = Configuration(Realm, endpoint);
        var clientKeytab = KeytabFor(First);
        var observer = new AsTransport(new KdcTransport(configuration));
        await using (var client = KerberosClient.WithKeytab(First, Realm, clientKeytab, configuration, new KerberosClientOptions { DisablePaFxFast = true, Transport = observer }))
        {
            await client.LoginAsync(token);
            if (client.GetSessionTimes(Realm) is not { Realm: Realm } || observer.AsRequests != 2 || !observer.Challenged)
                throw new InvalidOperationException($"AD returned an unexpected AS sequence for {First}.");
        }

        ClientInteropTests.Passed("TestClient_SuccessfulLogin_AD", "Samba AD keytab, FAST disabled, encrypted-timestamp retry");

        var acceptor = new KerberosService(KeytabFor(Second), new KerberosServiceOptions { KeytabPrincipal = Second });
        await using (var client = KerberosClient.WithKeytab(First, Realm, clientKeytab, configuration))
        {
            await client.LoginAsync(token);

            var issued = await client.GetServiceTicketAsync(Service, token);
            if (issued.Ticket.Service.ToString() != Service || issued.SessionKey.Type != EncryptionType.Aes256CtsHmacSha1)
                throw new InvalidOperationException("AD returned the wrong SPN or AES session enctype.");

            var context = await client.CreateSpnegoTokenAsync(Service, cancellationToken: token);
            try
            {
                var accepted = acceptor.Accept(context.Token);
                try
                {
                    if (accepted.Credentials is not { Authenticated: true } || accepted.Username != First || accepted.Realm != Realm || accepted.Pac is not { } pac ||
                        pac.Logon.LogonDomainName != "USER" || pac.Logon.EffectiveName != First ||
                        pac.Client.Name != First || !string.Equals(pac.UpnDns?.DnsDomain, Realm, StringComparison.OrdinalIgnoreCase) ||
                        !pac.GroupSids.Contains($"{pac.Logon.LogonDomainSid}-513"))
                    {
                        throw new InvalidOperationException("The authenticated service ticket did not yield the expected AD PAC identity.");
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(accepted.SessionKey);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(context.SessionKey.Value);
                CryptographicOperations.ZeroMemory(issued.SessionKey.Value);
            }
        }

        ClientInteropTests.Passed("TestClient_GetServiceTicket_AD", "SPN, AES-256, account keytab and verified PAC logon, client, UPN/DNS and group data");

        var userDomain = configuration with { Defaults = configuration.Defaults with { Canonicalize = true, DefaultInitialTicketEncryptionTypes = rc4, DefaultServiceTicketEncryptionTypes = rc4, }, };
        await using (var client = KerberosClient.WithKeytab(First, Realm, clientKeytab, userDomain, new KerberosClientOptions { DisablePaFxFast = true }))
        {
            await client.LoginAsync(token);

            var issued = await client.GetServiceTicketAsync(Service, token);
            if (issued.Ticket.Service.ToString() != Service)
                throw new InvalidOperationException("The canonicalized AD service SPN changed.");

            var context = await client.CreateSpnegoTokenAsync(Service, cancellationToken: token);
            if (acceptor.Accept(context.Token).Pac?.Logon.EffectiveName != First)
                throw new InvalidOperationException("The verified AD PAC did not identify the fixture client.");
        }

        ClientInteropTests.Passed("TestClient_GetServiceTicket_AD_USER_DOMAIN", "canonicalization, RC4 request, account keytab and PAC effective name");
    }

    internal static async Task VerifyExemptLoginAsync(string endpoint, string realm, string keytabPath)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await using var client = KerberosClient.WithKeytab(Third, realm, Keytab.Load(keytabPath), Configuration(realm, endpoint), new KerberosClientOptions { DisablePaFxFast = true });
        await client.LoginAsync(deadline.Token);
        if (client.GetSessionTimes(realm) is not { } session || session.Realm != realm || session.EndTime <= DateTimeOffset.UtcNow)
            throw new InvalidOperationException("The AD keytab login did not establish a valid realm session.");

        ClientInteropTests.Passed("TestClient_SuccessfulLogin_AD_Without_PreAuth", "exempt account keytab login with FAST disabled");
    }

    private static KerberosConfiguration Configuration(string realm, string endpoint) =>
        new KerberosConfiguration
        {
            Defaults = new KerberosLibraryDefaults
            {
                DefaultRealm = realm,
                DnsLookupKdc = false,
                NoAddresses = true,
                Forwardable = true,
                UdpPreferenceLimit = 1,
                TicketLifetime = TimeSpan.FromDays(1),
                DefaultInitialTicketEncryptionTypes = [Aes256],
                DefaultServiceTicketEncryptionTypes = [Aes256],
            },
            Realms = [new KerberosRealmConfiguration(realm) { Kdcs = [endpoint] }],
        };

    private static Keytab KeytabFor(string username)
    {
        var keytab = new Keytab();
        foreach (var type in new[] { EncryptionType.Aes128CtsHmacSha1, EncryptionType.Aes256CtsHmacSha1, EncryptionType.Rc4Hmac })
            keytab.AddEntry(username, Realm, $"Disposable-{username}-Aa9!", DateTimeOffset.UnixEpoch, 2, type);

        return keytab;
    }

    private sealed class AsTransport : IKdcTransport
    {
        private readonly KdcTransport _transport;

        internal int AsRequests { get; private set; }
        internal bool Challenged { get; private set; }

        public AsTransport(KdcTransport transport)
        {
            _transport = transport;
        }

        public async ValueTask<byte[]> ExchangeAsync(string realm, ReadOnlyMemory<byte> request, CancellationToken cancellationToken)
        {
            if (KdcRequest.Decode(request).Type != KdcRequestType.Authentication)
                throw new InvalidOperationException("The login-only AD fixture received a non-AS request.");

            AsRequests++;
            try
            {
                return await _transport.ExchangeAsync(realm, request, cancellationToken);
            }
            catch (KerberosException error) when (error.Code == KerberosErrorCode.PreauthenticationRequired)
            {
                Challenged = true;
                throw;
            }
        }
    }
}
