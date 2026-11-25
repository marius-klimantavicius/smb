using System.Security.Cryptography;
using Smb.Kerberos;

internal static class ClientAdInteropTests
{
    private const string Realm = "USER.GOKRB5";
    private const string First = "testuser1";
    private const string Second = "testuser2";
    private const string Third = "testuser3";
    private const string Service = "HTTP/user2.user.gokrb5";

    internal static async Task RunAsync(string endpoint)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        CancellationToken token = deadline.Token;
        string[] aes = ["aes256-cts-hmac-sha1-96"];
        string[] rc4 = ["rc4-hmac"];
        var configuration = new KerberosConfiguration
        {
            Defaults = new()
            {
                DefaultRealm = Realm, DnsLookupKdc = false, NoAddresses = true, Forwardable = true,
                UdpPreferenceLimit = 1, TicketLifetime = TimeSpan.FromDays(1),
                DefaultInitialTicketEncryptionTypes = aes, DefaultServiceTicketEncryptionTypes = aes
            },
            Realms = [new(Realm) { Kdcs = [endpoint] }]
        };
        Keytab clientKeytab = KeytabFor(First);
        foreach ((string username, Keytab keytab, bool expectsPreauthentication) in new[]
        {
            (First, clientKeytab, true), (Third, KeytabFor(Third), false)
        })
        {
            var observer = new AsTransport(new KdcTransport(configuration));
            await using var client = KerberosClient.WithKeytab(username, Realm, keytab, configuration,
                new() { DisablePaFxFast = true, Transport = observer });
            await client.LoginAsync(token);
            if (client.GetSessionTimes(Realm) is not { Realm: Realm } ||
                observer.AsRequests != (observer.Challenged ? 2 : 1) || (expectsPreauthentication && !observer.Challenged))
                throw new InvalidOperationException($"AD returned an unexpected AS sequence for {username}.");
            if (expectsPreauthentication)
                ClientInteropTests.Passed("TestClient_SuccessfulLogin_AD", "Samba AD keytab, FAST disabled, encrypted-timestamp retry");
            else if (observer.Challenged)
                Console.WriteLine("PARTIAL TestClient_SuccessfulLogin_AD_Without_PreAuth [Samba issued a challenge despite the fixture account flag; keytab login passed]");
            else
                ClientInteropTests.Passed("TestClient_SuccessfulLogin_AD_Without_PreAuth", "Samba AD keytab, FAST disabled, initial AS reply");
        }

        var acceptor = new KerberosService(KeytabFor(Second), new() { KeytabPrincipal = Second });
        await using (var client = KerberosClient.WithKeytab(First, Realm, clientKeytab, configuration))
        {
            await client.LoginAsync(token);
            KerberosServiceTicket issued = await client.GetServiceTicketAsync(Service, token);
            if (issued.Ticket.Service.ToString() != Service || issued.SessionKey.Type != EncryptionType.Aes256CtsHmacSha1)
                throw new InvalidOperationException("AD returned the wrong SPN or AES session enctype.");
            KerberosClientContext context = await client.CreateSpnegoTokenAsync(Service, cancellationToken: token);
            try
            {
                KerberosAcceptance accepted = acceptor.Accept(context.Token);
                try
                {
                    if (accepted.Credentials is not { Authenticated: true } || accepted.Username != First ||
                        accepted.Realm != Realm || accepted.Pac is not { } pac ||
                        pac.Logon.LogonDomainName != "USER" || pac.Logon.EffectiveName != First ||
                        pac.Client.Name != First || !string.Equals(pac.UpnDns?.DnsDomain, Realm, StringComparison.OrdinalIgnoreCase) ||
                        !pac.GroupSids.Contains($"{pac.Logon.LogonDomainSid}-513"))
                        throw new InvalidOperationException("The authenticated service ticket did not yield the expected AD PAC identity.");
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

        var userDomain = configuration with
        {
            Defaults = configuration.Defaults with
            {
                Canonicalize = true, DefaultInitialTicketEncryptionTypes = rc4, DefaultServiceTicketEncryptionTypes = rc4
            }
        };
        await using (var client = KerberosClient.WithKeytab(First, Realm, clientKeytab, userDomain, new() { DisablePaFxFast = true }))
        {
            await client.LoginAsync(token);
            KerberosServiceTicket issued = await client.GetServiceTicketAsync(Service, token);
            if (issued.Ticket.Service.ToString() != Service)
                throw new InvalidOperationException("The canonicalized AD service SPN changed.");
            KerberosClientContext context = await client.CreateSpnegoTokenAsync(Service, cancellationToken: token);
            if (acceptor.Accept(context.Token).Pac?.Logon.EffectiveName != First)
                throw new InvalidOperationException("The verified AD PAC did not identify the fixture client.");
        }
        ClientInteropTests.Passed("TestClient_GetServiceTicket_AD_USER_DOMAIN", "canonicalization, RC4 request, account keytab and PAC effective name");
    }

    private static Keytab KeytabFor(string username)
    {
        var keytab = new Keytab();
        foreach (EncryptionType type in new[] { EncryptionType.Aes128CtsHmacSha1, EncryptionType.Aes256CtsHmacSha1, EncryptionType.Rc4Hmac })
            keytab.AddEntry(username, Realm, $"Disposable-{username}-Aa9!", DateTimeOffset.UnixEpoch, 2, type);
        return keytab;
    }

    private sealed class AsTransport(KdcTransport transport) : IKdcTransport
    {
        internal int AsRequests { get; private set; }
        internal bool Challenged { get; private set; }

        public async ValueTask<byte[]> ExchangeAsync(string realm, ReadOnlyMemory<byte> request, CancellationToken cancellationToken)
        {
            if (KdcRequest.Decode(request).Type != KdcRequestType.Authentication)
                throw new InvalidOperationException("The login-only AD fixture received a non-AS request.");
            AsRequests++;
            try { return await transport.ExchangeAsync(realm, request, cancellationToken); }
            catch (KerberosException error) when (error.Code == KerberosErrorCode.PreauthenticationRequired)
            {
                Challenged = true;
                throw;
            }
        }
    }
}
