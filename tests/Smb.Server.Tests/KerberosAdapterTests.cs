using System.Net;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text.Json;
using Smb.Authentication;
using Smb.Cryptography;
using Smb.Kerberos;
using Smb.Server;
using Smb.Server.Vfs;
using static System.Buffers.Binary.BinaryPrimitives;
using static Smb.Wire.WireConstants;

internal static class KerberosAdapterTests
{
    internal static async Task CompareWithGoAsync(Stream input)
    {
        var fixture = await JsonSerializer.DeserializeAsync<GoFixture>(input)
            ?? throw new InvalidOperationException("Missing Go Kerberos fixture.");
        try
        {
            Keytab keytab = Keytab.Decode(fixture.Keytab);
            var clock = new TestClock(fixture.Now);
            var options = new KerberosServiceOptions { TimeProvider = clock };
            AuthenticatorFactory adapter = KerberosAuthentication.CreateFactory(keytab, options);
            await CheckAdapterRejectionsAsync(keytab, options, fixture);
            using var scratch = new Scratch();
            await using var server = new SmbServer(new SmbServerOptions
            {
                EndPoint = new(IPAddress.Loopback, 0),
                Shares = [new DiskShare("share", new LocalBackend(scratch.Path))],
                Authentication = KerberosAuthentication.CreateFactory(keytab, options),
                RequireSigning = true
            });
            Task listener = server.ListenAndServeAsync();
            try
            {
                foreach (var exchange in fixture.Exchanges)
                {
                    await CheckAdapterAsync(adapter, exchange);
                    await CheckSessionAsync(server, exchange);
                    Console.WriteLine($"PASS Kerberos {exchange.Name}");
                }

                await CheckSessionRejectionAsync(server, fixture.Exchanges[0].Token);
                clock.Advance(fixture.End - clock.GetUtcNow() + TimeSpan.FromHours(1));
                CheckServiceRejection(new KerberosService(keytab, options), fixture.ExpiryToken, KerberosErrorCode.TicketExpired);
                await CheckSessionRejectionAsync(server, fixture.ExpiryToken);
                Console.WriteLine("PASS Kerberos replay and ticket expiry");
            }
            finally
            {
                await server.DisposeAsync();
                await listener;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(fixture.Keytab);
            foreach (var exchange in fixture.Exchanges)
                CryptographicOperations.ZeroMemory(exchange.SessionKey);
        }
    }

    private static async Task CheckAdapterAsync(AuthenticatorFactory factory, GoExchange exchange)
    {
        AcceptResult result = await factory().AcceptAsync(exchange.Token);
        try
        {
            Check(result.Identity is { } identity && identity.Username == exchange.Username && identity.Domain == exchange.Realm,
                exchange.Name);
            Check(result.SessionKey is not null &&
                CryptographicOperations.FixedTimeEquals(result.SessionKey, exchange.SessionKey), exchange.Name);
            Check(result.OutputToken is not null, exchange.Name);
            CheckResponse(result.OutputToken, exchange);
        }
        finally
        {
            if (result.SessionKey is not null)
                CryptographicOperations.ZeroMemory(result.SessionKey);
        }
    }

    private static async Task CheckSessionAsync(SmbServer server, GoExchange exchange)
    {
        await using var peer = await Peer.ConnectAsync(server);
        await peer.NegotiateAsync(DialectSMB302);
        var setup = await peer.SetupAsync(exchange.Token, StatusSuccess);
        Check(setup.Header.SessionId != 0, exchange.Name);
        Check(setup.Body.Length >= 8 && ReadUInt16LittleEndian(setup.Body) == 9, exchange.Name);
        int offset = ReadUInt16LittleEndian(setup.Body[4..]);
        int length = ReadUInt16LittleEndian(setup.Body[6..]);
        Check(offset == HeaderSize + 8 && offset + length == setup.Packet.Length, exchange.Name);
        CheckResponse(setup.Packet.AsMemory(offset, length), exchange);

        byte[] signingKey = SmbKeyDerivation.DeriveSigningKey(exchange.SessionKey);
        try { peer.Signer = new SmbSigner(signingKey); }
        finally { CryptographicOperations.ZeroMemory(signingKey); }
        var tree = await peer.TreeConnectAsync("share");
        Check(tree.Header.SessionId == peer.SessionId && (tree.Header.Flags & FlagSigned) != 0 &&
            peer.Signer.Verify(tree.Packet), exchange.Name);
    }

    private static async Task CheckSessionRejectionAsync(SmbServer server, byte[] token)
    {
        await using var peer = await Peer.ConnectAsync(server);
        await peer.NegotiateAsync(DialectSMB302);
        await peer.SetupAsync(token, StatusLogonFailure);
        await peer.TreeConnectAsync("share", StatusUserSessionDeleted);
    }

    private static void CheckServiceRejection(KerberosService service, byte[] token, KerberosErrorCode error)
    {
        try
        {
            KerberosAcceptance accepted = service.Accept(token);
            CryptographicOperations.ZeroMemory(accepted.SessionKey);
        }
        catch (KerberosException ex) when (ex.Code == error)
        {
            return;
        }
        throw new InvalidOperationException($"Kerberos service accepted a token expected to fail with {error}.");
    }

    private static void CheckResponse(ReadOnlyMemory<byte> token, GoExchange exchange)
    {
        Check(token.Span.SequenceEqual(exchange.Response), exchange.Name);
        var response = SpnegoResponseToken.Decode(token);
        Check(response.State == Smb.Kerberos.SpnegoState.AcceptCompleted && response.SupportedMechanism == Spnego.KerberosOid &&
            response.ResponseToken is null && response.MechanismListMic is null, exchange.Name);
    }

    private static void Check(bool ok, string name, [CallerArgumentExpression(nameof(ok))] string? expression = null)
    {
        if (!ok)
            throw new InvalidOperationException($"Kerberos {name} assertion failed ({expression}).");
    }

    private sealed record GoFixture(byte[] Keytab, byte[] ExpiryToken, byte[] NtlmToken, DateTimeOffset Now, DateTimeOffset End,
        GoExchange[] Exchanges);

    private sealed record GoExchange(string Name, string Username, string Realm, byte[] Token, byte[] Response, byte[] SessionKey);

    private sealed class TestClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
        public void Advance(TimeSpan elapsed) => now += elapsed;
    }

    internal static async Task VerifyPartialPacPolicyAsync()
    {
        static string Setting(string name) => Environment.GetEnvironmentVariable(name)
            ?? throw new InvalidOperationException($"Missing Kerberos SMB fixture setting {name}.");

        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        string realm = Setting("KERBEROS_TEST_REALM");
        string username = Setting("KERBEROS_TEST_USERNAME");
        string service = Setting("KERBEROS_TEST_SERVICE");
        Keytab keytab = Keytab.Load(Setting("KERBEROS_TEST_SERVICE_KEYTAB"));
        KerberosConfiguration configuration = new()
        {
            Defaults = new() { DefaultRealm = realm, UdpPreferenceLimit = 1 },
            Realms = [new(realm) { Kdcs = [Setting("KERBEROS_TEST_KDC")] }]
        };

        await using var client = KerberosClient.WithPassword(username, realm, Setting("KERBEROS_TEST_PASSWORD"), configuration);
        var first = await client.CreateSpnegoTokenAsync(service, cancellationToken: deadline.Token);
        AcceptResult accepted = await KerberosAuthentication.CreateFactory(keytab)().AcceptAsync(first.Token, deadline.Token);
        try
        {
            if (accepted.Identity?.Username != username || accepted.SessionKey is null ||
                !CryptographicOperations.FixedTimeEquals(accepted.SessionKey, first.SessionKey.Value))
                throw new InvalidOperationException("Default SMB PAC policy failed a valid service exchange with a partial PAC.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(first.SessionKey.Value);
            if (accepted.SessionKey is not null)
                CryptographicOperations.ZeroMemory(accepted.SessionKey);
        }

        var second = await client.CreateSpnegoTokenAsync(service, cancellationToken: deadline.Token);
        try
        {
            await KerberosAuthentication.CreateFactory(keytab, new() { RequireValidPac = true })()
                .AcceptAsync(second.Token, deadline.Token);
            throw new InvalidOperationException("The explicitly strict SMB PAC policy accepted an invalid PAC.");
        }
        catch (LogonFailedException)
        {
        }
        finally { CryptographicOperations.ZeroMemory(second.SessionKey.Value); }
    }

    private static async Task CheckAdapterRejectionsAsync(Keytab keytab, KerberosServiceOptions options, GoFixture fixture)
    {
        IAuthenticator adapter = KerberosAuthentication.CreateFactory(keytab, options)();
        await CheckAdapterRejectionAsync(adapter, [0xde, 0xad, 0xbe, 0xef], "garbage token");
        await CheckAdapterRejectionAsync(adapter, [], "empty token");
        await CheckAdapterRejectionAsync(adapter, fixture.NtlmToken, "NTLM SPNEGO token");

        // Match the upstream integrity test's change to a wrapped synthetic AP request.
        GoExchange exchange = fixture.Exchanges[0];
        byte[] tampered = exchange.Token.ToArray();
        tampered[^1] ^= 0xff;
        CheckServiceRejection(new KerberosService(keytab, options), tampered, KerberosErrorCode.BadIntegrity);
        await CheckAdapterRejectionAsync(adapter, tampered, "tampered token");

        var otherKeytab = new Keytab();
        otherKeytab.AddEntry("cifs/other", exchange.Realm, "different-pass", fixture.Now, 1, EncryptionType.Aes256CtsHmacSha1);
        CheckServiceRejection(new KerberosService(otherKeytab, options), exchange.Token, KerberosErrorCode.NoKey);
        await CheckAdapterRejectionAsync(KerberosAuthentication.CreateFactory(otherKeytab, options)(), exchange.Token,
            "token for a service absent from the keytab");
        Console.WriteLine("PASS Kerberos SMB adapter rejection cases");
    }

    private static async Task CheckAdapterRejectionAsync(IAuthenticator adapter, byte[] token, string name)
    {
        try
        {
            AcceptResult accepted = await adapter.AcceptAsync(token);
            if (accepted.SessionKey is not null)
                CryptographicOperations.ZeroMemory(accepted.SessionKey);
        }
        catch (LogonFailedException)
        {
            return;
        }
        throw new InvalidOperationException($"Kerberos SMB adapter accepted the {name}.");
    }
}
