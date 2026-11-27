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
            var keytab = Keytab.Decode(fixture.Keytab);
            var clock = new TestClock(fixture.Now);
            var options = new KerberosServiceOptions { TimeProvider = clock };
            var adapter = KerberosAuthentication.CreateFactory(keytab, options);
            await CheckAdapterRejectionsAsync(keytab, options, fixture);
            using var scratch = new Scratch();
            await using var server = new SmbServer(new SmbServerOptions
            {
                EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
                Shares = [new DiskShare("share", new LocalBackend(scratch.Path))],
                Authentication = KerberosAuthentication.CreateFactory(keytab, options),
                RequireSigning = true
            });
            var listener = server.ListenAndServeAsync();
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

    internal static async Task VerifyMutualAuthenticationAsync()
    {
        const string name = "SMB mutual authentication";
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var (client, keytab, service, _) = CreateLiveFixture();
        await using var clientLifetime = client;
        using var scratch = new Scratch();
        await using var server = new SmbServer(new SmbServerOptions
        {
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            Shares = [new DiskShare("share", new LocalBackend(scratch.Path))],
            Authentication = KerberosAuthentication.CreateFactory(keytab),
            RequireSigning = true
        });
        var listener = server.ListenAndServeAsync();
        try
        {
            var ticket = await client.GetServiceTicketAsync(service, deadline.Token);
            try
            {
                foreach (var useSubkey in new[] { false, true })
                {
                    var context = await client.CreateSpnegoTokenAsync(service,
                        GssContextFlags.Mutual | GssContextFlags.Integrity | GssContextFlags.Confidentiality,
                        useSubkey: useSubkey, cancellationToken: deadline.Token);
                    try
                    {
                        await using var peer = await Peer.ConnectAsync(server);
                        await peer.NegotiateAsync(DialectSMB302);
                        var setup = await peer.SetupAsync(context.Token, StatusSuccess);
                        peer.Signer = VerifyMutualReply(setup, context, ticket.SessionKey, name);
                        Check(setup.Header.SessionId != 0 && (setup.Header.Flags & FlagSigned) != 0 &&
                            peer.Signer.Verify(setup.Packet), name);
                        var tree = await peer.TreeConnectAsync("share");
                        Check((tree.Header.Flags & FlagSigned) != 0 && peer.Signer.Verify(tree.Packet), name);
                    }
                    finally { CryptographicOperations.ZeroMemory(context.SessionKey.Value); }
                }
            }
            finally { CryptographicOperations.ZeroMemory(ticket.SessionKey.Value); }
            Console.WriteLine($"PASS {name} and signed tree with and without an initiator subkey");
        }
        finally
        {
            await server.DisposeAsync();
            await listener;
        }
    }

    internal static async Task VerifyPartialPacPolicyAsync()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var (client, keytab, service, username) = CreateLiveFixture();
        await using var clientLifetime = client;
        var first = await client.CreateSpnegoTokenAsync(service, cancellationToken: deadline.Token);
        var accepted = await KerberosAuthentication.CreateFactory(keytab)().AcceptAsync(first.Token, deadline.Token);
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
            await KerberosAuthentication.CreateFactory(keytab, new KerberosServiceOptions { RequireValidPac = true })()
                .AcceptAsync(second.Token, deadline.Token);
            throw new InvalidOperationException("The explicitly strict SMB PAC policy accepted an invalid PAC.");
        }
        catch (LogonFailedException)
        {
        }
        finally { CryptographicOperations.ZeroMemory(second.SessionKey.Value); }
    }

    private static async Task CheckAdapterAsync(AuthenticatorFactory factory, GoExchange exchange)
    {
        var result = await factory().AcceptAsync(exchange.Token);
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

        var signingKey = SmbKeyDerivation.DeriveSigningKey(exchange.SessionKey);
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
            var accepted = service.Accept(token);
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

    private static SmbSigner VerifyMutualReply(Peer.Reply setup, KerberosClientContext context, EncryptionKey ticketKey, string name)
    {
        var response = SpnegoResponseToken.Decode(setup.Packet.AsMemory(
            ReadUInt16LittleEndian(setup.Body[4..]), ReadUInt16LittleEndian(setup.Body[6..])));
        Check(response.State == Smb.Kerberos.SpnegoState.AcceptCompleted &&
            response.SupportedMechanism == Spnego.KerberosOid && response.ResponseToken is not null, name);
        var reply = KerberosMechanismToken.Decode(response.ResponseToken!).Reply
            ?? throw new InvalidOperationException("Expected Kerberos AP-REP.");
        Check(reply.Version == KerberosIana.PVNO && reply.EncryptedPart.Type == ticketKey.Type, name);
        var plain = KerberosCryptography.Decrypt(reply.EncryptedPart, ticketKey, KerberosIana.KeyUsage.AP_REP_ENCPART);
        try
        {
            var part = ApplicationReplyPart.Decode(plain);
            var key = part.Subkey ?? throw new InvalidOperationException("Expected a Kerberos acceptor subkey.");
            try
            {
                Check(part.ClientTime.ToUnixTimeSeconds() == context.Authenticator.Time.ToUnixTimeSeconds() &&
                    part.ClientMicroseconds == context.Authenticator.Microseconds &&
                    part.SequenceNumber.HasValue && key.Type == ticketKey.Type, name);
                Check(!CryptographicOperations.FixedTimeEquals(key.Value, context.SessionKey.Value), name);
                var signingKey = SmbKeyDerivation.DeriveSigningKey(key.Value.AsSpan(0, 16));
                try { return new SmbSigner(signingKey); }
                finally { CryptographicOperations.ZeroMemory(signingKey); }
            }
            finally { CryptographicOperations.ZeroMemory(key.Value); }
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    private static (KerberosClient Client, Keytab Keytab, string Service, string Username) CreateLiveFixture()
    {
        static string Setting(string name) => Environment.GetEnvironmentVariable(name)
            ?? throw new InvalidOperationException($"Missing Kerberos SMB fixture setting {name}.");

        var realm = Setting("KERBEROS_TEST_REALM");
        var username = Setting("KERBEROS_TEST_USERNAME");
        var service = Setting("KERBEROS_TEST_SERVICE");
        var keytab = Keytab.Load(Setting("KERBEROS_TEST_SERVICE_KEYTAB"));
        KerberosConfiguration configuration = new KerberosConfiguration
        {
            Defaults = new KerberosLibraryDefaults { DefaultRealm = realm, UdpPreferenceLimit = 1 },
            Realms = [new KerberosRealmConfiguration(realm) { Kdcs = [Setting("KERBEROS_TEST_KDC")] }]
        };
        var client = KerberosClient.WithPassword(username, realm, Setting("KERBEROS_TEST_PASSWORD"), configuration);
        return (client, keytab, service, username);
    }

    private static async Task CheckAdapterRejectionsAsync(Keytab keytab, KerberosServiceOptions options, GoFixture fixture)
    {
        var adapter = KerberosAuthentication.CreateFactory(keytab, options)();
        await CheckAdapterRejectionAsync(adapter, [0xde, 0xad, 0xbe, 0xef], "garbage token");
        await CheckAdapterRejectionAsync(adapter, [], "empty token");
        await CheckAdapterRejectionAsync(adapter, fixture.NtlmToken, "NTLM SPNEGO token");

        // Match the upstream integrity test's change to a wrapped synthetic AP request.
        var exchange = fixture.Exchanges[0];
        var tampered = exchange.Token.ToArray();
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
            var accepted = await adapter.AcceptAsync(token);
            if (accepted.SessionKey is not null)
                CryptographicOperations.ZeroMemory(accepted.SessionKey);
        }
        catch (LogonFailedException)
        {
            return;
        }
        throw new InvalidOperationException($"Kerberos SMB adapter accepted the {name}.");
    }

    private sealed record GoFixture
    {
        public byte[] Keytab { get; init; }
        public byte[] ExpiryToken { get; init; }
        public byte[] NtlmToken { get; init; }
        public DateTimeOffset Now { get; init; }
        public DateTimeOffset End { get; init; }
        public GoExchange[] Exchanges { get; init; }

        public GoFixture(
            byte[] Keytab,
            byte[] ExpiryToken,
            byte[] NtlmToken,
            DateTimeOffset Now,
            DateTimeOffset End,
            GoExchange[] Exchanges)
        {
            this.Keytab = Keytab;
            this.ExpiryToken = ExpiryToken;
            this.NtlmToken = NtlmToken;
            this.Now = Now;
            this.End = End;
            this.Exchanges = Exchanges;
        }

        public void Deconstruct(
            out byte[] Keytab,
            out byte[] ExpiryToken,
            out byte[] NtlmToken,
            out DateTimeOffset Now,
            out DateTimeOffset End,
            out GoExchange[] Exchanges)
        {
            Keytab = this.Keytab;
            ExpiryToken = this.ExpiryToken;
            NtlmToken = this.NtlmToken;
            Now = this.Now;
            End = this.End;
            Exchanges = this.Exchanges;
        }
    }

    private sealed record GoExchange
    {
        public string Name { get; init; }
        public string Username { get; init; }
        public string Realm { get; init; }
        public byte[] Token { get; init; }
        public byte[] Response { get; init; }
        public byte[] SessionKey { get; init; }

        public GoExchange(string Name, string Username, string Realm, byte[] Token, byte[] Response, byte[] SessionKey)
        {
            this.Name = Name;
            this.Username = Username;
            this.Realm = Realm;
            this.Token = Token;
            this.Response = Response;
            this.SessionKey = SessionKey;
        }

        public void Deconstruct(
            out string Name,
            out string Username,
            out string Realm,
            out byte[] Token,
            out byte[] Response,
            out byte[] SessionKey)
        {
            Name = this.Name;
            Username = this.Username;
            Realm = this.Realm;
            Token = this.Token;
            Response = this.Response;
            SessionKey = this.SessionKey;
        }
    }

    private sealed class TestClock : TimeProvider
    {
        private DateTimeOffset _now;

        public TestClock(DateTimeOffset now)
        {
            _now = now;
        }

        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan elapsed) => _now += elapsed;
    }
}
