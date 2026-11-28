using System.Net;
using Smb.Kerberos;
using CredentialCache = Smb.Kerberos.CredentialCache;
using static Smb.Kerberos.KerberosIana.FlagIndex;
using static Smb.Kerberos.KerberosIana.PreauthenticationType;

public static class TgsReferralTests
{
    private const string ReferralRealm = "REFERRAL.TEST";
    private static readonly PrincipalName Service = new PrincipalName(PrincipalNameType.Principal, "HTTP/referral.fixture");
    private static readonly TimeSpan ReferralDelay = TimeSpan.FromSeconds(37);
    private static readonly EncryptionKey ReferralKey = new EncryptionKey(EncryptionType.Aes128CtsHmacSha1, "0123456789abcdef"u8.ToArray());
    private static readonly EncryptionKey ServiceKey = new EncryptionKey(EncryptionType.Aes128CtsHmacSha1, "fedcba9876543210"u8.ToArray());

    [Fact]
    public static async Task FollowsCrossRealmReferralsAsync()
    {
        var cache = KerberosTestFixtures.Cache();
        var home = cache.DefaultPrincipal.Realm;
        var tgt = cache.GetEntry(new PrincipalName(PrincipalNameType.ServiceInstance, $"krbtgt/{home}"))!;
        var config = KerberosConfiguration.Parse("""
            [libdefaults]
            ticket_lifetime = 1h
            renew_lifetime = 2h
            forwardable = true
            canonicalize = true
            noaddresses = true
            default_tgs_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96
            """);
        await CheckOrdinaryReferralAsync(cache, config, tgt);
        await CheckUserToUserReferralAsync(cache, config, tgt);
    }

    private static async Task CheckOrdinaryReferralAsync(CredentialCache cache, KerberosConfiguration config, CredentialCacheEntry tgt)
    {
        var now = tgt.StartTime.AddMinutes(1);
        var transport = new ReferralTransport(tgt, now);
        await using var client = KerberosClient.FromCredentialCache(cache, config,
            new KerberosClientOptions { AutoRenewTickets = false, TimeProvider = transport.Clock, Transport = transport });
        var template = client.CreateTgsRequest(Service, client.Realm, renewal: true);
        var pacRequest = new PreauthenticationData(PA_PAC_REQUEST, [0x30, 5, 0xa0, 3, 1, 1, 0xff]);
        var source = template with
        {
            Body = template.Body with
            {
                Client = client.Principal with { Type = PrincipalNameType.ServiceInstance },
                Options = default(KerberosFlags).With(Proxiable).With(PostDated),
                From = now.AddMinutes(2),
                Till = now.AddHours(9),
                RenewUntil = now.AddHours(12),
                Nonce = int.MaxValue,
                EncryptionTypes = [EncryptionType.Aes128CtsHmacSha1],
                Addresses = [HostAddress.FromIpAddress(IPAddress.Parse("192.0.2.10"))],
            },
            Preauthentication = [pacRequest],
        };

        var exchange = await client.TgsExchangeAsync(source);
        if (transport.Requests is not [var first, var second])
            throw new InvalidOperationException("Expected an ordinary TGS request and one referral request.");
        if (!first.Body.Encode().AsSpan().SequenceEqual(source.Body.Encode()) ||
            first.Preauthentication is not [_, var pac] || !pac.Encode().AsSpan().SequenceEqual(pacRequest.Encode()))
            throw new InvalidOperationException("The first TGS request must transmit the caller's body and PAC request.");

        var reference = File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "tgs-referral.txt"))
            .Select(line => line.Split(' ', 2))
            .ToDictionary(fields => fields[0], fields => Convert.FromHexString(fields[1]));
        var epoch = new DateTimeOffset(2025, 1, 2, 3, 4, 5, TimeSpan.Zero);
        CompareBody("source", first.Body, first.Body.Nonce);
        CompareBody("referral", second.Body, 42);
        if (second.Body.Nonce >= int.MaxValue || second.Preauthentication.Count != 1 ||
            !exchange.Request.Renewal || !exchange.Request.Encode().AsSpan().SequenceEqual(second.Encode()))
            throw new InvalidOperationException("The final exchange must return the fresh referral request and its renewal metadata.");
        if (exchange.ReplyMetadata is not { } metadata || metadata.Nonce != second.Body.Nonce ||
            metadata.ServiceRealm != ReferralRealm || !metadata.Service.Matches(Service) ||
            !metadata.HasPreauthentication || metadata.Preauthentication is not [{ Type: 16500, Value: [2] }])
            throw new InvalidOperationException("The exchange must return metadata from the final referral reply.");
        if (!exchange.Reply.Encode().AsSpan().SequenceEqual(transport.LastReply) ||
            await client.GetCachedTicketAsync(Service.ToString()) is not { } cached ||
            !cached.Ticket.Encode().AsSpan().SequenceEqual(exchange.Reply.Ticket.Encode()) ||
            cached.SessionKey.Type != ServiceKey.Type || !cached.SessionKey.Value.AsSpan().SequenceEqual(ServiceKey.Value))
            throw new InvalidOperationException("The final exchange must return and cache the referred service ticket and key.");

        void CompareBody(string name, KdcRequestBody body, uint normalizedNonce)
        {
            var offset = epoch - now;
            var normalized = (body with
            {
                From = body.From?.Add(offset), Till = body.Till.Add(offset),
                RenewUntil = body.RenewUntil?.Add(offset), Nonce = normalizedNonce,
            }).Encode();
            if (!normalized.AsSpan().SequenceEqual(reference[name]))
                throw new InvalidOperationException($"The {name} TGS request body differs from the pinned Go exchange. Got {Convert.ToHexString(normalized)}.");
        }
    }

    private static async Task CheckUserToUserReferralAsync(CredentialCache cache, KerberosConfiguration config, CredentialCacheEntry tgt)
    {
        var transport = new ReferralTransport(tgt, tgt.StartTime.AddMinutes(1));
        await using var client = KerberosClient.FromCredentialCache(cache, config,
            new KerberosClientOptions { AutoRenewTickets = false, TimeProvider = transport.Clock, Transport = transport });
        var verifyingTicket = new Ticket(5, "VERIFYING.TEST",
            new PrincipalName(PrincipalNameType.ServiceInstance, "krbtgt/VERIFYING.TEST"), new EncryptedData(ReferralKey.Type, 1, [4, 5, 6]));

        var result = await client.GetUserToUserTicketAsync(Service.ToString(), verifyingTicket);
        if (transport.Requests is not [var first, var second] ||
            first.Body.AdditionalTickets is not [var sent] || !sent.Encode().AsSpan().SequenceEqual(verifyingTicket.Encode()) ||
            !first.Body.Options.IsSet(EncTktInSkey) ||
            !(second.Body with { Realm = first.Body.Realm, Nonce = first.Body.Nonce }).Encode().AsSpan().SequenceEqual(first.Body.Encode()) ||
            result.Ticket.Realm != ReferralRealm || !result.Ticket.Service.Matches(Service) ||
            !result.SessionKey.Value.AsSpan().SequenceEqual(ServiceKey.Value))
            throw new InvalidOperationException("The user-to-user referral must carry its verifying ticket and return the service ticket.");
    }

    private sealed class ManualClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; }

        public ManualClock(DateTimeOffset now)
        {
            Now = now;
        }
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class ReferralTransport : IKdcTransport
    {
        private readonly CredentialCacheEntry _tgt;

        internal ManualClock Clock { get; }
        internal List<KdcRequest> Requests { get; }
        internal byte[] LastReply { get; private set; }

        public ReferralTransport(CredentialCacheEntry tgt, DateTimeOffset now)
        {
            _tgt = tgt;
            Clock = new ManualClock(now);
            Requests = [];
            LastReply = [];
        }

        public ValueTask<byte[]> ExchangeAsync(string realm, ReadOnlyMemory<byte> encoded, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var first = Requests.Count == 0;
            var home = _tgt.Client.Realm;
            var request = KdcRequest.Decode(encoded);
            if (Requests.Count >= 2 || request.Type != KdcRequestType.TicketGranting ||
                realm != (first ? home : ReferralRealm) || request.Body.Realm != realm ||
                request.Preauthentication.FirstOrDefault() is not { Type: PA_TGS_REQ } pa)
                throw new InvalidOperationException("Unexpected request to the TGS referral fixture.");

            var referral = new Ticket(5, home, new PrincipalName(PrincipalNameType.ServiceInstance, $"krbtgt/{ReferralRealm}"),
                new EncryptedData(ReferralKey.Type, 1, [1, 2, 3]));
            var requestKey = first ? _tgt.SessionKey : ReferralKey;
            var ap = ApplicationRequest.Decode(pa.Value);
            var authenticator = KerberosAuthenticator.Decode(KerberosCryptography.Decrypt(ap.Authenticator, requestKey, 7));
            if (!ap.Ticket.Encode().AsSpan().SequenceEqual(first ? _tgt.Ticket : referral.Encode()) ||
                !authenticator.Client.Matches(_tgt.Client.Principal) || authenticator.Realm != home ||
                authenticator.Checksum is not { } checksum ||
                !KerberosCryptography.VerifyChecksum(request.Body.Encode(), requestKey, 6, checksum))
                throw new InvalidOperationException("The TGS request did not authenticate the transmitted body with the expected ticket.");

            Requests.Add(request);
            var issued = first ? referral : new Ticket(5, realm, Service, new EncryptedData(ServiceKey.Type, 1, [7, 8, 9]));
            var authTime = Clock.Now.AddSeconds(-1);
            var part = new KdcReplyPart(first ? ReferralKey : ServiceKey, request.Body.Nonce, default, authTime,
                authTime.AddHours(1), realm, issued.Service)
            {
                ApplicationTag = 26,
                Preauthentication = [new PreauthenticationData(16500, [first ? (byte)1 : (byte)2])],
            };
            var reply = new KdcReply(request.Type, home, _tgt.Client.Principal, issued,
                KerberosCryptography.Encrypt(part.Encode(), requestKey, 8));
            if (first)
                Clock.Now += ReferralDelay;
            LastReply = reply.Encode();
            return ValueTask.FromResult(LastReply);
        }
    }
}
