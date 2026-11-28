using Smb.Kerberos;
using static Smb.Kerberos.KerberosIana.FlagIndex;

public static class KdcRenewalTests
{
    private const string ReferralRealm = "REFERRAL.TEST";

    [Fact]
    public static async Task RenewsAndRefreshesCachedCredentialsAsync()
    {
        var cache = KerberosTestFixtures.Cache();
        var reference = File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "kdc-renewal.txt"))
            .Select(line => line.Split(' ', 2))
            .ToDictionary(fields => fields[0], fields => Convert.FromHexString(fields[1]));
        var realm = cache.DefaultPrincipal.Realm;
        var service = new PrincipalName(PrincipalNameType.Principal, "HTTP/host.test.gokrb5");
        var serviceEntry = cache.GetEntry(service)!;
        var tgtEntry = cache.GetEntry(new PrincipalName(PrincipalNameType.ServiceInstance, $"krbtgt/{realm}"))!;
        var now = serviceEntry.StartTime.AddMinutes(1);
        var config = KerberosConfiguration.Parse("""
            [libdefaults]
            default_tgs_enctypes = aes128-cts-hmac-sha1-96
            """);

        await CheckConfiguredLifetimesAsync();

        foreach (var wireRenewal in new[] { false, true })
        {
            var transport = new ReferralTransport(now, wireRenewal ? serviceEntry : tgtEntry);
            await using var client = KerberosClient.FromCredentialCache(cache, config,
                new KerberosClientOptions { AutoRenewTickets = false, TimeProvider = new FixedClock(now), Transport = transport });
            var original = client.CreateTgsRequest(service, realm, renewal: wireRenewal);
            CheckState(original, wireRenewal, wireRenewal);
            CompareWire(original, "home", wireRenewal);

            var encoded = original.Encode();
            var decoded = KdcRequest.Decode(encoded);
            CheckState(decoded, metadata: false, wireRenewal);
            var referralRenewal = !wireRenewal;
            var copied = original with { Renewal = referralRenewal };
            CheckState(copied with { Body = copied.Body with { Nonce = 42 } }, referralRenewal, wireRenewal);
            if (original.Renewal != wireRenewal || !encoded.AsSpan().SequenceEqual(copied.Encode()))
                throw new InvalidOperationException("Copying TGS renewal metadata changed the original request or its DER.");

            var exchange = await client.TgsExchangeAsync(wireRenewal ? decoded : copied);
            if (transport.Requests is not [var first, var second])
                throw new InvalidOperationException("Expected one TGS referral.");
            CheckState(first, metadata: false, wireRenewal);
            CheckState(second, metadata: false, referralRenewal);
            CheckState(exchange.Request, referralRenewal, referralRenewal);
            CompareWire(first, "home", wireRenewal);
            CompareWire(second, "referral", referralRenewal);
        }

        async Task CheckConfiguredLifetimesAsync()
        {
            (string Input, bool AsRenewable, TimeSpan? TgsLifetime)[] cases =
            [
                ("-1h", true, null),
                ("-1ns", true, null),
                ("0", false, null),
                ("+1ns", true, TimeSpan.Zero),
                ("30m", true, TimeSpan.FromMinutes(30)),
                ("3h", true, TimeSpan.FromHours(3)),
            ];
            var clock = new FixedClock(now);
            foreach (var (input, asRenewable, tgsLifetime) in cases)
            {
                var configured = KerberosConfiguration.Parse($"""
                    [libdefaults]
                    default_tgs_enctypes = aes128-cts-hmac-sha1-96
                    renew_lifetime = {input}
                    """);
                var asRequest = KdcRequest.CreateAsRequest(realm, configured, cache.DefaultPrincipal.Principal, service, clock);
                CheckBody(KdcRequest.Decode(asRequest.Encode()).Body, $"AS, {input}",
                    new KerberosFlags(0x10).With(Renewable, asRenewable), asRenewable ? now.AddHours(48) : null);

                foreach (var renewal in new[] { false, true })
                {
                    var transport = new ReferralTransport(now, renewal ? serviceEntry : tgtEntry);
                    await using var client = KerberosClient.FromCredentialCache(cache, configured,
                        new KerberosClientOptions { AutoRenewTickets = false, TimeProvider = clock, Transport = transport });
                    var request = client.CreateTgsRequest(service, realm, renewal);
                    var flags = default(KerberosFlags).With(Renew, renewal).With(Renewable, renewal || tgsLifetime.HasValue);
                    DateTimeOffset? renewUntil = tgsLifetime is TimeSpan lifetime ? now.Add(lifetime) : null;
                    var context = $"TGS, {input}, renewal {renewal}";
                    CheckBody(KdcRequest.Decode(request.Encode()).Body, context, flags, renewUntil);

                    await client.TgsExchangeAsync(request);
                    if (transport.Requests is not [var first, var second])
                        throw new InvalidOperationException($"Expected one referral for {context}.");
                    CheckBody(first.Body, context, flags, renewUntil);
                    CheckBody(second.Body, $"{context}, referral", flags, renewUntil);
                }
            }
        }

        void CheckBody(KdcRequestBody body, string context, KerberosFlags flags, DateTimeOffset? renewUntil)
        {
            if (body.Options != flags || body.Till != now.AddDays(1) || body.RenewUntil != renewUntil)
                throw new InvalidOperationException($"Unexpected request flags or times for {context}.");
        }

        void CompareWire(KdcRequest request, string step, bool wireRenewal)
        {
            var normalized = request with
            {
                Body = request.Body with { Till = new DateTimeOffset(2025, 1, 2, 3, 4, 5, TimeSpan.Zero), Nonce = 42 },
                Preauthentication = null,
            };
            var name = $"{step}-{(wireRenewal ? "true" : "false")}";
            if (!reference[name].AsSpan().SequenceEqual(normalized.Encode()))
                throw new InvalidOperationException($"TGS request DER differs from gokrb5 for {name}.");
        }
    }

    private static void CheckState(KdcRequest request, bool metadata, bool wireRenewal)
    {
        if (request.Renewal != metadata || request.Body.Options.IsSet(Renew) != wireRenewal ||
            request.Body.Options.IsSet(Renewable) != wireRenewal)
            throw new InvalidOperationException($"Expected TGS renewal metadata {metadata} and wire flags {wireRenewal}.");
    }

    private sealed class FixedClock : TimeProvider
    {
        private readonly DateTimeOffset _now;

        public FixedClock(DateTimeOffset now)
        {
            _now = now;
        }

        public override DateTimeOffset GetUtcNow() => _now;
    }

    private sealed class ReferralTransport : IKdcTransport
    {
        private static readonly EncryptionKey ReferralKey = new EncryptionKey(EncryptionType.Aes128CtsHmacSha1, "0123456789abcdef"u8.ToArray());
        private static readonly EncryptionKey ServiceKey = new EncryptionKey(EncryptionType.Aes128CtsHmacSha1, "fedcba9876543210"u8.ToArray());

        private readonly DateTimeOffset _now;
        private readonly CredentialCacheEntry _initialEntry;
        internal List<KdcRequest> Requests { get; } = [];

        public ReferralTransport(DateTimeOffset now, CredentialCacheEntry initialEntry)
        {
            _now = now;
            _initialEntry = initialEntry;
        }

        public ValueTask<byte[]> ExchangeAsync(string realm, ReadOnlyMemory<byte> encoded, CancellationToken cancellationToken)
        {
            var request = KdcRequest.Decode(encoded);
            var first = Requests.Count == 0;
            Requests.Add(request);
            if (request.Type != KdcRequestType.TicketGranting || realm != (first ? _initialEntry.Client.Realm : ReferralRealm) ||
                request.Preauthentication is not [var pa] || pa.Type != KerberosIana.PreauthenticationType.PA_TGS_REQ)
                throw new InvalidOperationException("Unexpected request to the TGS referral fixture.");

            var replyKey = first ? _initialEntry.SessionKey : ReferralKey;
            var ap = ApplicationRequest.Decode(pa.Value);
            var authenticatorUsage = ap.Ticket.Service.Components[0] == "krbtgt" ? 7u : 11u;
            var authenticator = KerberosAuthenticator.Decode(
                KerberosCryptography.Decrypt(ap.Authenticator, replyKey, authenticatorUsage));
            if (authenticator.Checksum is not { } checksum || !KerberosCryptography.VerifyChecksum(request.Body.Encode(), replyKey, 6, checksum))
                throw new InvalidOperationException("The TGS authenticator checksum must cover the transmitted request body.");

            var service = first ? new PrincipalName(PrincipalNameType.ServiceInstance, $"krbtgt/{ReferralRealm}") : request.Body.Service!;
            var part = new KdcReplyPart(first ? ReferralKey : ServiceKey, request.Body.Nonce, default, _now,
                _now.AddHours(1), realm, service) { ApplicationTag = 26, RenewUntil = _now.AddHours(2) };
            var ticket = new Ticket(5, realm, service, new EncryptedData(ReferralKey.Type, 1, [1, 2, 3]));
            var reply = new KdcReply(request.Type, _initialEntry.Client.Realm, request.Body.Client!, ticket,
                KerberosCryptography.Encrypt(part.Encode(), replyKey, 8));
            return ValueTask.FromResult(reply.Encode());
        }
    }
}
