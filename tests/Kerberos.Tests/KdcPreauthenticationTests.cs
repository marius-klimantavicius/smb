using Smb.Kerberos;
using static Smb.Kerberos.KerberosIana.PreauthenticationType;

internal static class KdcPreauthenticationTests
{
    private const string Realm = "PA.TEST";

    internal static async Task RunAsync()
    {
        string reference = Path.Combine(AppContext.BaseDirectory, "Reference");
        var fixtures = File.ReadLines(Path.Combine(reference, "kdc-preauthentication.txt"))
            .Select(line => line.Split(' ', 3))
            .ToDictionary(fields => (Model: fields[0], Presence: fields[1]), fields => Convert.FromHexString(fields[2]));

        foreach (var (key, encoded) in fixtures)
        {
            var (model, presence) = key;
            byte[] absent = fixtures[(model, "absent")];
            byte[] empty = fixtures[(model, "empty")];
            switch (model)
            {
                case "as-request" or "tgs-request":
                    KdcRequest request = KdcRequest.Decode(encoded);
                    VerifyPresence(presence, request.HasPreauthentication, request.Preauthentication);
                    EqualBytes(encoded, request.Encode(), model);
                    EqualBytes(absent, (request with { Preauthentication = null }).Encode(), model);
                    EqualBytes(empty, (request with { Preauthentication = [] }).Encode(), model);
                    break;
                case "as-reply" or "tgs-reply":
                    KdcReply reply = KdcReply.Decode(encoded);
                    VerifyPresence(presence, reply.HasPreauthentication, reply.Preauthentication);
                    EqualBytes(encoded, reply.Encode(), model);
                    EqualBytes(absent, (reply with { Preauthentication = null }).Encode(), model);
                    EqualBytes(empty, (reply with { Preauthentication = [] }).Encode(), model);
                    break;
                case "encrypted-reply-part":
                    KdcReplyPart part = KdcReplyPart.Decode(encoded);
                    VerifyPresence(presence, part.HasPreauthentication, part.Preauthentication);
                    EqualBytes(encoded, part.Encode(), model);
                    EqualBytes(absent, (part with { Preauthentication = null }).Encode(), model);
                    EqualBytes(empty, (part with { Preauthentication = [] }).Encode(), model);
                    break;
                default:
                    throw new InvalidOperationException($"Unknown PA-DATA fixture model {model}.");
            }
        }

        var configuration = KerberosConfiguration.Parse("""
            [libdefaults]
            default_tkt_enctypes = aes128-cts-hmac-sha1-96
            default_tgs_enctypes = aes128-cts-hmac-sha1-96
            """);
        var transport = new CapturingTransport();
        var options = new KerberosClientOptions { AutoRenewTickets = false, DisablePaFxFast = true, Transport = transport };
        using var client = KerberosClient.WithPassword("alice", Realm, "unused", configuration, options);
        var passwordService = new PrincipalName(PrincipalNameType.Principal, "kadmin/changepw");
        KdcRequest asRequest = client.CreateAsRequest(passwordService);
        KdcRequest tgsRequest = client.CreateTgsRequest(passwordService, Realm);
        EqualBytes(fixtures[("as-request", "empty")], Normalize(asRequest).Encode(), "AS request factory");
        EqualBytes(fixtures[("tgs-request", "absent")], Normalize(tgsRequest).Encode(), "TGS request before AP-REQ");

        await CaptureAsync(client.LoginAsync());
        KdcRequest initial = transport.Requests.Single();
        VerifyPresence("empty", initial.HasPreauthentication, initial.Preauthentication);

        await CaptureAsync(client.AsExchangeAsync(asRequest with { Preauthentication = null }));
        KdcRequest omitted = transport.Requests[1];
        VerifyPresence("absent", omitted.HasPreauthentication, omitted.Preauthentication);

        using var fastClient = KerberosClient.WithPassword("alice", Realm, "unused", configuration, options with { DisablePaFxFast = false });
        await CaptureAsync(fastClient.LoginAsync());
        KdcRequest fast = transport.Requests[2];
        if (!fast.HasPreauthentication || fast.Preauthentication.Single().Type != PA_REQ_ENC_PA_REP)
            throw new InvalidOperationException("Expected the AS exchange to include FAST negotiation.");

        var cache = CredentialCache.Decode(Convert.FromHexString(File.ReadAllText(Path.Combine(reference, "ccache.hex")).Trim()));
        string cacheRealm = cache.DefaultPrincipal.Realm;
        var tgt = new PrincipalName(PrincipalNameType.ServiceInstance, $"krbtgt/{cacheRealm}");
        var clock = new FixedClock(cache.GetEntry(tgt)!.StartTime);
        using var cachedClient = KerberosClient.FromCredentialCache(cache, configuration, options with { TimeProvider = clock });
        await CaptureAsync(cachedClient.TgsExchangeAsync(cachedClient.CreateTgsRequest(passwordService, cacheRealm)));
        KdcRequest ticketGranting = transport.Requests[3];
        if (!ticketGranting.HasPreauthentication || ticketGranting.Preauthentication is not [var pa] ||
            pa.Type != PA_TGS_REQ || !ApplicationRequest.Decode(pa.Value).Ticket.Service.Matches(tgt))
            throw new InvalidOperationException("Expected the TGS exchange to include an AP-REQ using the cached ticket.");
    }

    private static KdcRequest Normalize(KdcRequest request)
        => request with { Body = request.Body with { Till = new(2025, 1, 2, 3, 4, 5, TimeSpan.Zero), Nonce = 42 } };

    private static void VerifyPresence(string presence, bool present, IReadOnlyList<PreauthenticationData> data)
    {
        if (present != (presence != "absent") || data.Count != (presence == "populated" ? 2 : 0))
            throw new InvalidOperationException($"Unexpected PA-DATA for the {presence} case.");
        if (presence != "populated")
            return;
        if (data[0].Type != 16500 || data[1].Type != 16501 || data[1].Value.Length != 0)
            throw new InvalidOperationException("Unexpected PA-DATA entries.");
        EqualBytes([0x01, 0x80, 0xff], data[0].Value, "PA-DATA value");
    }

    private static void EqualBytes(byte[] expected, byte[] actual, string name)
    {
        if (!expected.AsSpan().SequenceEqual(actual))
            throw new InvalidOperationException($"Unexpected DER for {name}. Expected {Convert.ToHexString(expected)}, got {Convert.ToHexString(actual)}.");
    }

    private static async Task CaptureAsync(Task exchange)
    {
        try { await exchange; }
        catch (KerberosException exception) when (exception.Code == KerberosErrorCode.ClientPrincipalUnknown) { return; }
        throw new InvalidOperationException("Expected the fixture KDC to stop the exchange.");
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed class CapturingTransport : IKdcTransport
    {
        internal List<KdcRequest> Requests { get; } = [];

        public ValueTask<byte[]> ExchangeAsync(string realm, ReadOnlyMemory<byte> request, CancellationToken cancellationToken)
        {
            Requests.Add(KdcRequest.Decode(request));
            throw new KerberosException(KerberosErrorCode.ClientPrincipalUnknown, "Fixture KDC stopped after receiving the request.");
        }
    }
}
