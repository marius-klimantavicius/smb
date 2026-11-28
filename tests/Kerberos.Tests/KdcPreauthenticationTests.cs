using System.Formats.Asn1;
using System.Text;
using Smb.Kerberos;
using static Smb.Kerberos.KerberosIana.PreauthenticationType;

public static class KdcPreauthenticationTests
{
    private const string Realm = "PA.TEST";

    [Fact]
    public static async Task MatchesPinnedPreauthenticationExchangeAsync()
    {
        var reference = Path.Combine(AppContext.BaseDirectory, "Reference");
        var fixtures = File.ReadLines(Path.Combine(reference, "kdc-preauthentication.txt")).Select(line => line.Split(' ', 3))
            .ToDictionary(fields => (Model: fields[0], Presence: fields[1]), fields => Convert.FromHexString(fields[2]));

        foreach (var (key, encoded) in fixtures)
        {
            var (model, presence) = key;
            var absent = fixtures[(model, "absent")];
            var empty = fixtures[(model, "empty")];
            switch (model)
            {
                case "as-request" or "tgs-request":
                    var request = KdcRequest.Decode(encoded);
                    VerifyPresence(presence, request.HasPreauthentication, request.Preauthentication);
                    EqualBytes(encoded, request.Encode(), model);
                    EqualBytes(absent, (request with { Preauthentication = null }).Encode(), model);
                    EqualBytes(empty, (request with { Preauthentication = [] }).Encode(), model);
                    break;

                case "as-reply" or "tgs-reply":
                    var reply = KdcReply.Decode(encoded);
                    VerifyPresence(presence, reply.HasPreauthentication, reply.Preauthentication);
                    EqualBytes(encoded, reply.Encode(), model);
                    EqualBytes(absent, (reply with { Preauthentication = null }).Encode(), model);
                    EqualBytes(empty, (reply with { Preauthentication = [] }).Encode(), model);
                    break;

                case "encrypted-reply-part":
                    var part = KdcReplyPart.Decode(encoded);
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
        await using var client = KerberosClient.WithPassword("alice", Realm, "unused", configuration, options);
        var passwordService = new PrincipalName(PrincipalNameType.Principal, "kadmin/changepw");
        var asRequest = client.CreateAsRequest(passwordService);
        var tgsRequest = client.CreateTgsRequest(passwordService, Realm);
        EqualBytes(fixtures[("as-request", "empty")], Normalize(asRequest).Encode(), "AS request factory");
        EqualBytes(fixtures[("tgs-request", "absent")], Normalize(tgsRequest).Encode(), "TGS request before AP-REQ");

        await CaptureAsync(client.LoginAsync());

        var initial = transport.Requests.Single();
        VerifyPresence("empty", initial.HasPreauthentication, initial.Preauthentication);

        await CaptureAsync(client.AsExchangeAsync(asRequest with { Preauthentication = null }));

        var omitted = transport.Requests[1];
        VerifyPresence("absent", omitted.HasPreauthentication, omitted.Preauthentication);

        await using var fastClient = KerberosClient.WithPassword("alice", Realm, "unused", configuration, options with { DisablePaFxFast = false });
        await CaptureAsync(fastClient.LoginAsync());

        var fast = transport.Requests[2];
        if (!fast.HasPreauthentication || fast.Preauthentication.Single().Type != PA_REQ_ENC_PA_REP)
            throw new InvalidOperationException("Expected the AS exchange to include FAST negotiation.");

        var cache = CredentialCache.Decode(Convert.FromHexString(File.ReadAllText(Path.Combine(reference, "ccache.hex")).Trim()));
        var cacheRealm = cache.DefaultPrincipal.Realm;
        var tgt = new PrincipalName(PrincipalNameType.ServiceInstance, $"krbtgt/{cacheRealm}");
        var clock = new FixedClock(cache.GetEntry(tgt)!.StartTime);
        await using var cachedClient = KerberosClient.FromCredentialCache(cache, configuration, options with { TimeProvider = clock });
        await CaptureAsync(cachedClient.TgsExchangeAsync(cachedClient.CreateTgsRequest(passwordService, cacheRealm)));

        var ticketGranting = transport.Requests[3];
        if (!ticketGranting.HasPreauthentication || ticketGranting.Preauthentication is not [var pa] || pa.Type != PA_TGS_REQ || !ApplicationRequest.Decode(pa.Value).Ticket.Service.Matches(tgt))
            throw new InvalidOperationException("Expected the TGS exchange to include an AP-REQ using the cached ticket.");
    }

    [Fact]
    public static void MatchesPinnedEncryptionTypeInfo()
    {
        var reference = Path.Combine(AppContext.BaseDirectory, "Reference");
        var fixtures = File.ReadLines(Path.Combine(reference, "etype-info.txt")).Select(line => line.Split(' ', 2)).ToDictionary(fields => fields[0], fields => Convert.FromHexString(fields[1]));

        const string ascii = "EXAMPLE.TESTalice";
        const string unicode = "EXAMPLE.TESTŽąsis💡";
        byte[]?[] salts = [Encoding.UTF8.GetBytes(ascii), Encoding.UTF8.GetBytes(unicode), [0, 255], null, []];
        byte[]?[] parameters = [[0, 0, 16, 0], [128, 0, 255], [], null, null];
        EncryptionType[] infoTypes = [(EncryptionType)16, (EncryptionType)17, (EncryptionType)16, (EncryptionType)18, (EncryptionType)(-1)];
        EncryptionType[] info2Types = [(EncryptionType)17, (EncryptionType)18, (EncryptionType)17, (EncryptionType)16, (EncryptionType)(-1)];

        var info = EncryptionTypeInfoEntry.DecodeSequence(fixtures["info"]);
        var info2 = EncryptionTypeInfo2Entry.DecodeSequence(fixtures["info2"]);
        var paInfo = new PreauthenticationData(PA_ETYPE_INFO, fixtures["info"]).DecodeEncryptionTypes();
        var paInfo2 = new PreauthenticationData(PA_ETYPE_INFO2, fixtures["info2"]).DecodeEncryptionTypes();
        if (info.Count != salts.Length || info2.Count != salts.Length || paInfo.Count != salts.Length || paInfo2.Count != salts.Length)
            throw new InvalidOperationException("Unexpected ETYPE-INFO sequence length.");

        for (var index = 0; index < salts.Length; index++)
        {
            var infoDer = fixtures[$"info-{index}"];
            var info2Der = fixtures[$"info2-{index}"];
            var entry = EncryptionTypeInfoEntry.Decode(infoDer);
            var entry2 = EncryptionTypeInfo2Entry.Decode(info2Der);
            var salt = salts[index];
            var text = salt is null ? null : Encoding.UTF8.GetString(salt);

            if (entry.Type != infoTypes[index] || paInfo[index].Type != entry.Type || entry.SaltText != text || paInfo[index].Salt != text || paInfo[index].Parameters is not null || paInfo[index].Iterations is not null)
                throw new InvalidOperationException("Unexpected ETYPE-INFO entry values.");

            VerifyBytes(salt, AsOptionalMemory(entry.Salt), "ETYPE-INFO OCTET STRING");
            VerifyBytes(salt, paInfo[index].SaltBytes, "PA-ETYPE-INFO salt bytes");
            EqualBytes(infoDer, entry.Encode(), "standalone ETYPE-INFO entry");
            EqualBytes(infoDer, info[index].Encode(), "ordered ETYPE-INFO entry");
            EqualBytes(infoDer, new EncryptionTypeInfoEntry(infoTypes[index], salt).Encode(), "constructed ETYPE-INFO entry");

            if (entry2.Type != info2Types[index] || paInfo2[index].Type != entry2.Type || entry2.Salt != text || paInfo2[index].Salt != text || paInfo2[index].Iterations != (index == 0 ? 4096u : null))
                throw new InvalidOperationException("Unexpected ETYPE-INFO2 entry values.");

            VerifyBytes(salt, entry2.SaltBytes, "ETYPE-INFO2 GeneralString");
            VerifyBytes(salt, paInfo2[index].SaltBytes, "PA-ETYPE-INFO2 salt bytes");
            VerifyBytes(parameters[index], AsOptionalMemory(entry2.Parameters), "ETYPE-INFO2 parameters");
            VerifyBytes(parameters[index], AsOptionalMemory(paInfo2[index].Parameters), "PA-ETYPE-INFO2 parameters");
            EqualBytes(info2Der, entry2.Encode(), "standalone ETYPE-INFO2 entry");
            EqualBytes(info2Der, info2[index].Encode(), "ordered ETYPE-INFO2 entry");
            if (index != 2)
                EqualBytes(info2Der, new EncryptionTypeInfo2Entry(info2Types[index], text, parameters[index]).Encode(), "constructed ETYPE-INFO2 entry");
        }

        EqualBytes(fixtures["info"], EncryptionTypeInfoEntry.EncodeSequence(info), "ETYPE-INFO sequence");
        EqualBytes(fixtures["info2"], EncryptionTypeInfo2Entry.EncodeSequence(info2), "ETYPE-INFO2 sequence");

        var typed = new PreauthenticationData(PA_ETYPE_INFO, [.. fixtures["info"], 0xff]);
        var typed2 = new PreauthenticationData(PA_ETYPE_INFO2, [.. fixtures["info2"], 0xff]);
        EqualBytes(fixtures["info"], EncryptionTypeInfoEntry.EncodeSequence(typed.GetETypeInfo()), "typed ETYPE-INFO");
        EqualBytes(fixtures["info2"], EncryptionTypeInfo2Entry.EncodeSequence(typed2.GetETypeInfo2()), "typed ETYPE-INFO2");
        if ((typed with { Value = [0x30, 0] }).GetETypeInfo().Count != 0 || (typed2 with { Value = [0x30, 0] }).GetETypeInfo2().Count != 0)
            throw new InvalidOperationException("Expected empty typed hint lists.");

        ExpectThrows<InvalidOperationException>(() => (typed with { Value = [] }).GetETypeInfo2());
        ExpectThrows<InvalidOperationException>(() => (typed2 with { Value = [] }).GetETypeInfo());
        ExpectThrows<AsnContentException>(() => (typed with { Value = [0x30, 1] }).GetETypeInfo());
        ExpectThrows<AsnContentException>(() => (typed2 with { Value = [0x30, 1] }).GetETypeInfo2());
        ExpectThrows<AsnContentException>(() => typed.DecodeEncryptionTypes());
        PreauthenticationData[] hints = [typed, typed, typed2];
        if (!PreauthenticationData.ContainsType(hints, typed2.Type) || PreauthenticationData.ContainsType(hints, -1) || PreauthenticationData.ContainsType(null, 0) || PreauthenticationData.ContainsType([], 0))
            throw new InvalidOperationException("Unexpected PA-DATA type lookup result.");

        EqualBytes([0x30, 0], EncryptionTypeInfoEntry.EncodeSequence([]), "empty ETYPE-INFO sequence");
        EqualBytes([0x30, 0], EncryptionTypeInfo2Entry.EncodeSequence([]), "empty ETYPE-INFO2 sequence");
        if (paInfo[0] != new EncryptionTypeInfo(infoTypes[0], ascii, null))
            throw new InvalidOperationException("Expected the PA-ETYPE-INFO text projection to retain its record equality.");

        var changed = info2[2] with { Salt = ascii };
        EqualBytes(new EncryptionTypeInfo2Entry(info2[2].Type, ascii, []).Encode(), changed.Encode(), "replaced ETYPE-INFO2 salt");
        ExpectThrows<AsnContentException>(() => EncryptionTypeInfoEntry.Decode(fixtures["info2-0"]));
        ExpectThrows<AsnContentException>(() => EncryptionTypeInfo2Entry.Decode(fixtures["info-0"]));
        ExpectThrows<AsnContentException>(() => EncryptionTypeInfoEntry.DecodeSequence(new byte[] { 0x30, 0, 0x30, 0 }));
        ExpectThrows<InvalidOperationException>(() => new PreauthenticationData(PA_ENC_TIMESTAMP, fixtures["info"]).DecodeEncryptionTypes());
    }

    private static ReadOnlyMemory<byte>? AsOptionalMemory(byte[]? value) => value is null ? (ReadOnlyMemory<byte>?)null : new ReadOnlyMemory<byte>(value);

    private static void VerifyBytes(byte[]? expected, ReadOnlyMemory<byte>? actual, string name)
    {
        if ((expected is null) != (actual is null) || (expected is not null && !expected.AsSpan().SequenceEqual(actual.GetValueOrDefault().Span)))
            throw new InvalidOperationException($"Unexpected presence or bytes for {name}.");
    }

    private static void ExpectThrows<T>(Action action)
        where T : Exception
    {
        try
        {
            action();
        }
        catch (T)
        {
            return;
        }

        throw new InvalidOperationException($"Expected {typeof(T).Name}.");
    }

    private static KdcRequest Normalize(KdcRequest request) => request with { Body = request.Body with { Till = new DateTimeOffset(2025, 1, 2, 3, 4, 5, TimeSpan.Zero), Nonce = 42 } };

    private static void VerifyPresence(string presence, bool present, IReadOnlyList<PreauthenticationData> data)
    {
        if (present != (presence != "absent") || data.Count != (presence == "populated" ? 3 : 0))
            throw new InvalidOperationException($"Unexpected PA-DATA for the {presence} case.");
        if (presence != "populated")
            return;
        if (data[0].Type != 16501 || data[1].Type != 16500 || data[2].Type != 16501 || data[1].Value.Length != 0)
            throw new InvalidOperationException("Unexpected PA-DATA entries.");

        EqualBytes([0x01, 0x80, 0xff], data[0].Value, "PA-DATA value");
        EqualBytes([0x00, 0x42], data[2].Value, "repeated PA-DATA type value");
    }

    private static void EqualBytes(byte[] expected, byte[] actual, string name)
    {
        if (!expected.AsSpan().SequenceEqual(actual))
            throw new InvalidOperationException($"Unexpected DER for {name}. Expected {Convert.ToHexString(expected)}, got {Convert.ToHexString(actual)}.");
    }

    private static async Task CaptureAsync(Task exchange)
    {
        try
        {
            await exchange;
        }
        catch (KerberosException exception) when (exception.Code == KerberosErrorCode.ClientPrincipalUnknown)
        {
            return;
        }

        throw new InvalidOperationException("Expected the fixture KDC to stop the exchange.");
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
