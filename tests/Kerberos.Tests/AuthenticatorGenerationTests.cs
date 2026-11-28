using System.Globalization;
using Smb.Kerberos;
using static Smb.Kerberos.KerberosIana.KeyUsage;

public static class AuthenticatorGenerationTests
{
    private const long MaxSequence = 0x3fffffff;

    [Fact]
    public static void ConstructsAndEncodesAuthenticators()
    {
        var time = new DateTimeOffset(2025, 1, 2, 3, 4, 5, TimeSpan.Zero);
        var principal = new PrincipalName(PrincipalNameType.Principal, "synthetic/user");
        var original = new KerberosAuthenticator("EXAMPLE.TEST", principal, time, 123456)
        {
            Checksum = new KerberosChecksum(7, [0x11]),
            Subkey = new EncryptionKey(EncryptionType.Aes128CtsHmacSha256, [0x42]),
            SequenceNumber = MaxSequence + 1,
            AuthorizationData = [new AuthorizationData(1, [0x22])],
        };
        var oldSubkey = original.Subkey!;
        var generate = original.GenerateSeqNumberAndSubKey;

        var instant = time.AddTicks(1234567);
        var clock = new FixedClock(instant);
        var created = KerberosAuthenticator.Create(original.Realm, principal, clock);
        if (created.SequenceNumber is < 0 or > MaxSequence || created.Subkey is not null ||
            created.Time != instant || created.Microseconds != original.Microseconds)
            throw new InvalidOperationException("Create produced unexpected authenticator fields.");
        var received = KerberosAuthenticator.Decode(created.Encode());
        if (received.Time != time || received.Microseconds != original.Microseconds)
            throw new InvalidOperationException("Expected whole seconds and separate microseconds on the wire.");

        var path = Path.Combine(AppContext.BaseDirectory, "Reference", "authenticator-generation.txt");
        foreach (var line in File.ReadLines(path))
        {
            var fields = line.Split('\t');
            var keyType = int.Parse(fields[0], CultureInfo.InvariantCulture);
            var keySize = int.Parse(fields[1], CultureInfo.InvariantCulture);
            var referenceSequence = long.Parse(fields[2], CultureInfo.InvariantCulture);
            var generated = generate(keyType, keySize);
            if (generated.SequenceNumber is < 0 or > MaxSequence || generated.Subkey is not { } subkey ||
                (int)subkey.Type != keyType || subkey.Value.Length != keySize)
                throw new InvalidOperationException("Unexpected generated authenticator sequence or subkey shape.");
            if (original.SequenceNumber != MaxSequence + 1 || original.Subkey != oldSubkey ||
                oldSubkey.Value[0] != 0x42 || (generated with { SequenceNumber = original.SequenceNumber, Subkey = oldSubkey }) != original)
                throw new InvalidOperationException("Generation changed the source authenticator or unrelated fields.");

            var encoded = generated.Encode();
            var decoded = KerberosAuthenticator.Decode(encoded);
            if (decoded.SequenceNumber != generated.SequenceNumber || decoded.Subkey is not { } decodedSubkey ||
                decodedSubkey.Type != subkey.Type || !decodedSubkey.Value.AsSpan().SequenceEqual(subkey.Value) ||
                !decoded.Encode().AsSpan().SequenceEqual(encoded))
                throw new InvalidOperationException("Generated authenticator fields changed after DER round trip.");

            var normalized = generated with { SequenceNumber = referenceSequence, Subkey = subkey with { Value = new byte[keySize] } };
            if (!normalized.Encode().AsSpan().SequenceEqual(Convert.FromHexString(fields[3])))
                throw new InvalidOperationException("Authenticator DER differs from the pinned Go encoding.");
        }

        VerifyAuthorizationData(new KerberosAuthenticator(original.Realm, principal, time, original.Microseconds));
        VerifyRequestDefaults(created, clock);
    }

    private static void VerifyAuthorizationData(KerberosAuthenticator template)
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Reference", "authenticator-authorization-data.txt");
        var fixtures = File.ReadLines(path).Select(line => line.Split('\t')).ToDictionary(fields => fields[0]);

        EqualDer(Convert.FromHexString(fixtures["absent"][1]), template.Encode(), "constructor default");
        Verify("absent", null);
        Verify("empty", []);
        Verify("populated", [new AuthorizationData(16500, [0x00, 0x80, 0xff]), new AuthorizationData(16501, [])]);

        void Verify(string name, IReadOnlyList<AuthorizationData>? data)
        {
            var before = Convert.FromHexString(fixtures[name][1]);
            var after = Convert.FromHexString(fixtures[name][2]);
            EqualDer(before, (template with { AuthorizationData = data }).Encode(), $"{name} initializer");

            var decoded = KerberosAuthenticator.Decode(before);
            EqualDer(after, decoded.Encode(), $"{name} round trip");
            var copy = decoded with { };
            EqualDer(after, copy.Encode(), $"{name} copy");
            CheckAuthorizationData(copy, data, name);

            var generated = KerberosAuthenticator.Decode(copy.GenerateSeqNumberAndSubKey(17, 16).Encode());
            CheckAuthorizationData(generated, data, $"{name} after subkey generation");
            EqualDer(Convert.FromHexString(fixtures["absent"][1]), (decoded with { AuthorizationData = null }).Encode(), $"{name} cleared");
            EqualDer(Convert.FromHexString(fixtures["empty"][1]), (decoded with { AuthorizationData = [] }).Encode(), $"{name} emptied");
        }
    }

    private static void VerifyRequestDefaults(KerberosAuthenticator created, TimeProvider clock)
    {
        const EncryptionType type = EncryptionType.Aes128CtsHmacSha1;
        var sessionKey = new EncryptionKey(type, new byte[16]);
        var service = new PrincipalName(PrincipalNameType.ServiceInstance, "HTTP/host.example.test");
        var ticket = new Ticket(5, created.Realm, service, new EncryptedData(type, 0, []));
        var apDer = ApplicationRequest.Create(ticket, sessionKey, created).Encode();
        var ap = ApplicationRequest.Decode(apDer);
        var apAuthenticator = KerberosAuthenticator.Decode(KerberosCryptography.Decrypt(ap.Authenticator, sessionKey, AP_REQ_AUTHENTICATOR));
        CheckAuthorizationData(apAuthenticator, null, "AP request default");

        var tgt = ticket with { Service = new PrincipalName(PrincipalNameType.ServiceInstance, $"krbtgt/{created.Realm}") };
        var tgs = KdcRequest.CreateTgsRequest(created.Realm, new KerberosConfiguration(), created.Client, tgt, sessionKey, service, clock: clock);
        var tgsAp = ApplicationRequest.Decode(KdcRequest.Decode(tgs.Encode()).Preauthentication.Single().Value);
        var tgsAuthenticator = KerberosAuthenticator.Decode(KerberosCryptography.Decrypt(tgsAp.Authenticator, sessionKey,
            TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR));
        CheckAuthorizationData(tgsAuthenticator, null, "TGS request default");
    }

    private static void CheckAuthorizationData(KerberosAuthenticator authenticator, IReadOnlyList<AuthorizationData>? expected, string name)
    {
        var actual = authenticator.AuthorizationData;
        if (authenticator.HasAuthorizationData != (expected is not null) || actual.Count != (expected?.Count ?? 0))
            throw new InvalidOperationException($"Unexpected authorization data presence or count for {name}.");
        if (expected is null)
            return;
        for (var index = 0; index < expected.Count; index++)
            if (actual[index].Type != expected[index].Type || !actual[index].Data.AsSpan().SequenceEqual(expected[index].Data))
                throw new InvalidOperationException($"Unexpected authorization data entry {index} for {name}.");
    }

    private static void EqualDer(byte[] expected, byte[] actual, string name)
    {
        if (!expected.AsSpan().SequenceEqual(actual))
            throw new InvalidOperationException($"Unexpected authorization data DER for {name}. Expected {Convert.ToHexString(expected)}, got {Convert.ToHexString(actual)}.");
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
}
