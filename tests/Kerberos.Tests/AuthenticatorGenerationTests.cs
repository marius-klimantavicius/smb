using System.Globalization;
using Smb.Kerberos;

internal static class AuthenticatorGenerationTests
{
    private const long MaxSequence = 0x3fffffff;

    internal static void Run()
    {
        var time = new DateTimeOffset(2025, 1, 2, 3, 4, 5, TimeSpan.Zero);
        var principal = new PrincipalName(PrincipalNameType.Principal, "synthetic/user");
        var original = new KerberosAuthenticator("EXAMPLE.TEST", principal, time, 123456)
        {
            Checksum = new(7, [0x11]),
            Subkey = new(EncryptionType.Aes128CtsHmacSha256, [0x42]),
            SequenceNumber = MaxSequence + 1,
            AuthorizationData = [new(1, [0x22])]
        };
        EncryptionKey oldSubkey = original.Subkey!;
        Func<int, int, KerberosAuthenticator> generate = original.GenerateSeqNumberAndSubKey;

        var instant = time.AddTicks(1234567);
        var created = KerberosAuthenticator.Create(original.Realm, principal, new FixedClock(instant));
        if (created.SequenceNumber is < 0 or > MaxSequence || created.Subkey is not null ||
            created.Time != instant || created.Microseconds != original.Microseconds)
            throw new InvalidOperationException("Create produced unexpected authenticator fields.");
        var received = KerberosAuthenticator.Decode(created.Encode());
        if (received.Time != time || received.Microseconds != original.Microseconds)
            throw new InvalidOperationException("Expected whole seconds and separate microseconds on the wire.");

        string path = Path.Combine(AppContext.BaseDirectory, "Reference", "authenticator-generation.txt");
        foreach (string line in File.ReadLines(path))
        {
            string[] fields = line.Split('\t');
            int keyType = int.Parse(fields[0], CultureInfo.InvariantCulture);
            int keySize = int.Parse(fields[1], CultureInfo.InvariantCulture);
            long referenceSequence = long.Parse(fields[2], CultureInfo.InvariantCulture);
            KerberosAuthenticator generated = generate(keyType, keySize);
            if (generated.SequenceNumber is < 0 or > MaxSequence || generated.Subkey is not { } subkey ||
                (int)subkey.Type != keyType || subkey.Value.Length != keySize)
                throw new InvalidOperationException("Unexpected generated authenticator sequence or subkey shape.");
            if (original.SequenceNumber != MaxSequence + 1 || original.Subkey != oldSubkey ||
                oldSubkey.Value[0] != 0x42 || (generated with { SequenceNumber = original.SequenceNumber, Subkey = oldSubkey }) != original)
                throw new InvalidOperationException("Generation changed the source authenticator or unrelated fields.");

            byte[] encoded = generated.Encode();
            var decoded = KerberosAuthenticator.Decode(encoded);
            if (decoded.SequenceNumber != generated.SequenceNumber || decoded.Subkey is not { } decodedSubkey ||
                decodedSubkey.Type != subkey.Type || !decodedSubkey.Value.AsSpan().SequenceEqual(subkey.Value) ||
                !decoded.Encode().AsSpan().SequenceEqual(encoded))
                throw new InvalidOperationException("Generated authenticator fields changed after DER round trip.");

            var normalized = generated with { SequenceNumber = referenceSequence, Subkey = subkey with { Value = new byte[keySize] } };
            if (!normalized.Encode().AsSpan().SequenceEqual(Convert.FromHexString(fields[3])))
                throw new InvalidOperationException("Authenticator DER differs from the pinned Go encoding.");
        }
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
