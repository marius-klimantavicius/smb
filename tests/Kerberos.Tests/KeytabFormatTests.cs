using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using Smb.Kerberos;

public static class KeytabFormatTests
{
    private const string Realm = "TEST.GOKRB5";
    private const string User = "testuser1";
    private static readonly EncryptionType[] KtutilTypes = [EncryptionType.Aes256CtsHmacSha1, EncryptionType.Aes128CtsHmacSha1, EncryptionType.Rc4Hmac];

    [Fact]
    public static void MatchesPinnedKeytabFileFormats()
    {
        var upstream = KerberosTestFixtures.Hex("keytab-upstream-user");
        var user = KerberosTestFixtures.Hex("keytab-ktutil-user");
        var service = KerberosTestFixtures.Hex("keytab-ktutil-service");
        var decoded = Keytab.Decode(upstream);
        Check(decoded.Version == 2 && decoded.Entries.Count == 12);

        var first = decoded.Entries[0];
        Check(first.KeyVersion == 1 && first.ShortKeyVersion == 1);
        Check(first.Timestamp.EqualsExact(DateTimeOffset.FromUnixTimeSeconds(1505669592).ToLocalTime()));
        Check(first.Key.Type == EncryptionType.Aes128CtsHmacSha1);
        Check(first.Key.Value.AsSpan().SequenceEqual(Convert.FromHexString("698c4df8e9f60e7eea5a21bf4526ad25")));
        CheckUserEntries(decoded);
        CheckEncoding(upstream, decoded);
        CheckUserEntries(Keytab.Decode(decoded.Encode()));

        var directory = Directory.CreateTempSubdirectory("kerberos-keytab-");
        try
        {
            var path = Path.Combine(directory.FullName, "testuser1.testtab");
            File.WriteAllBytes(path, upstream);

            var loaded = Keytab.Load(path);
            CheckUserEntries(loaded);
            CheckEncoding(upstream, loaded);
        }
        finally
        {
            directory.Delete(recursive: true);
        }

        CheckGenerated(user, "user", "EXAMPLE.ORG", "hello123", 31, 1583234304, KtutilTypes);
        CheckGenerated(service, "HTTP/www.example.org", "EXAMPLE.ORG", "hello456", 10, 1583234434, KtutilTypes);
        CheckInvalidRecords(upstream);
    }

    internal static void RunNative(string directory)
    {
        var native = File.ReadAllBytes(Path.Combine(directory, "native-user.keytab"));
        var keytab = Keytab.Decode(native);
        Check(keytab.Version == 2 && keytab.Entries.Count == 2);

        var generated = new Keytab();
        for (var index = 0; index < keytab.Entries.Count; index++)
        {
            var entry = keytab.Entries[index];
            Check(entry.Timestamp != default);
            generated.AddEntry(User, Realm, "passwordvalue", entry.Timestamp, 2, KtutilTypes[index]);
        }

        CheckEncoding(native, generated);
        Console.WriteLine("Fresh MIT ktutil keytab matched the managed encoding.");
    }

    private static void CheckUserEntries(Keytab keytab)
    {
        Check(keytab.Version == 2 && keytab.Entries.Count == 12);
        foreach (var entry in keytab.Entries)
        {
            Check(entry.Realm == Realm && entry.Principal.Type == PrincipalNameType.Principal);
            Check(entry.Principal.Components.SequenceEqual(new[] { User }));
            Check(entry.Timestamp != default && entry.KeyVersion != 0 && entry.ShortKeyVersion != 0);
        }
    }

    private static void CheckGenerated(byte[] expected, string name, string realm, string password, byte kvno, long timestamp, ReadOnlySpan<EncryptionType> types)
    {
        var generated = new Keytab();
        var local = DateTimeOffset.FromUnixTimeSeconds(timestamp).ToLocalTime();
        foreach (var type in types)
            generated.AddEntry(name, realm, password, local, kvno, type);

        CheckEncoding(expected, generated);
        CheckEncoding(expected, Keytab.Decode(generated.Encode()));
    }

    private static void CheckEncoding(byte[] expected, Keytab keytab)
    {
        Check(keytab.Encode().AsSpan().SequenceEqual(expected));

        using var stream = new MemoryStream();
        keytab.Write(stream);
        Check(stream.ToArray().AsSpan().SequenceEqual(expected));
    }

    private static void CheckInvalidRecords(byte[] upstream)
    {
        ExpectInvalid([]);
        ExpectInvalid([4]);
        ExpectInvalid([5]);

        var recordLength = BinaryPrimitives.ReadInt32BigEndian(upstream.AsSpan(2));
        var firstRecord = upstream[..(2 + sizeof(int) + recordLength)];
        ExpectInvalid(firstRecord[..^1]);

        // The first public entry has a 16-byte key followed by the 32-bit KVNO.
        var keyLength = firstRecord.AsSpan(firstRecord.Length - sizeof(uint) - 16 - sizeof(short));
        BinaryPrimitives.WriteInt16BigEndian(keyLength, 21);
        ExpectInvalid(firstRecord);
        BinaryPrimitives.WriteInt16BigEndian(keyLength, -1);
        ExpectInvalid(firstRecord);

        ExpectInvalid(Convert.FromBase64String("BQIwMDAwMDA="));
        ExpectInvalid(Convert.FromBase64String("BQIAAAAwAAEACjAwMDAwMDAwMDAAIDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAw"));
        Check(Keytab.Decode(Convert.FromBase64String("BQKAAAAA")).Entries.Count == 0);
    }

    private static void ExpectInvalid(byte[] input)
    {
        try
        {
            Keytab.Decode(input);
        }
        catch (FormatException)
        {
            return;
        }

        throw new InvalidOperationException("Expected incomplete or invalid keytab data to fail with FormatException.");
    }

    private static void Check(bool condition, [CallerArgumentExpression(nameof(condition))] string? assertion = null)
    {
        if (!condition)
            throw new InvalidOperationException($"Keytab format check failed: {assertion}");
    }
}
