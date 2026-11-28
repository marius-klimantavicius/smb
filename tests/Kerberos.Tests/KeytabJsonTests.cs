using System.Globalization;
using Smb.Kerberos;

public static class KeytabJsonTests
{
    [Fact]
    public static void MatchesPinnedKeytabJson()
    {
        var keytab = new Keytab();
        AssertJson("empty", keytab.ToJson());
        AssertJson("empty", Keytab.Decode(new byte[] { 5, 2, 0, 0, 0, 0 }).ToJson());

        const string password = "synthetic-keytab-password";
        keytab.AddEntry("svc/É<&>😀", "RÉALM<&>", password,
            new DateTimeOffset(2026, 11, 25, 9, 8, 7, TimeSpan.FromMinutes(345)).AddTicks(1_234_567),
            7, EncryptionType.Aes128CtsHmacSha1);
        keytab.AddEntry("fixture/\"node\\u003c\n\u2028\u2029", "TEST\tREALM\\\"", password,
            new DateTimeOffset(2026, 11, 26, 18, 17, 16, TimeSpan.FromMinutes(-210)).AddMilliseconds(120),
            255, EncryptionType.Aes256CtsHmacSha1);
        keytab.AddEntry("alice", "SMB.TEST", password,
            new DateTimeOffset(2026, 11, 25, 9, 8, 7, TimeSpan.Zero), 0, EncryptionType.Aes128CtsHmacSha1);
        AssertJson("populated", keytab.ToJson());

        var encoded = Convert.FromHexString(File.ReadAllText(Reference("service-keytab.hex")).Trim());
        // Every entry in the service fixture has the same timestamp. The oracle snapshot uses UTC.
        const string utcTimestamp = "2017-05-06T12:43:08Z";
        var localTimestamp = new DateTimeOffset(2017, 5, 6, 12, 43, 8, TimeSpan.Zero).ToLocalTime();
        var expected = File.ReadAllText(Reference("keytab-json-service.json"));
        if (localTimestamp.Offset != TimeSpan.Zero)
            expected = expected.Replace(utcTimestamp,
                localTimestamp.ToString("yyyy-MM-dd'T'HH:mm:sszzz", CultureInfo.InvariantCulture), StringComparison.Ordinal);
        var serviceKeytab = Keytab.Decode(encoded);
        if (serviceKeytab.Entries.Any(entry => !entry.Timestamp.EqualsExact(localTimestamp)))
            throw new InvalidOperationException("The decoded keytab entry lost its local timestamp offset.");
        AssertJson("service", serviceKeytab.ToJson(), expected);
    }

    private static string Reference(string name) => Path.Combine(AppContext.BaseDirectory, "Reference", name);

    private static void AssertJson(string name, string actual, string? expected = null)
    {
        expected ??= File.ReadAllText(Reference($"keytab-json-{name}.json"));
        if (!string.Equals(expected, actual, StringComparison.Ordinal))
            throw new InvalidOperationException($"Keytab JSON mismatch for {name}.");
    }
}
