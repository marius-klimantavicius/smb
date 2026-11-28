using System.Text;
using Smb.Kerberos;
using CredentialCache = Smb.Kerberos.CredentialCache;

public static class CredentialJsonTests
{
    [Fact]
    public static void MatchesPinnedIdentityJson()
    {
        var cacheHex = File.ReadLines(Reference("ccache-identity.txt")).First();
        var identity = CredentialCache.Decode(Convert.FromHexString(cacheHex)).GetClientCredentials();
        AssertJson("empty", identity);

        identity.DisplayName = "É<&>😀";
        identity.AuthTime = new DateTimeOffset(2026, 11, 25, 9, 8, 7, TimeSpan.FromMinutes(90)).AddTicks(1_234_567);
        AssertJson("unicode", identity);

        identity = KerberosCredentials.DecodeGoGob(ReadHex("credentials-gob.hex"));
        identity.Username = "fixture/\"agent\\u003c";
        identity.DisplayName = "\b\t\n\f\r\u0000\u001b\u001f\u007f\u0085\u00a0\u2028\u2029\ufffd";
        identity.Realm = "〈RÉALM&〉";
        identity.ValidUntil = new DateTimeOffset(2026, 11, 26, 18, 17, 16, TimeSpan.FromMinutes(-210)).AddMilliseconds(120);
        identity.AuthTime = new DateTimeOffset(2026, 11, 25, 9, 8, 7, TimeSpan.Zero).AddTicks(1);
        identity.Authenticated = true;
        identity.Human = true;
        identity.SetAttribute("private-attribute", "fixture-attribute-value");
        identity.AddAuthorizationAttribute("private-authorization");
        identity.WithPassword("fixture-password");
        AssertJson("password", identity);

        identity.WithKeytab(Keytab.Decode(ReadHex("service-keytab.hex")));
        AssertJson("keytab", identity);
    }

    private static byte[] ReadHex(string name) => Convert.FromHexString(File.ReadAllText(Reference(name)).Trim());

    private static string Reference(string name) => Path.Combine(AppContext.BaseDirectory, "Reference", name);

    private static void AssertJson(string name, KerberosCredentials identity)
    {
        var expected = File.ReadAllBytes(Reference($"credential-json-{name}.json"));
        var actual = identity.ToJson();
        if (!expected.AsSpan().SequenceEqual(Encoding.UTF8.GetBytes(actual)))
            throw new InvalidOperationException($"Credential JSON mismatch for {name}.\nExpected\n{Encoding.UTF8.GetString(expected)}\nActual\n{actual}");
    }
}
