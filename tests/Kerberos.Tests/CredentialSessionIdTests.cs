using System.Text;
using System.Text.Json;
using Smb.Kerberos;

public static class CredentialSessionIdTests
{
    [Fact]
    public static void MatchesPinnedSessionIdEncodings()
    {
        var rows = File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "Reference", "credential-session-ids.txt"));
        Guid[] expectedGuids = [Guid.Empty, Guid.Empty, new Guid("aabbccdd-0000-4000-8000-112233445566"), Guid.Empty];
        Check(rows.Length == expectedGuids.Length);

        var roundtrips = new string[rows.Length];
        for (var i = 0; i < rows.Length; i++)
        {
            var fields = rows[i].Split('\t', 2);
            using var expectedJson = JsonDocument.Parse(fields[0]);
            var expectedText = expectedJson.RootElement.GetProperty("SessionID").GetString()!;
            var imported = KerberosCredentials.DecodeGoGob(Convert.FromHexString(fields[1]));
            var managed = KerberosCredentials.Decode(imported.Encode());
            var gob = managed.EncodeGoGob();
            foreach (var identity in new[] { imported, managed, KerberosCredentials.DecodeGoGob(gob) })
            {
                using var json = JsonDocument.Parse(identity.ToJson());
                Check(JsonElement.DeepEquals(expectedJson.RootElement, json.RootElement));
                Check(identity.SessionIdText == expectedText && identity.SessionId == expectedGuids[i]);
            }

            roundtrips[i] = Convert.ToHexString(gob);
        }

        foreach (var oldId in new[] { Guid.Empty.ToString("D"), "aabbccdd-0000-4000-8000-112233445566" })
        {
            var oldSnapshot = $$"""
                {"Username":"fixture","DisplayName":"","Realm":"SMB.TEST","PrincipalType":1,"PrincipalComponents":["fixture"],
                "SessionId":"{{oldId}}","Attributes":{},"Authorization":{}
                }
                """;
            var legacy = KerberosCredentials.Decode(Encoding.UTF8.GetBytes(oldSnapshot));
            Check(legacy.SessionId == Guid.Parse(oldId));
            Check(legacy.SessionIdText == (legacy.SessionId == Guid.Empty ? string.Empty : oldId));
        }

        if (Environment.GetEnvironmentVariable("KERBEROS_TEST_WRITE_SESSION_ID_GOBS") is { } path)
            File.WriteAllLines(path, roundtrips);
    }

    private static void Check(bool condition, [System.Runtime.CompilerServices.CallerArgumentExpression(nameof(condition))] string? assertion = null)
    {
        if (!condition)
            throw new InvalidOperationException($"Credential session ID check failed: {assertion}");
    }
}
