using System.Text.Json;
using System.Text.Json.Nodes;
using Smb.Kerberos;

internal static class CredentialTimeTests
{
    internal static void Run()
    {
        (DateTimeOffset Auth, DateTimeOffset Expiry)[] projections =
        [
            (new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero).AddTicks(1_234_567),
                new DateTimeOffset(2026, 1, 2, 9, 8, 7, TimeSpan.FromMinutes(-210)).AddTicks(9_876_543)),
            (new DateTimeOffset(2026, 1, 1, 22, 29, 30, TimeSpan.Zero),
                new DateTimeOffset(2026, 1, 2, 12, 38, 24, TimeSpan.Zero).AddMilliseconds(120))
        ];
        var editedExpiry = new DateTimeOffset(2030, 1, 2, 3, 4, 5, TimeSpan.FromMinutes(345)).AddTicks(1_234_567);
        string[] rows = File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "Reference", "credential-times.txt"));
        Check(rows.Length == projections.Length);
        var managedGobs = new List<string>();

        for (int i = 0; i < rows.Length; i++)
        {
            string[] fields = rows[i].Split('\t');
            var imported = KerberosCredentials.DecodeGoGob(Convert.FromHexString(fields[0]));
            var managed = KerberosCredentials.Decode(imported.Encode());
            (DateTimeOffset auth, DateTimeOffset expiry) = projections[i];
            CheckIdentity(imported, fields[1], auth, expiry);
            CheckIdentity(managed, fields[1], auth, expiry);
            RecordGob(managed, fields[1], auth, expiry);

            // Assigning the same managed value explicitly replaces the Go value.
            managed.AuthTime = managed.AuthTime;
            RecordGob(KerberosCredentials.Decode(managed.Encode()), fields[2], auth, expiry);

            imported.ValidUntil = editedExpiry;
            RecordGob(KerberosCredentials.Decode(imported.Encode()), fields[3], auth, editedExpiry);
        }

        var legacy = KerberosCredentials.Decode("""
            {"Username":"fixture","DisplayName":"","Realm":"SMB.TEST","PrincipalType":1,"PrincipalComponents":["fixture"],
             "AuthTime":"2026-01-02T03:04:05.1234567Z","ValidUntil":"2030-01-02T03:04:05.1234567+05:45",
             "SessionId":"aabbccdd-0000-4000-8000-112233445566","Attributes":{},"Authorization":{}}
            """u8);
        byte[] encodedLegacy = legacy.Encode();
        using var snapshot = JsonDocument.Parse(encodedLegacy);
        Check(!snapshot.RootElement.TryGetProperty("GoAuthTime", out _) && !snapshot.RootElement.TryGetProperty("GoValidUntil", out _));
        foreach (KerberosCredentials identity in new[] { legacy, KerberosCredentials.Decode(encodedLegacy),
            KerberosCredentials.DecodeGoGob(legacy.EncodeGoGob()) })
        {
            Check(identity.AuthTime.EqualsExact(projections[0].Auth));
            Check(identity.ValidUntil.EqualsExact(editedExpiry));
        }

        // An edited legacy field takes precedence over mismatched exact metadata in a snapshot.
        string[] original = rows[0].Split('\t');
        var exact = KerberosCredentials.DecodeGoGob(Convert.FromHexString(original[0]));
        var changedSnapshot = JsonNode.Parse(exact.Encode())!.AsObject();
        changedSnapshot["ValidUntil"] = JsonValue.Create(editedExpiry);
        var edited = KerberosCredentials.Decode(JsonSerializer.SerializeToUtf8Bytes(changedSnapshot));
        CheckIdentity(edited, original[3], projections[0].Auth, editedExpiry);

        if (Environment.GetEnvironmentVariable("KERBEROS_TEST_WRITE_IDENTITY_TIME_GOBS") is { } path)
            File.WriteAllLines(path, managedGobs);

        void RecordGob(KerberosCredentials identity, string json, DateTimeOffset auth, DateTimeOffset expiry)
        {
            CheckIdentity(identity, json, auth, expiry);
            byte[] gob = identity.EncodeGoGob();
            CheckIdentity(KerberosCredentials.DecodeGoGob(gob), json, auth, expiry);
            managedGobs.Add(Convert.ToHexString(gob));
        }
    }

    private static void CheckIdentity(KerberosCredentials identity, string json, DateTimeOffset auth, DateTimeOffset expiry)
    {
        Check(identity.AuthTime.EqualsExact(auth) && identity.ValidUntil.EqualsExact(expiry));
        Check(identity.Authenticated && identity.IsAuthorized("enabled") && !identity.IsAuthorized("missing"));
        using var expected = JsonDocument.Parse(json);
        using var actual = JsonDocument.Parse(identity.ToJson());
        if (!JsonElement.DeepEquals(expected.RootElement, actual.RootElement))
            throw new InvalidOperationException($"Credential time JSON mismatch.\nExpected\n{json}\nActual\n{actual.RootElement}");
    }

    private static void Check(bool condition, [System.Runtime.CompilerServices.CallerArgumentExpression(nameof(condition))] string? assertion = null)
    {
        if (!condition)
            throw new InvalidOperationException($"Credential time check failed: {assertion}");
    }
}
