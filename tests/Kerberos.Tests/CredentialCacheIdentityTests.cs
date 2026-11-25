using System.Globalization;
using System.Text.Json;
using Smb.Kerberos;
using CredentialCache = Smb.Kerberos.CredentialCache;

internal static class CredentialCacheIdentityTests
{
    // The Go snapshots of ccache.hex were generated in UTC. Its four FILE times decode in the local zone.
    internal static string LocalizeCacheFixtureTimes(string expected)
    {
        string[] timestamps = ["2017-07-12T17:25:34Z", "2017-07-12T17:26:38Z",
            "2017-07-13T05:25:34Z", "2017-07-13T17:25:28Z"];
        foreach (string timestamp in timestamps)
        {
            var local = DateTimeOffset.Parse(timestamp, CultureInfo.InvariantCulture).ToLocalTime();
            if (local.Offset != TimeSpan.Zero)
                expected = expected.Replace(timestamp, local.ToString("yyyy-MM-dd'T'HH:mm:sszzz",
                    CultureInfo.InvariantCulture), StringComparison.Ordinal);
        }
        return expected;
    }

    internal static void Run()
    {
        string cacheHex = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Reference", "ccache.hex")).Trim();
        var serviceEntry = CredentialCache.Decode(Convert.FromHexString(cacheHex))
            .GetEntry(PrincipalName.Parse("HTTP/host.test.gokrb5").Name)!;
        Check(serviceEntry.AuthTime.EqualsExact(new DateTimeOffset(2017, 7, 12, 17, 25, 34, TimeSpan.Zero).ToLocalTime()));
        Check(serviceEntry.StartTime.EqualsExact(new DateTimeOffset(2017, 7, 12, 17, 26, 38, TimeSpan.Zero).ToLocalTime()));
        Check(serviceEntry.EndTime.EqualsExact(new DateTimeOffset(2017, 7, 13, 5, 25, 34, TimeSpan.Zero).ToLocalTime()));
        Check(serviceEntry.RenewUntil.EqualsExact(new DateTimeOffset(2017, 7, 13, 17, 25, 28, TimeSpan.Zero).ToLocalTime()));

        string[] fixture = File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "Reference", "ccache-identity.txt"));
        var cache = CredentialCache.Decode(Convert.FromHexString(fixture[0]));
        using var expectedJson = JsonDocument.Parse(fixture[1]);
        var go = KerberosCredentials.DecodeGoGob(Convert.FromHexString(fixture[2]));
        var first = cache.GetClientCredentials();
        var second = cache.GetClientCredentials();

        Check(cache.Entries.Count == 0 && !ReferenceEquals(first, second));
        Check(go.Principal.Type == PrincipalNameType.ServiceInstance);
        Check(go.Principal.Components.SequenceEqual(new[] { "fixture", "agent" }));

        byte[] gob = second.EncodeGoGob();
        foreach (KerberosCredentials identity in new[]
        {
            go, first, second, KerberosCredentials.Decode(second.Encode()), KerberosCredentials.DecodeGoGob(gob)
        })
        {
            using var json = JsonDocument.Parse(identity.ToJson());
            Check(JsonElement.DeepEquals(expectedJson.RootElement, json.RootElement));
            Check(identity.Principal.Type == go.Principal.Type && identity.Principal.Matches(go.Principal));
            Check(identity.Username == "fixture/agent" && identity.Realm == "SMB.TEST");
            Check(identity.SessionId == Guid.Empty && identity.SessionIdText == string.Empty);
            Check(identity.DisplayName == string.Empty && !identity.Human);
            Check(!identity.Authenticated && !identity.HasPassword && !identity.HasKeytab);
            Check(identity.AuthTime == default && identity.ValidUntil == default && !identity.IsExpired());
            CheckEmptyMaps(identity, attributesPresent: false, groupsPresent: false);
        }

        first.Username = "changed";
        first.Principal = new(PrincipalNameType.Principal, "changed");
        first.SetAttribute("changed", true);
        first.AddAuthorizationAttribute("changed");
        foreach (KerberosCredentials identity in new[] { second, cache.GetClientCredentials() })
        {
            Check(identity.Username == go.Username && identity.Principal.Matches(go.Principal));
            Check(identity.Attributes.Count == 0 && identity.AuthorizationState.Count == 0);
        }

        foreach (KerberosCredentials identity in new KerberosCredentials[]
        {
            new(go.Username, go.Realm), new(go.Principal, go.Realm)
        })
        {
            Check(identity.DisplayName == go.Username && identity.Human && identity.SessionId != Guid.Empty);
            Check(identity.SessionIdText == identity.SessionId.ToString("D"));
            CheckMapRoundTrips(identity, attributesPresent: true, groupsPresent: true);
        }

        var goEmpty = KerberosCredentials.DecodeGoGob(Convert.FromHexString(fixture[3]));
        CheckMapRoundTrips(goEmpty, attributesPresent: true, groupsPresent: true);

        var legacy = KerberosCredentials.Decode("""
            {"Username":"fixture","DisplayName":"fixture","Realm":"SMB.TEST","PrincipalType":1,
             "PrincipalComponents":["fixture"],"Attributes":{},"Authorization":{}}
            """u8);
        CheckMapRoundTrips(legacy, attributesPresent: true, groupsPresent: true);

        var edited = cache.GetClientCredentials();
        Check(!edited.RemoveAttribute("missing") && !edited.RemoveAuthorizationAttribute("missing"));
        edited.SetAuthorizationEnabled("missing", true);
        CheckEmptyMaps(edited, attributesPresent: false, groupsPresent: false);

        edited.SetAttribute("flag", true);
        Check(edited.Attributes["flag"].GetBoolean() && edited.RemoveAttribute("flag"));
        byte[] attributesOnly = CheckMapRoundTrips(edited, attributesPresent: true, groupsPresent: false);

        edited.SetAttributes(null);
        edited.SetGoAttribute("flag", new("bool", GoCredentialAttributeType.Boolean, true));
        var typedRoundTrip = KerberosCredentials.DecodeGoGob(edited.EncodeGoGob());
        Check(typedRoundTrip.GoAttributes.TryGetValue("flag", out var flag) && flag.Value is true);
        edited.SetAttributes(null);
        CheckEmptyMaps(edited, attributesPresent: false, groupsPresent: false);

        edited.AddAuthorizationAttribute("flag");
        edited.SetAuthorizationEnabled("flag", false);
        Check(edited.AuthorizationState.TryGetValue("flag", out bool enabled) && !enabled);
        Check(edited.RemoveAuthorizationAttribute("flag"));
        byte[] groupsOnly = CheckMapRoundTrips(edited, attributesPresent: false, groupsPresent: true);

        edited.SetAttributes(edited.Attributes);
        byte[] bothMaps = CheckMapRoundTrips(edited, attributesPresent: true, groupsPresent: true);

        if (Environment.GetEnvironmentVariable("KERBEROS_TEST_WRITE_CCACHE_IDENTITY_GOB") is { } path)
            File.WriteAllLines(path, new[] { gob, attributesOnly, groupsOnly, bothMaps }.Select(Convert.ToHexString));
    }

    private static byte[] CheckMapRoundTrips(KerberosCredentials identity, bool attributesPresent, bool groupsPresent)
    {
        CheckEmptyMaps(identity, attributesPresent, groupsPresent);
        var managed = KerberosCredentials.Decode(identity.Encode());
        CheckEmptyMaps(managed, attributesPresent, groupsPresent);
        byte[] gob = managed.EncodeGoGob();
        CheckEmptyMaps(KerberosCredentials.DecodeGoGob(gob), attributesPresent, groupsPresent);
        return gob;
    }

    private static void CheckEmptyMaps(KerberosCredentials identity, bool attributesPresent, bool groupsPresent)
    {
        Check(identity.Attributes.Count == 0 && identity.GoAttributes.Count == 0);
        Check(identity.AuthorizationState.Count == 0 && identity.AuthorizationAttributes.Count == 0);
        using var snapshot = JsonDocument.Parse(identity.Encode());
        Check(snapshot.RootElement.GetProperty("Attributes").ValueKind ==
            (attributesPresent ? JsonValueKind.Object : JsonValueKind.Null));
        Check(snapshot.RootElement.GetProperty("Authorization").ValueKind ==
            (groupsPresent ? JsonValueKind.Object : JsonValueKind.Null));
    }

    private static void Check(bool condition, [System.Runtime.CompilerServices.CallerArgumentExpression(nameof(condition))] string? assertion = null)
    {
        if (!condition)
            throw new InvalidOperationException($"Credential cache identity check failed: {assertion}");
    }
}
