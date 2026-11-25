using System.Text.Json;
using Smb.Kerberos;
using CredentialCache = Smb.Kerberos.CredentialCache;

internal static class CredentialCacheIdentityTests
{
    internal static void Run()
    {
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
            Check(identity.Attributes.Count == 0 && identity.GoAttributes.Count == 0 && identity.AuthorizationState.Count == 0);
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
        }

        if (Environment.GetEnvironmentVariable("KERBEROS_TEST_WRITE_CCACHE_IDENTITY_GOB") is { } path)
            File.WriteAllText(path, Convert.ToHexString(gob));
    }

    private static void Check(bool condition, [System.Runtime.CompilerServices.CallerArgumentExpression(nameof(condition))] string? assertion = null)
    {
        if (!condition)
            throw new InvalidOperationException($"Credential cache identity check failed: {assertion}");
    }
}
