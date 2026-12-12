using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using Smb.Kerberos;

public static class CredentialIdentityTests
{
    [Fact]
    public static void StoresAttributesWithCallerProvidedJsonMetadata()
    {
        var credentials = new KerberosCredentials("fixture", "SMB.TEST");
        credentials.SetGoAttribute("level", new GoCredentialAttribute("int", GoCredentialAttributeType.SignedInteger, 1));
        credentials.SetAttribute("level", KeyValuePair.Create("reader", 42), AttributeJsonContext.Default.KeyValuePairStringInt32);

        Assert.False(credentials.GoAttributes.ContainsKey("level"));

        var level = KerberosCredentials.Decode(credentials.Encode()).Attributes["level"];
        Assert.Equal("reader", level.GetProperty("key").GetString());
        Assert.Equal(42, level.GetProperty("value").GetInt32());
    }

    [Fact]
    public static void UpdatesCredentialIdentity()
    {
        var authTime = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);
        var expiry = authTime.AddHours(1);
        var credentials = new KerberosCredentials("fixture/source", "INITIAL.TEST");
        IKerberosIdentity identity = credentials;
        Check(!identity.IsExpired(new FixedTimeProvider(expiry)));

        identity.Username = "alice";
        identity.Realm = "IDENTITY.TEST";
        identity.DisplayName = "Alice Fixture";
        identity.Human = false;
        identity.AuthTime = authTime;
        identity.Authenticated = true;
        credentials.ValidUntil = expiry;
        Check(credentials.Principal.ToString() == "fixture/source");

        identity.AddAuthorizationAttribute("disabled");
        credentials.SetAuthorizationEnabled("disabled", false);
        identity.AddAuthorizationAttribute("reader");
        identity.AddAuthorizationAttribute("temporary");
        Check(identity.RemoveAuthorizationAttribute("temporary"));
        Check(!identity.RemoveAuthorizationAttribute("temporary"));

        identity.SetAttribute("stale", true);
        using (var document = JsonDocument.Parse("42"))
            identity.SetAttributes(new Dictionary<string, JsonElement> { ["level"] = document.RootElement });
        identity.SetAttribute("label", "fixture");
        identity.SetAttribute<object?>("optional", null);
        Check(identity.RemoveAttribute("optional"));
        Check(!identity.RemoveAttribute("optional"));
        CheckIdentity(identity, authTime, expiry);

        credentials.WithPassword("source-fixture-password");

        var gob = identity.EncodeGoGob();
        Check(gob.AsSpan().IndexOf("source-fixture-password"u8) < 0);
        Check(!KerberosCredentials.DecodeGoGob(gob).HasPassword);

        var keytab = new Keytab();
        keytab.AddEntry("old", "OLD.TEST", "local-fixture-password", authTime, 1, EncryptionType.Aes128CtsHmacSha1);

        var receiver = new KerberosCredentials("old", "OLD.TEST").WithKeytab(keytab);
        IKerberosIdentity restored = receiver;
        restored.AddAuthorizationAttribute("old-role");
        restored.SetAttribute("old-attribute", true);
        CheckInvalidGobLeavesIdentity(restored, gob[..^1]);
        restored.LoadGoGob(gob);
        Check(receiver.HasKeytab && !receiver.HasPassword);
        Check(receiver.Principal.ToString() == "fixture/source");
        Check(restored.SessionIdText == identity.SessionIdText && receiver.SessionId == credentials.SessionId);
        CheckIdentity(restored, authTime, expiry);
        Check(!restored.IsAuthorized("old-role") && !restored.Attributes.ContainsKey("old-attribute"));

        var restoredGob = restored.EncodeGoGob();
        Check(restoredGob.AsSpan().IndexOf(keytab.Entries[0].Key.Value) < 0);
        Check(!KerberosCredentials.DecodeGoGob(restoredGob).HasKeytab);

        identity.SetAttributes(null);
        Check(identity.Attributes.Count == 0);
        identity.SetAttribute("reinitialized", true);
        Check(identity.Attributes["reinitialized"].GetBoolean());
    }

    private static void CheckIdentity(IKerberosIdentity identity, DateTimeOffset authTime, DateTimeOffset expiry)
    {
        Check(identity.Username == "alice" && identity.Realm == "IDENTITY.TEST");
        Check(identity.DisplayName == "Alice Fixture" && !identity.Human && identity.Authenticated);
        Check(identity.AuthTime == authTime && identity.SessionIdText.Length > 0);
        Check(!identity.IsExpired(new FixedTimeProvider(expiry)));
        Check(identity.IsExpired(new FixedTimeProvider(expiry.AddTicks(1))));
        Check(identity.IsAuthorized("reader") && !identity.IsAuthorized("Reader") && !identity.IsAuthorized("disabled"));
        Check(identity.AuthorizationAttributes.Count == 2 && identity.AuthorizationAttributes.Contains("disabled"));
        Check(identity.Attributes.Count == 2 && identity.Attributes["level"].GetInt32() == 42);
        Check(identity.Attributes["label"].GetString() == "fixture");
    }

    private static void CheckInvalidGobLeavesIdentity(IKerberosIdentity identity, byte[] invalid)
    {
        try
        {
            identity.LoadGoGob(invalid);
            throw new InvalidOperationException("Expected the incomplete identity gob to be rejected.");
        }
        catch (FormatException)
        {
            Check(identity.Username == "old" && identity.IsAuthorized("old-role"));
            Check(identity.Attributes["old-attribute"].GetBoolean());
        }
    }

    private static void Check(bool condition, [CallerArgumentExpression(nameof(condition))] string? expression = null)
    {
        if (!condition)
            throw new InvalidOperationException($"Credential identity check failed: {expression}");
    }

    private sealed class FixedTimeProvider : TimeProvider
    {
        private readonly DateTimeOffset _now;

        public FixedTimeProvider(DateTimeOffset now)
        {
            _now = now;
        }

        public override DateTimeOffset GetUtcNow() => _now;
    }
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(KeyValuePair<string, int>))]
internal sealed partial class AttributeJsonContext : JsonSerializerContext;
