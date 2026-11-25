using System.Text.Json;
using Smb.Kerberos;

internal static class ConfigurationJsonTests
{
    internal static async Task RunAsync()
    {
        var defaults = new KerberosConfiguration();
        AssertJson("default parsing", defaults.ToJson(), KerberosConfiguration.Parse("").ToJson());
        var portableDefaults = defaults with
        {
            Defaults = defaults.Defaults with
            {
                DefaultClientKeytabName = "/usr/local/var/krb5/user/{uid}/client.keytab",
                K5LoginDirectory = "{home}"
            }
        };
        AssertJson("default", ReadJsonFixture("configuration-default.json"), portableDefaults.ToJson());

        var populated = KerberosConfiguration.Load(Reference("configuration-populated.conf"), out var warning);
        if (warning?.Kind != KerberosConfigurationError.UnsupportedDirective)
            throw new InvalidOperationException("Expected a Kerberos 4 directive warning.");
        string expected = ReadJsonFixture("configuration-populated.json");
        AssertJson("populated", expected, populated.ToJson());
        AssertJson("managed resolver omitted", expected,
            (populated with { DnsResolvers = [new("127.0.0.1", 53)] }).ToJson());

        var managed = populated with
        {
            Defaults = populated.Defaults with { DnsLookupKdc = false }
        };
        for (int i = 0; i < 32; i++)
        {
            IReadOnlyList<KerberosEndpoint> passwordServers = await managed.GetPasswordEndpointsAsync("EXAMPLE.TEST", true);
            if (passwordServers.Count != 2 || !passwordServers.Contains(new("2001:db8::10", 464)))
                throw new InvalidOperationException("The managed password servers lost the IPv6 admin server address.");
            using var managedJson = JsonDocument.Parse(managed.ToJson());
            var expectedPasswordJson = passwordServers.Reverse()
                .Select(endpoint => endpoint.Host == "2001:db8::10" ? "[2001:464" : endpoint.ToString());
            if (!expectedPasswordJson.SequenceEqual(managedJson.RootElement.GetProperty("Realms")[0]
                    .GetProperty("KPasswdServer").EnumerateArray().Select(host => host.GetString())))
                throw new InvalidOperationException("The IPv6 admin server JSON did not follow the stored password endpoint order.");
        }

        var updated = populated with
        {
            Defaults = populated.Defaults with
            {
                ClockSkew = TimeSpan.FromTicks(2),
                KdcDefaultOptions = new(0x10),
                RenewLifetime = TimeSpan.Zero,
                TicketLifetime = TimeSpan.FromSeconds(10)
            },
            Realms = [populated.Realms[0] with { PasswordServers = ["replacement.example.test:464"] }]
        };
        using JsonDocument updatedJson = JsonDocument.Parse(updated.ToJson());
        JsonElement library = updatedJson.RootElement.GetProperty("LibDefaults");
        JsonElement options = library.GetProperty("KDCDefaultOptions");
        if (library.GetProperty("Clockskew").GetInt64() != 200 ||
            library.GetProperty("RenewLifetime").GetInt64() != 0 ||
            library.GetProperty("TicketLifetime").GetInt64() != 10_000_000_000 ||
            options.GetProperty("Bytes").GetString() != "AAAAEA==" ||
            options.GetProperty("BitLength").GetInt32() != 32 ||
            updatedJson.RootElement.GetProperty("Realms")[0].GetProperty("KPasswdServer")[0].GetString() != "replacement.example.test:464")
            throw new InvalidOperationException("Configuration overrides did not replace the parsed JSON values.");
    }

    private static string Reference(string name) => Path.Combine(AppContext.BaseDirectory, "Reference", name);

    private static string ReadJsonFixture(string name)
        => File.ReadAllText(Reference(name)).Replace("\r\n", "\n", StringComparison.Ordinal);

    private static void AssertJson(string name, string expected, string actual)
    {
        if (expected != actual)
            throw new InvalidOperationException($"Configuration JSON mismatch for {name}.\nExpected\n{expected}\nActual\n{actual}");
    }
}
