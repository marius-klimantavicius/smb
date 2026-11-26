using System.Text.Json;
using Smb.Kerberos;

internal static class ConfigurationEndpointOrderTests
{
    private const int LookupCount = 64;

    internal static async Task RunAsync()
    {
        var config = CheckRepeatedDeclarations();
        await CheckOrderAsync(config, null, 1, password: false,
            [new("kdc.test", 88), new("2001:db8::10", 1088), new("kdc.test", 88), new("other-kdc.test", 2088)]);
        await CheckOrderAsync(config, "REPEAT.TEST", 0, password: true,
            [new("password.test", 464), new("2001:db8::20", 464), new("password.test", 464), new("other-password.test", 1464)]);
        await CheckOrderAsync(config, "ADMIN.TEST", 2, password: true,
            [new("admin.test", 464), new("other-admin.test", 464), new("third-admin.test", 464)]);
        await CheckOrderAsync(config, "SINGLE.TEST", 3, password: false, [new("single-kdc.test", 88)]);
        await CheckOrderAsync(config, "SINGLE.TEST", 3, password: true, [new("single-password.test", 464)]);
        await CheckRepeatedRealmHostsAsync(config);
        await CheckRecordCopiesAsync();
        CheckConcurrentReads(config);
    }

    private static KerberosConfiguration CheckRepeatedDeclarations()
    {
        string reference = Path.Combine(AppContext.BaseDirectory, "Reference");
        string path = Path.Combine(reference, "configuration-endpoint-order.conf");
        string input = File.ReadAllText(path);
        string expectedJson = File.ReadAllText(Path.ChangeExtension(path, ".json")).ReplaceLineEndings("\n");
        var config = KerberosConfiguration.Load(path, out var loadWarning);
        using var reader = new StringReader(input);
        var fromString = KerberosConfiguration.Parse(input, out var stringWarning);
        var fromReader = KerberosConfiguration.Parse(reader, out var readerWarning);
        var fromTokens = KerberosConfiguration.ParseTokens(File.ReadLines(path), out var tokenWarning);

        if (loadWarning is not null || stringWarning is not null || readerWarning is not null || tokenWarning is not null)
            throw new InvalidOperationException("Unexpected warning for repeated configuration declarations.");

        (string Name, KerberosConfiguration Parsed)[] results =
        [
            ("Load", config), ("Parse(string)", fromString),
            ("Parse(TextReader)", fromReader), ("ParseTokens", fromTokens)
        ];
        foreach (var (name, parsed) in results)
        {
            if (parsed.ToJson() != expectedJson)
                throw new InvalidOperationException($"{name} produced different JSON for repeated configuration declarations.");
            if (parsed.Defaults.DefaultRealm != "REPEAT.TEST" || parsed.Defaults.Forwardable || parsed.Defaults.ReverseDns)
                throw new InvalidOperationException($"{name} returned the wrong library defaults.");
            AssertSequence(["192.0.2.1", "192.0.2.2"], parsed.Defaults.ExtraAddresses.Select(address => address.ToString()), name);
            AssertSequence(["REPEAT.TEST", "REPEAT.TEST", "ADMIN.TEST", "SINGLE.TEST", "INCOMPLETE.TEST", "INCOMPLETE.TEST"],
                parsed.Realms.Select(realm => realm.Name), name);
        }

        return config;
    }

    private static async Task CheckRepeatedRealmHostsAsync(KerberosConfiguration config)
    {
        var kdcs = await config.GetKdcHostsAsync(null, tcp: true);
        AssertSequence(new[] { "[2001:db8::10]:1088", "kdc.test:88", "kdc.test:88", "other-kdc.test:2088" },
            kdcs.Order(StringComparer.Ordinal), "last matching KDC hosts");
        var passwords = await config.GetPasswordHostsAsync("REPEAT.TEST", tcp: true);
        AssertSequence(new[] { "[2001:db8::20]", "other-password.test:1464", "password.test", "password.test" },
            passwords.Order(StringComparer.Ordinal), "first matching password hosts");
        using var json = JsonDocument.Parse(config.ToJson());
        AssertSequence(kdcs.Reverse(), GetJsonHosts(json, 1, "KDC"), "last matching KDC JSON order");
        AssertSequence(passwords.Reverse(), GetJsonHosts(json, 0, "KPasswdServer"), "first matching password JSON order");

        foreach (string realm in new[] { "OLD.TEST", "INCOMPLETE.TEST" })
        {
            await CheckMissingHostsAsync(config.GetKdcHostsAsync(realm, tcp: true),
                $"no KDCs defined in configuration for realm {realm}");
            await CheckMissingHostsAsync(config.GetPasswordHostsAsync(realm, tcp: true),
                $"no kpasswd or kadmin defined in configuration for realm {realm}");
        }
    }

    private static async Task CheckMissingHostsAsync(ValueTask<IReadOnlyList<string>> lookup, string message)
    {
        try { await lookup; }
        catch (KerberosException ex) when (ex.Code == KerberosErrorCode.Generic && ex.Message == message) { return; }
        throw new InvalidOperationException($"Expected configuration lookup failure '{message}'.");
    }

    private static async Task CheckOrderAsync(KerberosConfiguration config, string? realm, int selected, bool password,
        KerberosEndpoint[] expectedEndpoints)
    {
        var original = config.Realms.Select(entry => GetHosts(entry, password)).ToArray();
        string[][] initial = original.Select(hosts => hosts.ToArray()).ToArray();
        string[] expectedMultiset = expectedEndpoints.Select(endpoint => endpoint.ToString()).Order(StringComparer.Ordinal).ToArray();
        string field = password ? "KPasswdServer" : "KDC";
        int defaultPort = password ? 464 : 88;
        for (int attempt = 1; attempt <= LookupCount; attempt++)
        {
            IReadOnlyList<KerberosEndpoint> endpoints = password
                ? await config.GetPasswordEndpointsAsync(realm!, tcp: true)
                : await config.GetKdcEndpointsAsync(realm, tcp: true);
            string context = $"{realm ?? config.Defaults.DefaultRealm} {field} lookup {attempt}";
            AssertSequence(expectedMultiset, endpoints.Select(endpoint => endpoint.ToString()).Order(StringComparer.Ordinal), context);

            using var json = JsonDocument.Parse(config.ToJson());
            for (int i = 0; i < config.Realms.Count; i++)
            {
                IReadOnlyList<string> stored = GetHosts(config.Realms[i], password);
                if (i == selected)
                {
                    AssertSequence(endpoints.Reverse(), stored.Select(host => KerberosEndpoint.Parse(host.TrimEnd(), defaultPort)), context);
                    AssertSequence(initial[i].Order(StringComparer.Ordinal), stored.Order(StringComparer.Ordinal), $"{context} raw hosts");
                }
                else
                    AssertSequence(initial[i], stored, $"{context} realm index {i}");

                AssertSequence(stored, GetJsonHosts(json, i, field), $"{context} JSON realm index {i}");
                AssertSequence(initial[i], original[i], $"{context} earlier read of realm index {i}");
            }
        }
    }

    private static async Task CheckRecordCopiesAsync()
    {
        string[] kdcs = ["first-kdc.test", "second-kdc.test:188"];
        string[] passwords = ["first-password.test:1464", "second-password.test"];
        var realm = new KerberosRealmConfiguration("ORIGINAL.TEST") { Kdcs = kdcs, PasswordServers = passwords };
        var config = new KerberosConfiguration { Realms = [realm] };
        var copy = config with { Realms = [realm with { Name = "COPY.TEST" }] };
        await CheckOrderAsync(copy, "COPY.TEST", 0, password: false, [new("first-kdc.test", 88), new("second-kdc.test", 188)]);
        await CheckOrderAsync(copy, "COPY.TEST", 0, password: true, [new("first-password.test", 1464), new("second-password.test", 464)]);
        AssertSequence(new[] { "first-kdc.test", "second-kdc.test:188" }, kdcs, "caller-owned KDC array");
        AssertSequence(new[] { "first-password.test:1464", "second-password.test" }, passwords, "caller-owned password array");
        AssertSequence(kdcs, realm.Kdcs, "original record KDCs");
        AssertSequence(passwords, realm.PasswordServers, "original record password servers");

        var overwritten = config with { Realms = [realm with { Kdcs = ["[::1]"], PasswordServers = ["replacement.test"] }] };
        AssertSequence(new[] { new KerberosEndpoint("::1", 88) }, await overwritten.GetKdcEndpointsAsync(realm.Name, tcp: true), "record KDC override");
        AssertSequence(new[] { new KerberosEndpoint("replacement.test", 464) }, await overwritten.GetPasswordEndpointsAsync(realm.Name, tcp: true), "record password override");

        var adminOnly = config with
        {
            Realms = [realm with { PasswordServers = [], AdminServers = ["programmatic-admin.test:749", "[2001:db8::30]:750"] }]
        };
        string before = adminOnly.ToJson();
        var endpoints = await adminOnly.GetPasswordEndpointsAsync(realm.Name, tcp: true);
        AssertSequence(new[] { "[2001:db8::30]:464", "programmatic-admin.test:464" },
            endpoints.Select(endpoint => endpoint.ToString()).Order(StringComparer.Ordinal), "programmatic admin endpoints");
        if (adminOnly.ToJson() != before)
            throw new InvalidOperationException("The programmatic admin fallback changed the stored configuration.");

        var original = realm with { };
        var realms = new HashSet<KerberosRealmConfiguration> { realm };
        await config.GetKdcEndpointsAsync(realm.Name, tcp: true);
        await config.GetPasswordEndpointsAsync(realm.Name, tcp: true);
        if (realm != original || !realms.Contains(realm) || !realms.Contains(original))
            throw new InvalidOperationException("Endpoint lookup changed realm equality or its hash code.");
    }

    private static void CheckConcurrentReads(KerberosConfiguration config)
    {
        string[] kdcs = config.Realms[1].Kdcs.Order(StringComparer.Ordinal).ToArray();
        string[] passwords = config.Realms[0].PasswordServers.Order(StringComparer.Ordinal).ToArray();
        Parallel.For(0, LookupCount, i =>
        {
            if (i % 2 == 0)
            {
                config.GetKdcEndpointsAsync(null, tcp: true).GetAwaiter().GetResult();
                config.GetPasswordEndpointsAsync("REPEAT.TEST", tcp: true).GetAwaiter().GetResult();
            }

            AssertSequence(kdcs, config.Realms[1].Kdcs.Order(StringComparer.Ordinal), "concurrent KDC read");
            AssertSequence(passwords, config.Realms[0].PasswordServers.Order(StringComparer.Ordinal), "concurrent password read");
            using var json = JsonDocument.Parse(config.ToJson());
            AssertSequence(kdcs, GetJsonHosts(json, 1, "KDC").Order(StringComparer.Ordinal), "concurrent KDC JSON");
            AssertSequence(passwords, GetJsonHosts(json, 0, "KPasswdServer").Order(StringComparer.Ordinal), "concurrent password JSON");
        });
    }

    private static IReadOnlyList<string> GetHosts(KerberosRealmConfiguration realm, bool password)
        => password ? realm.PasswordServers : realm.Kdcs;

    private static IEnumerable<string> GetJsonHosts(JsonDocument json, int realm, string field)
    {
        JsonElement hosts = json.RootElement.GetProperty("Realms")[realm].GetProperty(field);
        return hosts.ValueKind == JsonValueKind.Null ? [] : hosts.EnumerateArray().Select(host => host.GetString()!);
    }

    private static void AssertSequence<T>(IEnumerable<T> expected, IEnumerable<T> actual, string context)
    {
        if (!expected.SequenceEqual(actual))
            throw new InvalidOperationException($"Unexpected order for {context}. Expected [{string.Join(", ", expected)}], got [{string.Join(", ", actual)}].");
    }
}
