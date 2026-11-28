using System.Security.Cryptography;
using System.Text;
using Smb.Kerberos;

internal static class ConfigurationEditTests
{
    private const string Host = "host.example.test.";
    private const string EditedRealm = "EDITED.TEST";
    private const string EditedKdc = "edited.test:1088";

    internal static async Task RunAsync()
    {
        await CheckParsedConfigurationAsync();
        await CheckReplacementsAsync();
        CheckConcurrentEditsAndReads();
    }

    private static async Task CheckParsedConfigurationAsync()
    {
        var reference = Path.Combine(AppContext.BaseDirectory, "Reference");
        var config = KerberosConfiguration.Load(Path.Combine(reference, "configuration-sections.conf"));
        var alias = config;
        var copy = config with { };
        var defaults = config.Defaults;
        var realms = config.Realms;
        var mappings = config.DomainRealms;
        var kdcs = realms[0].Kdcs;
        var originalJson = config.ToJson();

        await using var client = KerberosClient.WithPassword("fixture-user", string.Empty, "fixture-password", config,
            new KerberosClientOptions { AutoRenewTickets = false });
        await CheckClientAsync(client, originalJson, "kdc.current.test:88");

        config.SetDomainRealm("host.example.test", EditedRealm);
        string[] editedKdcs = [EditedKdc];
        config.ReplaceRealm(0, realms[0] with { Name = EditedRealm, Kdcs = editedKdcs });
        config.SetDefaultRealm(EditedRealm);
        editedKdcs[0] = "caller-owned.test:88";

        if (alias.ResolveRealm(Host) != EditedRealm || alias.ResolveRealm("sub.example.test") != "CURRENT.TEST" ||
            alias.Defaults.DefaultRealm != EditedRealm || alias.Realms[0].Name != EditedRealm || alias.Realms[0].Kdcs.Single() != EditedKdc)
            throw new InvalidOperationException("An alias of the parsed configuration did not see the edits.");

        var expected = new KerberosEndpoint("edited.test", 1088);
        foreach (var realm in new[] { null, EditedRealm })
        {
            var endpoints = await alias.GetKdcEndpointsAsync(realm, tcp: true);
            if (endpoints.Single() != expected)
                throw new InvalidOperationException("KDC lookup did not use the edited realm and KDC.");
        }
        var passwordEndpoints = await alias.GetPasswordEndpointsAsync(EditedRealm, tcp: true);
        if (passwordEndpoints.Single() != new KerberosEndpoint("admin.current.test", 464))
            throw new InvalidOperationException("The realm edit lost the parsed password endpoint.");

        var editedJson = alias.ToJson();
        if (editedJson != File.ReadAllText(Path.Combine(reference, "configuration-edits.json")))
            throw new InvalidOperationException("The edited configuration JSON differs from the pinned Go output.");
        await CheckClientAsync(client, editedJson, EditedKdc);

        if (copy.ToJson() != originalJson || copy.ResolveRealm(Host) != "HOST.TEST" || defaults.DefaultRealm != "CURRENT.TEST" ||
            mappings["host.example.test"] != "HOST.TEST" || realms[0].Name != "CURRENT.TEST" || kdcs.Single() != "kdc.current.test:88")
            throw new InvalidOperationException("An edit changed a previously captured configuration value.");
    }

    private static async Task CheckReplacementsAsync()
    {
        const string current = "CURRENT.TEST";
        const string backup = "BACKUP.TEST";
        var reference = Path.Combine(AppContext.BaseDirectory, "Reference");
        var config = KerberosConfiguration.Load(Path.Combine(reference, "configuration-sections.conf"));
        await using var client = KerberosClient.WithPassword("fixture-user", string.Empty, "fixture-password", config,
            new KerberosClientOptions { AutoRenewTickets = false });
        var initial = config with { };
        var original = config.Realms.Single();
        var duplicate = new KerberosRealmConfiguration(current) { Kdcs = ["duplicate.test:1088"], PasswordServers = ["duplicate.test:1464"] };
        var second = new KerberosRealmConfiguration(backup) { Kdcs = ["backup.test:2088"], PasswordServers = ["backup.test:2464"] };

        foreach (var line in File.ReadLines(Path.Combine(reference, "configuration-replacements.txt")))
        {
            var fields = line.Split('\t');
            var stage = fields[0];
            var before = config with { };
            var beforeJson = config.ToJson();
            switch (stage)
            {
                case "initial":
                    break;
                case "insert":
                    var realms = new List<KerberosRealmConfiguration> { original, duplicate, second };
                    var mappings = new Dictionary<string, string>(config.DomainRealms, StringComparer.OrdinalIgnoreCase);
                    mappings.Remove("host.example.test");
                    mappings.Add("HOST.example.test", backup);
                    config.SetRealms(realms);
                    config.SetDomainRealms(mappings);
                    realms.Clear();
                    mappings.Clear();
                    if (config.ResolveRealm("HOST.example.test.") != backup)
                        throw new InvalidOperationException("The replacement map did not retain the case of its key.");
                    break;
                case "reorder":
                    config.SetRealms([duplicate, second, original]);
                    break;
                case "remove and switch default":
                    config.SetRealms([second]);
                    config.SetDefaults(config.Defaults with { DefaultRealm = backup, Forwardable = true });
                    if (initial.Defaults.DefaultRealm != current || initial.Defaults.Forwardable ||
                        initial.Realms.Single() != original || initial.ResolveRealm(Host) != "HOST.TEST")
                        throw new InvalidOperationException("Replacing the configuration values changed a prior copy.");
                    await CheckEndpointAsync(config.GetKdcEndpointsAsync(current, tcp: true), string.Empty);
                    break;
                case "nil realms, empty map":
                    config.SetRealms(null);
                    config.SetDomainRealms([]);
                    break;
                case "empty realms, empty map":
                    config.SetRealms([]);
                    break;
                case "empty realms, nil map":
                    config.SetDomainRealms(null);
                    break;
                case "nil realms, nil map":
                    config.SetRealms(null);
                    break;
                default:
                    throw new InvalidOperationException($"Unexpected replacement fixture stage {stage}.");
            }

            if (config.ResolveRealm(Host) != fields[1])
                throw new InvalidOperationException($"Unexpected domain resolution at {stage}.");
            foreach (var tcp in new[] { false, true })
            {
                await CheckEndpointAsync(config.GetKdcEndpointsAsync(null, tcp), fields[2]);
                await CheckEndpointAsync(config.GetPasswordEndpointsAsync(config.Defaults.DefaultRealm, tcp), fields[3]);
            }
            var json = config.ToJson();
            if (!Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(json))).Equals(fields[4], StringComparison.Ordinal))
                throw new InvalidOperationException($"Configuration JSON differs from pinned Go output at {stage}.");
            if (before.ToJson() != beforeJson || !ReferenceEquals(client.Config, config))
                throw new InvalidOperationException($"A replacement changed a captured snapshot or configuration reference at {stage}.");
            if (fields[2].Length == 0)
                CheckEmptyCollections(config, initial, stage, json);
            await CheckClientAsync(client, json, fields[2]);
        }
    }

    private static void CheckEmptyCollections(KerberosConfiguration config, KerberosConfiguration populated, string stage, string expectedJson)
    {
        IReadOnlyList<KerberosRealmConfiguration>? realms = stage.StartsWith("nil realms", StringComparison.Ordinal) ? null : [];
        IReadOnlyDictionary<string, string>? mappings = stage.EndsWith("nil map", StringComparison.Ordinal)
            ? null : new Dictionary<string, string>();
        var initialized = new KerberosConfiguration { Defaults = config.Defaults, Realms = realms, DomainRealms = mappings };
        var copied = config with { };
        var replaced = populated with { Defaults = config.Defaults, Realms = realms, DomainRealms = mappings };
        foreach (var value in new[] { config, initialized, copied, replaced })
        {
            if (value.Realms.Count != 0 || value.DomainRealms.Count != 0 || value.ToJson() != expectedJson)
                throw new InvalidOperationException($"An empty collection was unavailable or changed JSON at {stage}.");
        }
    }

    private static async Task CheckEndpointAsync(ValueTask<IReadOnlyList<KerberosEndpoint>> lookup, string expected)
    {
        IReadOnlyList<KerberosEndpoint> endpoints;
        try { endpoints = await lookup; }
        catch (KerberosException exception) when (expected.Length == 0 && exception.Code == KerberosErrorCode.Generic) { return; }
        if (endpoints.Count != 1 || endpoints[0].ToString() != expected)
            throw new InvalidOperationException($"Expected endpoint '{expected}', received '{string.Join(", ", endpoints)}'.");
    }

    private static async Task CheckClientAsync(KerberosClient client, string configurationJson, string kdc)
    {
        await using var output = new StringWriter();
        string? diagnosticError = null;
        try { await client.DiagnosticsAsync(output); }
        catch (KerberosException exception) when (kdc.Length == 0 && exception.Code == KerberosErrorCode.Generic)
        {
            diagnosticError = exception.Message;
        }
        var report = output.ToString();
        if (!report.Contains($"Krb5 config:\n{configurationJson}\n", StringComparison.Ordinal))
            throw new InvalidOperationException("Existing client diagnostics did not use the current configuration.");
        if (kdc.Length == 0)
        {
            var reason = $"no KDCs defined in configuration for realm {client.Config.Defaults.DefaultRealm}";
            var expected = $"error when resolving KDCs for UDP communication: {reason}\nno KDCs resolved for communication via UDP.\n" +
                $"error when resolving KDCs for TCP communication: {reason}\nno KDCs resolved for communication via TCP.";
            if (diagnosticError != expected || report.Contains("UDP KDCs:", StringComparison.Ordinal) || report.Contains("TCP KDCs:", StringComparison.Ordinal))
                throw new InvalidOperationException("Existing client diagnostics did not report the missing KDCs.");
            return;
        }
        var hosts = $$"""
            {
              "1": "{{kdc}}"
            }
            """;
        if (!report.EndsWith($"UDP KDCs: {hosts}\nTCP KDCs: {hosts}\n", StringComparison.Ordinal))
            throw new InvalidOperationException("Existing client diagnostics did not use the current default KDC.");
    }

    private static void CheckConcurrentEditsAndReads()
    {
        var first = new KerberosRealmConfiguration(EditedRealm) { Kdcs = ["first.test:88", "second.test:1088"] };
        var second = first with { Kdcs = ["third.test:2088", "fourth.test:3088"] };
        var config = new KerberosConfiguration
        {
            Defaults = new KerberosLibraryDefaults { DefaultRealm = EditedRealm },
            Realms = [first],
        };
        config.SetDomainRealms(null);
        var firstEndpoints = first.Kdcs.Order(StringComparer.Ordinal).ToArray();
        var secondEndpoints = second.Kdcs.Order(StringComparer.Ordinal).ToArray();
        var originalHosts = first.Kdcs;
        var replacementHosts = second.Kdcs;

        const int attempts = 64;
        Parallel.For(0, attempts, index =>
        {
            config.SetDomainRealm($"host{index}.test", EditedRealm);
            if (index % 2 == 0)
                config.SetRealms([first]);
            else
                config.ReplaceRealm(0, second);
            var endpoints = config.GetKdcEndpointsAsync(null, tcp: true).GetAwaiter().GetResult();
            var observed = endpoints.Select(endpoint => endpoint.ToString()).Order(StringComparer.Ordinal).ToArray();
            if (!observed.SequenceEqual(firstEndpoints) && !observed.SequenceEqual(secondEndpoints))
                throw new InvalidOperationException("A concurrent KDC lookup observed an incomplete realm replacement.");
        });

        config.ReplaceRealm(0, second);
        var latest = config.GetKdcEndpointsAsync(null, tcp: true).GetAwaiter().GetResult();
        if (!latest.Select(endpoint => endpoint.ToString()).Order(StringComparer.Ordinal).SequenceEqual(secondEndpoints) ||
            !originalHosts.SequenceEqual(new[] { "first.test:88", "second.test:1088" }) ||
            !replacementHosts.SequenceEqual(new[] { "third.test:2088", "fourth.test:3088" }) || config.DomainRealms.Count != attempts)
            throw new InvalidOperationException("Concurrent edits changed a captured endpoint list or lost a published edit.");
    }
}
