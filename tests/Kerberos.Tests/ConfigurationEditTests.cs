using Smb.Kerberos;

internal static class ConfigurationEditTests
{
    private const string Host = "host.example.test.";
    private const string EditedRealm = "EDITED.TEST";
    private const string EditedKdc = "edited.test:1088";

    internal static async Task RunAsync()
    {
        await CheckParsedConfigurationAsync();
        CheckConcurrentEditsAndReads();
    }

    private static async Task CheckParsedConfigurationAsync()
    {
        string reference = Path.Combine(AppContext.BaseDirectory, "Reference");
        var config = KerberosConfiguration.Load(Path.Combine(reference, "configuration-sections.conf"));
        var alias = config;
        var copy = config with { };
        var defaults = config.Defaults;
        var realms = config.Realms;
        var mappings = config.DomainRealms;
        var kdcs = realms[0].Kdcs;
        string originalJson = config.ToJson();

        using var client = KerberosClient.WithPassword("fixture-user", string.Empty, "fixture-password", config,
            new() { AutoRenewTickets = false });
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
        foreach (string? realm in new[] { null, EditedRealm })
        {
            var endpoints = await alias.GetKdcEndpointsAsync(realm, tcp: true);
            if (endpoints.Single() != expected)
                throw new InvalidOperationException("KDC lookup did not use the edited realm and KDC.");
        }
        var passwordEndpoints = await alias.GetPasswordEndpointsAsync(EditedRealm, tcp: true);
        if (passwordEndpoints.Single() != new KerberosEndpoint("admin.current.test", 464))
            throw new InvalidOperationException("The realm edit lost the parsed password endpoint.");

        string editedJson = alias.ToJson();
        if (editedJson != File.ReadAllText(Path.Combine(reference, "configuration-edits.json")))
            throw new InvalidOperationException("The edited configuration JSON differs from the pinned Go output.");
        await CheckClientAsync(client, editedJson, EditedKdc);

        if (copy.ToJson() != originalJson || copy.ResolveRealm(Host) != "HOST.TEST" || defaults.DefaultRealm != "CURRENT.TEST" ||
            mappings["host.example.test"] != "HOST.TEST" || realms[0].Name != "CURRENT.TEST" || kdcs.Single() != "kdc.current.test:88")
            throw new InvalidOperationException("An edit changed a previously captured configuration value.");
    }

    private static async Task CheckClientAsync(KerberosClient client, string configurationJson, string kdc)
    {
        using var output = new StringWriter();
        await client.DiagnosticsAsync(output);
        string report = output.ToString();
        string hosts = $$"""
            {
              "1": "{{kdc}}"
            }
            """;
        if (!report.Contains($"Krb5 config:\n{configurationJson}\n", StringComparison.Ordinal) ||
            !report.EndsWith($"UDP KDCs: {hosts}\nTCP KDCs: {hosts}\n", StringComparison.Ordinal))
            throw new InvalidOperationException("Existing client diagnostics did not use the current configuration and default KDC.");
    }

    private static void CheckConcurrentEditsAndReads()
    {
        var first = new KerberosRealmConfiguration(EditedRealm) { Kdcs = ["first.test:88", "second.test:1088"] };
        var second = first with { Kdcs = ["third.test:2088", "fourth.test:3088"] };
        var config = new KerberosConfiguration
        {
            Defaults = new() { DefaultRealm = EditedRealm },
            Realms = [first]
        };
        string[] firstEndpoints = first.Kdcs.Order(StringComparer.Ordinal).ToArray();
        string[] secondEndpoints = second.Kdcs.Order(StringComparer.Ordinal).ToArray();
        var originalHosts = first.Kdcs;
        var replacementHosts = second.Kdcs;

        const int attempts = 64;
        Parallel.For(0, attempts, index =>
        {
            config.SetDomainRealm($"host{index}.test", EditedRealm);
            config.ReplaceRealm(0, index % 2 == 0 ? first : second);
            var endpoints = config.GetKdcEndpointsAsync(null, tcp: true).GetAwaiter().GetResult();
            string[] observed = endpoints.Select(endpoint => endpoint.ToString()).Order(StringComparer.Ordinal).ToArray();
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
