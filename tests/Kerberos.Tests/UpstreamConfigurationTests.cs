using Smb.Kerberos;

public static class UpstreamConfigurationTests
{
    [Fact]
    public static async Task MatchesUpstreamConfigurationFixturesAsync()
    {
        CheckLoad("configuration-upstream.conf", fromFile: true, realmCount: 3);
        CheckLoad("configuration-upstream-v4.conf", fromFile: true, realmCount: 2,
            expectedWarning: KerberosConfigurationError.UnsupportedDirective);
        CheckLoad("configuration-upstream-second.conf", fromFile: false, realmCount: 2, checkNoAddresses: true);
        CheckLoad("configuration-upstream-no-blank.conf", fromFile: false, realmCount: 2);
        CheckLoad("configuration-upstream-tabs.conf", fromFile: true, realmCount: 2);

        foreach (var (input, seconds) in new (string, int)[]
        {
            ("100", 100), ("12:30", 45_000), ("12:30:15", 45_015),
            ("1d12h30m15s", 131_415), ("1d12h30m", 131_400), ("1d12h", 129_600), ("1d", 86_400),
        })
        {
            Equal(TimeSpan.FromSeconds(seconds), KerberosConfiguration.ParseDuration(input), input);
        }

        const string primary = "configuration-upstream.conf";
        var config = KerberosConfiguration.Parse(File.ReadAllText(Reference(primary)), out var warning);
        Equal<KerberosConfigurationError?>(null, warning?.Kind, primary);
        foreach (var (host, expected) in new (string, string)[]
        {
            ("unknown.com", ""), ("hostname1.example.com", "EXAMPLE.COM"),
            ("hostname2.example.com", "TEST.GOKRB5"), ("one.two.three.example.com", "EXAMPLE.COM"),
            (".test.gokrb5", "TEST.GOKRB5"), ("foo.testlowercase.org", "lowercase.org"),
        })
        {
            Equal(expected, config.ResolveRealm(host), $"ResolveRealm({host})");
        }

        var edited = config with { Defaults = config.Defaults with { K5LoginDirectory = "/home/test" } };
        const string json = "configuration-upstream.json";
        Equal(File.ReadAllText(Reference(json)).ReplaceLineEndings("\n"), edited.ToJson(), json);

        var precedence = KerberosConfiguration.Parse(File.ReadAllText(Reference("configuration-upstream-precedence.conf")));
        Equal(true, precedence.Defaults.DnsLookupKdc, "configured KDC with DNS enabled");

        var kdcs = KerberosConfiguration.Parse(File.ReadAllText(Reference("configuration-upstream-kdcs.conf")));
        Equal(false, kdcs.Defaults.DnsLookupKdc, "configured KDCs with DNS disabled");
        var configured = await kdcs.GetKdcEndpointsAsync(kdcs.Defaults.DefaultRealm, tcp: true);
        SequenceEqual(new[] { "127.0.0.1:88", "127.0.0.2:88" },
            configured.Select(endpoint => endpoint.ToString()).Order(StringComparer.Ordinal), "configured KDCs with DNS disabled");

        await DnsDiscoveryTests.VerifyUpstreamKdcAsync(precedence, kdcs);
    }

    private static void CheckLoad(string fixture, bool fromFile, int realmCount,
        KerberosConfigurationError? expectedWarning = null, bool checkNoAddresses = false)
    {
        var path = Reference(fixture);
        var config = fromFile ? KerberosConfiguration.Load(path, out var warning)
            : KerberosConfiguration.Parse(File.ReadAllText(path), out warning);
        Equal(expectedWarning, warning?.Kind, $"{fixture} warning");
        var defaults = config.Defaults;
        Equal("TEST.GOKRB5", defaults.DefaultRealm, $"{fixture} default_realm");
        Equal(false, defaults.DnsLookupRealm, $"{fixture} dns_lookup_realm");
        Equal(false, defaults.DnsLookupKdc, $"{fixture} dns_lookup_kdc");
        Equal(TimeSpan.FromHours(10), defaults.TicketLifetime, $"{fixture} ticket_lifetime");
        Equal(true, defaults.Forwardable, $"{fixture} forwardable");
        Equal("FILE:/etc/krb5.keytab", defaults.DefaultKeytabName, $"{fixture} default_keytab_name");
        Equal("FILE:/home/gokrb5/client.keytab", defaults.DefaultClientKeytabName, $"{fixture} default_client_keytab_name");
        SequenceEqual(new[] { "aes256-cts-hmac-sha1-96", "aes128-cts-hmac-sha1-96" },
            defaults.DefaultInitialTicketEncryptionTypes, $"{fixture} default_tkt_enctypes");
        if (checkNoAddresses)
            Equal(true, defaults.NoAddresses, $"{fixture} noaddresses");

        Equal(realmCount, config.Realms.Count, $"{fixture} realm count");
        var first = config.Realms[0];
        Equal("TEST.GOKRB5", first.Name, $"{fixture} first realm");
        SequenceEqual(new[] { "10.80.88.88:749" }, first.AdminServers, $"{fixture} first realm admin_server");
        SequenceEqual(new[] { "10.80.88.88:464" }, first.PasswordServers, $"{fixture} first realm kpasswd_server");
        Equal("test.gokrb5", first.DefaultDomain, $"{fixture} first realm default_domain");
        SequenceEqual(new[] { "10.80.88.88:88", "assume.port.num:88", "some.other.port:1234", "10.80.88.88:88" },
            first.Kdcs, $"{fixture} first realm kdc");
        var second = config.Realms[1];
        SequenceEqual(new[] { "kerberos.example.com:88", "kerberos-1.example.com:88" }, second.Kdcs, $"{fixture} second realm kdc");
        SequenceEqual(new[] { "kerberos.example.com" }, second.AdminServers, $"{fixture} second realm admin_server");
        Equal("TEST.GOKRB5", config.DomainRealms[".test.gokrb5"], $"{fixture} .test.gokrb5");
        Equal("TEST.GOKRB5", config.DomainRealms["test.gokrb5"], $"{fixture} test.gokrb5");
    }

    private static string Reference(string fixture) => Path.Combine(AppContext.BaseDirectory, "Reference", fixture);

    private static void Equal<T>(T expected, T actual, string field)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new InvalidOperationException($"{field}: expected {expected}, received {actual}.");
    }

    private static void SequenceEqual(IEnumerable<string> expected, IEnumerable<string> actual, string field)
    {
        if (!expected.SequenceEqual(actual, StringComparer.Ordinal))
            throw new InvalidOperationException($"{field}: expected [{string.Join(", ", expected)}], received [{string.Join(", ", actual)}].");
    }
}
