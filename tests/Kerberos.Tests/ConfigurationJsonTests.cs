using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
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
        CheckExactDurations(defaults);
        CheckParsedAddressAndEndpointLists();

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

        await CheckSectionsAsync();
    }

    private static void CheckParsedAddressAndEndpointLists()
    {
        const string input = """
            [libdefaults]
            extra_addresses =
            extra_addresses = invalid
            [realms]
            MISSING.TEST = {
                default_domain = missing.test
            }
            BLANK.TEST = {
                admin_server =
                kdc =
                kpasswd_server =
                master_kdc =
            }
            """;
        var parsed = KerberosConfiguration.Parse(input);
        using var empty = JsonDocument.Parse(parsed.ToJson());
        JsonElement realms = empty.RootElement.GetProperty("Realms");
        if (parsed.Defaults.ExtraAddresses.Count != 0 ||
            empty.RootElement.GetProperty("LibDefaults").GetProperty("ExtraAddresses").ValueKind != JsonValueKind.Null)
            throw new InvalidOperationException("A directive with no valid IP addresses changed the address list.");

        CheckEndpoint("AdminServer", "");
        CheckEndpoint("KDC", ":88");
        CheckEndpoint("KPasswdServer", "");
        CheckEndpoint("MasterKDC", "");

        var populated = KerberosConfiguration.Parse("""
            [libdefaults]
            extra_addresses = 192.0.2.1,invalid,2001:db8::8
            extra_addresses = invalid
            extra_addresses = 192.0.2.1
            """);
        string[] addresses = ["192.0.2.1", "2001:db8::8", "192.0.2.1"];
        using var json = JsonDocument.Parse(populated.ToJson());
        if (!addresses.SequenceEqual(populated.Defaults.ExtraAddresses.Select(address => address.ToString())) ||
            !addresses.SequenceEqual(json.RootElement.GetProperty("LibDefaults").GetProperty("ExtraAddresses")
                .EnumerateArray().Select(address => address.GetString())))
            throw new InvalidOperationException("Parsed extra addresses did not retain their values and order.");

        void CheckEndpoint(string field, string blankValue)
        {
            if (realms[0].GetProperty(field).ValueKind != JsonValueKind.Null ||
                realms[1].GetProperty(field).GetArrayLength() != 1 || realms[1].GetProperty(field)[0].GetString() != blankValue)
                throw new InvalidOperationException($"Parsing did not distinguish an omitted {field} from a blank directive.");
        }
    }

    private static void CheckExactDurations(KerberosConfiguration configuration)
    {
        foreach (string row in File.ReadLines(Reference("configuration-durations.txt")))
        {
            string[] fields = row.Split('\t');
            long skew = long.Parse(fields[0], CultureInfo.InvariantCulture);
            long renew = long.Parse(fields[1], CultureInfo.InvariantCulture);
            long ticket = long.Parse(fields[2], CultureInfo.InvariantCulture);
            var parsed = KerberosConfiguration.Parse(FormattableString.Invariant($"""
                [libdefaults]
                clockskew = {skew}ns
                renew_lifetime = {renew}ns
                ticket_lifetime = {ticket}ns
                """));
            CheckDurationViews(parsed, (skew, renew, ticket));

            var assigned = configuration.Defaults.WithClockSkewNanoseconds(skew)
                .WithRenewLifetimeNanoseconds(renew).WithTicketLifetimeNanoseconds(ticket);
            CheckDurationViews(configuration with { Defaults = assigned with { Forwardable = true } }, (skew, renew, ticket));

            long wholeTickSkew = skew - skew % TimeSpan.NanosecondsPerTick;
            long wholeTickRenew = renew - renew % TimeSpan.NanosecondsPerTick;
            long wholeTickTicket = ticket - ticket % TimeSpan.NanosecondsPerTick;
            var edited = parsed.Defaults with { ClockSkew = parsed.Defaults.ClockSkew };
            CheckDurationViews(parsed with { Defaults = edited }, (wholeTickSkew, renew, ticket));
            edited = edited with { RenewLifetime = edited.RenewLifetime };
            CheckDurationViews(parsed with { Defaults = edited }, (wholeTickSkew, wholeTickRenew, ticket));
            edited = edited with { TicketLifetime = edited.TicketLifetime };
            CheckDurationViews(parsed with { Defaults = edited }, (wholeTickSkew, wholeTickRenew, wholeTickTicket));
            CheckDurationViews(parsed, (skew, renew, ticket));
        }

        CheckDurationViews(configuration, (300_000_000_000, 0, 86_400_000_000_000));
        foreach (TimeSpan duration in new[] { TimeSpan.MinValue, TimeSpan.MaxValue })
        {
            var skew = configuration with { Defaults = configuration.Defaults with { ClockSkew = duration } };
            var renew = configuration with { Defaults = configuration.Defaults with { RenewLifetime = duration } };
            var ticket = configuration with { Defaults = configuration.Defaults with { TicketLifetime = duration } };
            if (skew.Defaults.ClockSkew != duration || renew.Defaults.RenewLifetime != duration || ticket.Defaults.TicketLifetime != duration)
                throw new InvalidOperationException("A TimeSpan assignment outside the Go duration range lost its value.");

            AssertDurationOverflow(() => skew.Defaults.GetClockSkewNanoseconds());
            AssertDurationOverflow(() => renew.Defaults.GetRenewLifetimeNanoseconds());
            AssertDurationOverflow(() => ticket.Defaults.GetTicketLifetimeNanoseconds());
            AssertDurationOverflow(() => skew.ToJson());
            AssertDurationOverflow(() => renew.ToJson());
            AssertDurationOverflow(() => ticket.ToJson());
        }
    }

    private static void CheckDurationViews(KerberosConfiguration configuration, (long Skew, long Renew, long Ticket) expected)
    {
        KerberosLibraryDefaults defaults = configuration.Defaults;
        var exact = (defaults.GetClockSkewNanoseconds(), defaults.GetRenewLifetimeNanoseconds(), defaults.GetTicketLifetimeNanoseconds());
        if (exact != expected)
            throw new InvalidOperationException($"Expected exact durations {expected}, received {exact}.");

        var ticks = (defaults.ClockSkew.Ticks, defaults.RenewLifetime.Ticks, defaults.TicketLifetime.Ticks);
        if (ticks != (expected.Skew / TimeSpan.NanosecondsPerTick, expected.Renew / TimeSpan.NanosecondsPerTick,
            expected.Ticket / TimeSpan.NanosecondsPerTick))
            throw new InvalidOperationException($"Unexpected TimeSpan ticks {ticks} for exact durations {expected}.");

        using JsonDocument json = JsonDocument.Parse(configuration.ToJson());
        JsonElement library = json.RootElement.GetProperty("LibDefaults");
        var serialized = (library.GetProperty("Clockskew").GetInt64(), library.GetProperty("RenewLifetime").GetInt64(),
            library.GetProperty("TicketLifetime").GetInt64());
        if (serialized != expected)
            throw new InvalidOperationException($"Expected JSON durations {expected}, received {serialized}.");
    }

    private static void AssertDurationOverflow(Action convert)
    {
        try { convert(); }
        catch (OverflowException) { return; }
        throw new InvalidOperationException("Expected overflow converting a TimeSpan to signed 64-bit nanoseconds.");
    }

    private static async Task CheckSectionsAsync()
    {
        string input = File.ReadAllText(Reference("configuration-sections.conf"));
        JsonNode withRealms = JsonNode.Parse(ReadJsonFixture("configuration-sections.json"))!;
        JsonNode withoutRealms = withRealms.DeepClone();
        withoutRealms["Realms"] = null;
        (string Name, string Suffix, bool HasRealms)[] cases =
        [
            ("repeated sections and comments", "", true),
            ("adjacent known headers", "[realms]\n[libdefaults]\n[domain_realm]", true),
            ("adjacent unknown header at EOF", "[realms]\n[plugins]", true),
            ("empty realms at EOF", "[realms]", false),
            ("blank line before unknown header", "[realms]\n\n[plugins]", false),
            ("whitespace-only line before known header", "[realms]\n \t\n[libdefaults]", false),
            ("realms as the last adjacent header", "[plugins]\n[domain_realm]\n[realms]", false)
        ];

        foreach (var (name, suffix, hasRealms) in cases)
        {
            string text = input + suffix;
            using var reader = new StringReader(text);
            var fromString = KerberosConfiguration.Parse(text, out var stringWarning);
            var fromReader = KerberosConfiguration.Parse(reader, out var readerWarning);
            if (stringWarning is not null || readerWarning is not null)
                throw new InvalidOperationException($"Unexpected configuration warning for {name}.");

            JsonNode expected = hasRealms ? withRealms : withoutRealms;
            await CheckSectionValuesAsync(fromString, $"{name} (string)", hasRealms, expected);
            await CheckSectionValuesAsync(fromReader, $"{name} (TextReader)", hasRealms, expected);
        }
    }

    private static async Task CheckSectionValuesAsync(KerberosConfiguration config, string name, bool hasRealms, JsonNode expected)
    {
        if (config.Defaults.DefaultRealm != "CURRENT.TEST" || config.Defaults.Forwardable ||
            config.Defaults.ReverseDns || !config.Defaults.Canonicalize)
            throw new InvalidOperationException($"Repeated libdefaults changed the wrong settings for {name}.");

        if (config.DomainRealms.Count != 3 || config.ResolveRealm("sub.example.test") != "CURRENT.TEST" ||
            config.ResolveRealm("host.example.test.") != "HOST.TEST" || config.ResolveRealm("retained.test") != "RETAINED.TEST" ||
            config.ResolveRealm("unmapped.test") != "")
            throw new InvalidOperationException($"Repeated domain_realm changed realm resolution for {name}.");

        if (config.Realms.Count != (hasRealms ? 1 : 0))
            throw new InvalidOperationException($"Unexpected realm count for {name}.");
        if (hasRealms)
        {
            var realm = config.Realms.Single();
            if (realm.Name != "CURRENT.TEST" || realm.Kdcs.Single() != "kdc.current.test:88" ||
                realm.AdminServers.Single() != "admin.current.test:749" || realm.PasswordServers.Single() != "admin.current.test:464" ||
                (await config.GetKdcEndpointsAsync(null, true)).Single() != new KerberosEndpoint("kdc.current.test", 88) ||
                (await config.GetPasswordEndpointsAsync(realm.Name, true)).Single() != new KerberosEndpoint("admin.current.test", 464))
                throw new InvalidOperationException($"Repeated realms changed the active endpoints for {name}.");
        }

        string json = config.ToJson();
        if (!JsonNode.DeepEquals(expected, JsonNode.Parse(json)))
            throw new InvalidOperationException($"Configuration JSON mismatch for {name}.\nExpected\n{expected}\nActual\n{json}");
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
