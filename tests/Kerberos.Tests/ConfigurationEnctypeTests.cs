using System.Text.Json;
using System.Text.Json.Nodes;
using Smb.Kerberos;

public static class ConfigurationEnctypeTests
{
    private const string Realm = "AUDIT.TEST";
    private static readonly PrincipalName Client = new PrincipalName(PrincipalNameType.Principal, "alice");
    private static readonly PrincipalName Service = new PrincipalName(PrincipalNameType.ServiceHost, "HTTP/host.audit.test");
    private static readonly TimeProvider Clock = new FixedClock(new DateTimeOffset(2025, 1, 2, 3, 4, 5, TimeSpan.Zero));

    [Fact]
    public static async Task AppliesConfiguredEncryptionTypesAsync()
    {
        var defaults = new KerberosConfiguration();
        var parsed = KerberosConfiguration.Parse("""
            [libdefaults]
            default_tkt_enctypes = unknown aes128-cts aes256-sha2 aes128-cts AES128-CTS rc4-hmac-exp
            default_tgs_enctypes = aes256-cts des3-cbc-sha1-kd camellia128-cts-cmac aes128-sha2
            permitted_enctypes = rc4-hmac aes128-cts des-cbc-crc aes128-cts
            allow_weak_crypto = true
            """);
        var parsedNoIds = KerberosConfiguration.Parse("""
            [libdefaults]
            default_tkt_enctypes = unknown
            default_tgs_enctypes =
            permitted_enctypes = des-cbc-crc camellia128-cts-cmac
            """);
        var editedDefault = defaults with
        {
            Defaults = defaults.Defaults with
            {
                DefaultInitialTicketEncryptionTypes = ["aes128-cts"],
                DefaultInitialTicketEncryptionTypeIds = defaults.Defaults.DefaultInitialTicketEncryptionTypeIds,
                DefaultServiceTicketEncryptionTypeIds = [EncryptionType.Aes128CtsHmacSha1, EncryptionType.Aes256CtsHmacSha1],
                PermittedEncryptionTypeIds = [],
            },
        };
        var editedParsedNames = parsed with
        {
            Defaults = parsed.Defaults with
            {
                DefaultInitialTicketEncryptionTypes = [],
                DefaultServiceTicketEncryptionTypes = ["aes128-sha1"],
                PermittedEncryptionTypes = ["unknown"],
                DefaultInitialTicketEncryptionTypeIds = parsed.Defaults.DefaultInitialTicketEncryptionTypeIds,
                DefaultServiceTicketEncryptionTypeIds = parsed.Defaults.DefaultServiceTicketEncryptionTypeIds,
                PermittedEncryptionTypeIds = parsed.Defaults.PermittedEncryptionTypeIds,
            },
        };
        var aes128 = EncryptionType.Aes128CtsHmacSha1;
        var aes256 = EncryptionType.Aes256CtsHmacSha1;
        EncryptionType[] initialIds = [(EncryptionType)26, aes128, (EncryptionType)(-42), aes128, 0];

        var editedParsedIds = parsed with
        {
            Defaults = parsed.Defaults with
            {
                DefaultInitialTicketEncryptionTypeIds = initialIds,
                DefaultServiceTicketEncryptionTypeIds = [],
                PermittedEncryptionTypeIds = [0, (EncryptionType)int.MinValue, (EncryptionType)int.MaxValue, EncryptionType.Rc4Hmac, EncryptionType.Rc4Hmac],
            },
        };
        initialIds[0] = aes256;

        var emptyInitial = defaults with
        {
            Defaults = defaults.Defaults with
            {
                DefaultInitialTicketEncryptionTypeIds = [],
                DefaultServiceTicketEncryptionTypeIds = [(EncryptionType)25, (EncryptionType)(-9), aes256, aes128, aes256],
                PermittedEncryptionTypeIds = null,
            },
        };

        var configurations = new Dictionary<string, KerberosConfiguration>
        {
            ["default"] = defaults,
            ["parsed"] = parsed,
            ["parsed-no-ids"] = parsedNoIds,
            ["edited-default"] = editedDefault,
            ["edited-parsed-names"] = editedParsedNames,
            ["edited-parsed-ids"] = editedParsedIds,
            ["empty-initial"] = emptyInitial,
        };
        var fixture = Path.Combine(AppContext.BaseDirectory, "Reference", "configuration-enctypes.txt");
        foreach (var row in File.ReadLines(fixture))
        {
            var fields = row.Split('\t');
            if (!configurations.Remove(fields[0], out var configuration))
                throw new InvalidOperationException($"Unexpected enctype configuration fixture {fields[0]}.");

            var expected = JsonNode.Parse(fields[1])!.AsObject();
            var actual = JsonNode.Parse(configuration.ToJson())!["LibDefaults"]!;
            foreach (var (key, value) in expected)
            {
                if (!JsonNode.DeepEquals(value, actual[key]))
                    throw new InvalidOperationException($"Unexpected {key} for {fields[0]}.");
            }

            var library = configuration.Defaults;
            VerifyIds(expected, "DefaultTktEnctypeIDs", library.DefaultInitialTicketEncryptionTypeIds, library.GetInitialTicketTypes());
            VerifyIds(expected, "DefaultTGSEnctypeIDs", library.DefaultServiceTicketEncryptionTypeIds, library.GetServiceTicketTypes());
            VerifyIds(expected, "PermittedEnctypeIDs", library.PermittedEncryptionTypeIds, library.GetPermittedTypes());
            VerifyBody(fields[0], fields[2], KdcRequest.CreateAsRequest(Realm, configuration, Client, Service, Clock));
            VerifyBody(fields[0], fields[3], KdcRequest.CreateTgsRequestTemplate(Realm, configuration, Client, Service, clock: Clock));
        }

        if (configurations.Count != 0)
            throw new InvalidOperationException("Missing enctype configuration fixtures.");

        var nameOnly = parsed.Defaults with { DefaultInitialTicketEncryptionTypes = ["aes256-cts"], DefaultServiceTicketEncryptionTypes = ["aes128-cts", "aes256-cts"], PermittedEncryptionTypes = [], };
        if (!nameOnly.GetInitialTicketTypes().SequenceEqual([aes256]) || !nameOnly.GetServiceTicketTypes().SequenceEqual([aes128, aes256]) || nameOnly.GetPermittedTypes().Count != 0)
            throw new InvalidOperationException("Name-only edits did not update the derived encryption types.");

        var options = new KerberosClientOptions { AutoRenewTickets = false, TimeProvider = Clock };
        await using var managedInitial = KerberosClient.WithPassword("alice", Realm, "unused", editedParsedIds, options);
        await using var managedService = KerberosClient.WithPassword("alice", Realm, "unused", emptyInitial, options);
        if (!managedInitial.CreateAsRequest(Service).Body.EncryptionTypes.SequenceEqual([aes128, aes128]) || !managedService.CreateTgsRequest(Service, Realm).Body.EncryptionTypes.SequenceEqual([aes256, aes128, aes256]))
            throw new InvalidOperationException("Managed request construction did not retain supported types in configuration order.");

        await ExpectUnsupportedAsync(() => Task.FromResult(managedInitial.CreateTgsRequest(Service, Realm)));
        await ExpectUnsupportedAsync(() => managedService.LoginAsync());

        var unknownOnly = new KerberosConfiguration { Defaults = new KerberosLibraryDefaults { DefaultInitialTicketEncryptionTypeIds = [(EncryptionType)25], DefaultServiceTicketEncryptionTypeIds = [] }, };
        await ExpectUnsupportedAsync(() => managedInitial.AsExchangeAsync(KdcRequest.CreateAsRequest(Realm, unknownOnly, Client, Service, Clock)));
        await ExpectUnsupportedAsync(() => managedService.TgsExchangeAsync(KdcRequest.CreateTgsRequestTemplate(Realm, unknownOnly, Client, Service, clock: Clock)));
    }

    private static void VerifyIds(JsonObject expected, string key, IReadOnlyList<EncryptionType>? ids, IReadOnlyList<EncryptionType> resolved)
    {
        var values = expected[key]?.Deserialize<EncryptionType[]>();
        if ((values is null) != (ids is null) || !(values ?? []).SequenceEqual(ids ?? []) || !(values ?? []).SequenceEqual(resolved))
            throw new InvalidOperationException($"The public encryption type lists disagree with {key}.");
    }

    private static void VerifyBody(string name, string expected, KdcRequest request)
    {
        var bytes = (request.Body with { Nonce = 42 }).Encode();
        if (!bytes.AsSpan().SequenceEqual(Convert.FromHexString(expected)))
            throw new InvalidOperationException($"{request.Type} body differs from gokrb5 for {name}.");
    }

    private static async Task ExpectUnsupportedAsync(Func<Task> action)
    {
        try
        {
            await action();
        }
        catch (KerberosException ex) when (ex.Code == KerberosErrorCode.EncryptionTypeUnsupported)
        {
            return;
        }

        throw new InvalidOperationException("Expected the managed exchange to require a supported encryption type.");
    }

    private sealed class FixedClock : TimeProvider
    {
        private readonly DateTimeOffset _now;

        public FixedClock(DateTimeOffset now)
        {
            _now = now;
        }

        public override DateTimeOffset GetUtcNow() => _now;
    }
}
