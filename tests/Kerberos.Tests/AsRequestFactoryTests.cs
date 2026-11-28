using System.Net;
using Smb.Kerberos;

public static class AsRequestFactoryTests
{
    private const string Realm = "AUDIT.TEST";
    private static readonly PrincipalName Client = new PrincipalName(PrincipalNameType.Principal, "alice/admin");
    private static readonly PrincipalName Service = new PrincipalName(PrincipalNameType.ServiceHost, "HTTP/host.audit.test");
    private static readonly TimeProvider Clock = new FixedClock(new DateTimeOffset(2025, 1, 2, 3, 4, 5, TimeSpan.Zero));

    [Fact]
    public static void MatchesPinnedAsRequestFactories()
    {
        var fixture = Path.Combine(AppContext.BaseDirectory, "Reference", "as-request-factories.txt");
        var reference = File.ReadLines(fixture).Select(line => line.Split('\t', 2))
            .ToDictionary(fields => fields[0], fields => Convert.FromHexString(fields[1]));

        var defaults = new KerberosConfiguration();
        var options = new KerberosClientOptions { AutoRenewTickets = false, TimeProvider = Clock };
        using var defaultClient = KerberosClient.WithPassword(Client.ToString(), Realm, "unused", defaults, options);
        Verify("default-tgt", KdcRequest.CreateAsRequestForTgt(Realm, defaults, Client, Clock));
        Verify("default-tgt", defaultClient.CreateAsRequest());

        var configured = new KerberosConfiguration
        {
            Defaults = new KerberosLibraryDefaults
            {
                DefaultRealm = "OTHER.TEST",
                KdcDefaultOptions = new KerberosFlags(0x0400_0010),
                Forwardable = true,
                Canonicalize = true,
                Proxiable = true,
                TicketLifetime = TimeSpan.FromHours(8),
                DefaultInitialTicketEncryptionTypes = ["aes128-cts-hmac-sha256-128", "unsupported", "aes128-cts-hmac-sha1-96"],
                DefaultServiceTicketEncryptionTypes = ["des3-cbc-sha1"],
            },
        };
        using var configuredClient = KerberosClient.WithPassword(Client.ToString(), Realm, "unused", configured, options);
        Verify("explicit-service", KdcRequest.CreateAsRequest(Realm, configured, Client, Service, Clock));
        Verify("explicit-service", configuredClient.CreateAsRequest(Service));

        foreach (var (name, enctypes) in new[] { ("empty-types", ""), ("unknown-types", "unknown-enctype another-unknown-enctype") })
        {
            var emptyTypes = KerberosConfiguration.Parse($"[libdefaults]\ndefault_tkt_enctypes = {enctypes}\n");
            Verify($"{name}-service", KdcRequest.CreateAsRequest(Realm, emptyTypes, Client, Service, Clock));
            Verify($"{name}-tgt", KdcRequest.CreateAsRequestForTgt(Realm, emptyTypes, Client, Clock));
            Verify($"{name}-password-change", KdcRequest.CreateAsRequestForPasswordChange(Realm, emptyTypes, Client, Clock));

            using var client = KerberosClient.WithKeytab(Client.ToString(), Realm, new Keytab(), emptyTypes, options);
            ExpectUnsupportedEncryptionTypes(() => client.CreateAsRequest());
            ExpectUnsupportedEncryptionTypes(() => client.CreateAsRequest(Service));
            ExpectUnsupportedEncryptionTypes(() => client.ChangePasswordAsync(string.Empty).GetAwaiter().GetResult());
        }

        IPAddress[] addresses = [IPAddress.Parse("::ffff:198.51.100.7"), IPAddress.Parse("2001:db8::1")];
        var renewable = configured with
        {
            Defaults = configured.Defaults with { RenewLifetime = TimeSpan.FromHours(3), ExtraAddresses = addresses },
        };
        Verify("password-change", KdcRequest.CreateAsRequestForPasswordChange(Realm, renewable, Client, Clock));

        var addressed = renewable with
        {
            Defaults = renewable.Defaults with
            {
                NoAddresses = false, TicketLifetime = TimeSpan.Zero, RenewLifetime = TimeSpan.FromHours(-1),
            },
        };
        var request = KdcRequest.CreateAsRequest(Realm, addressed, Client, Service, Clock);
        var local = HostAddress.GetLocalAddresses();
        if (!request.Body.Addresses.Take(local.Count).Select(address => address.ToIpAddress())
            .SequenceEqual(local.Select(address => address.ToIpAddress())))
            throw new InvalidOperationException("Expected the AS request to include local addresses before the configured addresses.");
        Verify("with-addresses", request with { Body = request.Body with { Addresses = request.Body.Addresses.Skip(local.Count).ToArray() } });

        var flags = new KerberosFlags([0, 0, 0, 0x10, 0x80], 33);
        var extended = configured with { Defaults = configured.Defaults with { KdcDefaultOptions = flags } };
        var extendedRequest = KdcRequest.CreateAsRequestForTgt(Realm, extended, Client, Clock);
        var expectedFlags = flags.With(KerberosIana.FlagIndex.Forwardable).With(KerberosIana.FlagIndex.Canonicalize)
            .With(KerberosIana.FlagIndex.Proxiable);
        if (KdcRequest.Decode(extendedRequest.Encode()).Body.Options != expectedFlags || extended.Defaults.KdcDefaultOptions != flags)
            throw new InvalidOperationException("Expected the AS request to preserve extended options and leave the configuration intact.");

        void Verify(string name, KdcRequest generated)
        {
            if (generated.Body.Nonce >= int.MaxValue)
                throw new InvalidOperationException($"AS request nonce is outside the pinned range for {name}.");
            var actual = (generated with { Body = generated.Body with { Nonce = 42 } }).Encode();
            if (!actual.AsSpan().SequenceEqual(reference[$"as-factory-{name}"]))
                throw new InvalidOperationException($"AS request DER differs from gokrb5 for {name}. Got {Convert.ToHexString(actual)}.");
        }
    }

    private static void ExpectUnsupportedEncryptionTypes(Action operation)
    {
        try
        {
            operation();
        }
        catch (KerberosException error) when (error.Code == KerberosErrorCode.EncryptionTypeUnsupported)
        {
            return;
        }
        throw new InvalidOperationException("Expected the client API to reject an empty initial encryption type list.");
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
