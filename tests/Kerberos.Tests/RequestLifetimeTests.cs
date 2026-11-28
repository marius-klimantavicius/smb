using System.Globalization;
using Smb.Kerberos;

public static class RequestLifetimeTests
{
    private const string Realm = "AUDIT.TEST";
    private static readonly PrincipalName Client = new PrincipalName(PrincipalNameType.Principal, "alice");
    private static readonly PrincipalName Service = new PrincipalName(PrincipalNameType.ServiceHost, "HTTP/host.audit.test");
    private static readonly DateTimeOffset Midnight = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero);

    [Fact]
    public static void MatchesPinnedLifetimeCalculations()
    {
        var fixture = Path.Combine(AppContext.BaseDirectory, "Reference", "configuration-request-lifetimes.txt");
        foreach (var row in File.ReadLines(fixture))
        {
            var fields = row.Split('\t');
            var offset = ParseLong(fields[0]);
            var lifetime = ParseLong(fields[1]);
            var clock = new FixedClock(Midnight.AddTicks(offset / TimeSpan.NanosecondsPerTick));
            var configuration = new KerberosConfiguration
            {
                Defaults = new KerberosLibraryDefaults().WithTicketLifetimeNanoseconds(lifetime).WithRenewLifetimeNanoseconds(lifetime),
            };
            var name = $"lifetime {lifetime} ns with clock offset {offset} ns";
            VerifyEncoding(name, KdcRequest.CreateAsRequestForTgt(Realm, configuration, Client, clock),
                ParseLong(fields[2]), ParseRenewUntil(fields[3]));
            VerifyEncoding(name, KdcRequest.CreateTgsRequestTemplate(Realm, configuration, Client, Service, clock: clock),
                ParseLong(fields[4]), ParseRenewUntil(fields[5]));
        }

        VerifyWiderTimeSpanAssignments();
    }

    private static void VerifyWiderTimeSpanAssignments()
    {
        var wideLifetime = TimeSpan.FromDays(365 * 300) + TimeSpan.FromTicks(1);
        var clock = new FixedClock(Midnight);
        var exactDefaults = new KerberosLibraryDefaults().WithTicketLifetimeNanoseconds(-1).WithRenewLifetimeNanoseconds(1);
        foreach (var lifetime in new[] { wideLifetime, -wideLifetime })
        {
            var configuration = new KerberosConfiguration
            {
                Defaults = exactDefaults with { TicketLifetime = lifetime, RenewLifetime = lifetime },
            };
            var expectedTill = Midnight.Add(lifetime);
            var expectedAsRenewUntil = Midnight.AddDays(2);
            DateTimeOffset? expectedTgsRenewUntil = lifetime > TimeSpan.Zero ? expectedTill : null;

            var asRequest = KdcRequest.CreateAsRequestForTgt(Realm, configuration, Client, clock);
            var tgsRequest = KdcRequest.CreateTgsRequestTemplate(Realm, configuration, Client, Service, clock: clock);
            if (asRequest.Body.Till != expectedTill || tgsRequest.Body.Till != expectedTill ||
                asRequest.Body.RenewUntil != expectedAsRenewUntil || tgsRequest.Body.RenewUntil != expectedTgsRenewUntil)
                throw new InvalidOperationException($"Request lost tick precision for TimeSpan lifetime {lifetime}.");

            VerifyEncoding("wide TimeSpan", asRequest, expectedTill.ToUnixTimeSeconds(), expectedAsRenewUntil.ToUnixTimeSeconds());
            VerifyEncoding("wide TimeSpan", tgsRequest, expectedTill.ToUnixTimeSeconds(), expectedTgsRenewUntil?.ToUnixTimeSeconds());
        }
    }

    private static void VerifyEncoding(string name, KdcRequest request, long expectedTill, long? expectedRenewUntil)
    {
        var body = KdcRequest.Decode(request.Encode()).Body;
        var till = body.Till.ToUnixTimeSeconds();
        var renewUntil = body.RenewUntil?.ToUnixTimeSeconds();
        var renewable = body.Options.IsSet(KerberosIana.FlagIndex.Renewable);
        if (till != expectedTill || renewUntil != expectedRenewUntil || renewable != expectedRenewUntil.HasValue)
            throw new InvalidOperationException($"Unexpected {request.Type} request for {name}. " +
                $"Expected Till {expectedTill}, RenewUntil {expectedRenewUntil}, Renewable {expectedRenewUntil.HasValue}. " +
                $"Got Till {till}, RenewUntil {renewUntil}, Renewable {renewable}.");
    }

    private static long? ParseRenewUntil(string value) => value == "-" ? null : ParseLong(value);

    private static long ParseLong(string value) => long.Parse(value, CultureInfo.InvariantCulture);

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
