using System.Globalization;
using Smb.Kerberos;

public static class TicketValidityTests
{
    [Fact]
    public static void MatchesTicketValidityFixtures()
    {
        var ticket = Ticket.Decode(KerberosTestFixtures.Hex("ticket"));
        var now = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero).AddTicks(1234560);
        var clock = new FixedClock(now);
        var client = new PrincipalName(PrincipalNameType.Principal, "fixture");
        var authTime = now.AddHours(1);
        foreach (var line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "ticket-validity.txt")))
        {
            var fields = line.Split('\t');
            var hasStart = fields[1] != "-";
            var start = hasStart ? now.AddTicks(ParseTicks(fields[1])) : authTime;
            var end = now.AddTicks(ParseTicks(fields[2]));
            var skew = TimeSpan.FromTicks(ParseTicks(fields[3]));
            var flag = int.Parse(fields[4], CultureInfo.InvariantCulture);
            var metadata = new KerberosServiceTicket(ticket, new EncryptionKey(ticket.EncryptedPart.Type, []), client, ticket.Realm,
                authTime, start, end, now.AddHours(2), flag < 0 ? default : default(KerberosFlags).With(flag))
            {
                HasStartTime = hasStart,
            };
            var code = int.Parse(fields[5], CultureInfo.InvariantCulture);
            try
            {
                metadata.ValidateLifetime(skew, clock);
            }
            catch (KerberosException error) when ((int)error.Code == code && error.Message == fields[7] &&
                error.ProtocolError is { } protocol && protocol.Code == error.Code && protocol.Text == fields[6] &&
                protocol.Service.Matches(ticket.Service) && protocol.ServiceRealm == ticket.Realm &&
                protocol.ServerTime == now && protocol.ServerMicroseconds == 123456)
            {
                continue;
            }
            if (code != 0)
                throw new InvalidOperationException($"Ticket lifetime case {fields[0]} should have failed with code {code}.");
        }
    }

    private static long ParseTicks(string value) => long.Parse(value, CultureInfo.InvariantCulture);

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
