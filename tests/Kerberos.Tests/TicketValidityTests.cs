using System.Globalization;
using Smb.Kerberos;

internal static class TicketValidityTests
{
    internal static void Run(Ticket ticket)
    {
        DateTimeOffset now = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero).AddTicks(1234560);
        var clock = new FixedClock(now);
        var client = new PrincipalName(PrincipalNameType.Principal, "fixture");
        DateTimeOffset authTime = now.AddHours(1);
        foreach (string line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "ticket-validity.txt")))
        {
            string[] fields = line.Split('\t');
            bool hasStart = fields[1] != "-";
            DateTimeOffset start = hasStart ? now.AddTicks(ParseTicks(fields[1])) : authTime;
            DateTimeOffset end = now.AddTicks(ParseTicks(fields[2]));
            TimeSpan skew = TimeSpan.FromTicks(ParseTicks(fields[3]));
            int flag = int.Parse(fields[4], CultureInfo.InvariantCulture);
            var metadata = new KerberosServiceTicket(ticket, new(ticket.EncryptedPart.Type, []), client, ticket.Realm,
                authTime, start, end, now.AddHours(2), flag < 0 ? default : default(KerberosFlags).With(flag))
            {
                HasStartTime = hasStart
            };
            int code = int.Parse(fields[5], CultureInfo.InvariantCulture);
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

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
