using Smb.Kerberos;

public static class KerberosErrorMessageTests
{
    [Fact]
    public static void MatchesPinnedErrorMessages()
    {
        var fixtures = File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "krb-errors.txt"))
            .Select(line => line.Split('\t', 3)).ToDictionary(row => row[0]);
        var serverSecond = DateTimeOffset.FromUnixTimeSeconds(1700000000);
        var now = serverSecond.AddTicks(1_234_567);
        const string realm = "EXAMPLE.TEST";
        const string text = "拒否 – accès refusé 🔒";
        var service = new PrincipalName(PrincipalNameType.ServiceInstance, "krbtgt/EXAMPLE.TEST");

        var current = KerberosErrorMessage.Create(service, realm, KerberosErrorCode.Generic, text, new FixedClock(now));
        Equal(now, current.ServerTime, "factory time");
        Equal(TimeSpan.Zero, current.ServerTime.Offset, "factory offset");
        Equal(123456, current.ServerMicroseconds, "factory microseconds");
        Equal(text, current.Text, "factory text");
        Check("text", current);

        var omitted = new KerberosErrorMessage(KerberosErrorCode.Generic, serverSecond, 0, realm, service);
        Check("omitted", omitted);
        var empty = KerberosErrorMessage.Create(service, realm, KerberosErrorCode.Generic, "", new FixedClock(serverSecond));
        Equal("", empty.Text, "empty factory text");
        Check("omitted", empty);
        var decodedEmpty = Check("empty", empty with
        {
            ClientTime = DateTimeOffset.MinValue,
            ClientMicroseconds = 0,
            ClientRealm = "",
            Data = [],
        });
        Equal(0, decodedEmpty.Data?.Length, "empty data length");
        Equal(null, decodedEmpty.ClientTime, "omitted zero client time");
        Equal(null, decodedEmpty.ClientMicroseconds, "omitted zero client microseconds");
        Equal(null, decodedEmpty.ClientRealm, "omitted empty client realm");
        Equal(null, decodedEmpty.Text, "omitted empty text");

        var clientSecond = serverSecond.AddSeconds(-1);
        var decodedPopulated = Check("populated", current with
        {
            Code = KerberosErrorCode.PreauthenticationRequired,
            ClientTime = clientSecond.AddTicks(6_543_210),
            ClientMicroseconds = 654321,
            ClientRealm = "例.TEST",
            Client = new PrincipalName(PrincipalNameType.Principal, "用户/α"),
            Data = [0x30, 0x00],
        });
        Equal(clientSecond, decodedPopulated.ClientTime, "client time at second precision");
        Equal(654321, decodedPopulated.ClientMicroseconds, "decoded client microseconds");
        Equal("例.TEST", decodedPopulated.ClientRealm, "decoded client realm");
        Equal("用户/α", decodedPopulated.Client?.ToString(), "decoded client name");
        Equal(text, decodedPopulated.Text, "decoded Unicode text");

        var decodedEpoch = Check("client-epoch", omitted with { ClientTime = DateTimeOffset.UnixEpoch, ClientMicroseconds = 0 });
        Equal(DateTimeOffset.UnixEpoch, decodedEpoch.ClientTime, "explicit Unix epoch");

        KerberosErrorMessage Check(string name, KerberosErrorMessage message)
        {
            var fixture = fixtures[name];
            var expected = Convert.FromHexString(fixture[1]);
            Equal(Convert.ToHexString(expected), Convert.ToHexString(message.Encode()), $"{name} encoding");
            var error = message.ToException();
            Equal(fixture[2], error.Message, $"{name} exception message");
            Equal(message.Code, error.Code, $"{name} exception code");
            Equal(true, ReferenceEquals(message, error.ProtocolError), $"{name} exception protocol error");

            var decoded = KerberosErrorMessage.Decode(expected);
            Equal(serverSecond, decoded.ServerTime, $"{name} decoded server time");
            Equal(message.ServerMicroseconds, decoded.ServerMicroseconds, $"{name} decoded server microseconds");
            Equal(fixture[2], decoded.ToException().Message, $"{name} decoded exception message");
            Equal(Convert.ToHexString(expected), Convert.ToHexString(decoded.Encode()), $"{name} re-encoding");
            return decoded;
        }
    }

    private static void Equal<T>(T expected, T actual, string field)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new InvalidOperationException($"KRB-ERROR {field} expected '{expected}', received '{actual}'.");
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
