using Smb.Kerberos;

public static class PreauthenticationTimestampTests
{
    [Fact]
    public static void MatchesPinnedTimestampFixtures()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Reference", "preauthentication-timestamp.txt");
        var fixtures = File.ReadLines(path).Select(line => line.Split('\t'))
            .ToDictionary(fields => fields[0], fields => Convert.FromHexString(fields[1]));
        var stamp = new DateTimeOffset(2025, 1, 2, 3, 4, 5, TimeSpan.Zero);

        VerifyWire("nonzero", new PreauthenticationTimestamp(stamp, 123456));
        VerifyWire("missing", new PreauthenticationTimestamp(stamp));
        VerifyWire("explicit-zero", new PreauthenticationTimestamp(stamp, 0));
        VerifyCreate("missing", stamp, null);
        VerifyCreate("fractional-offset", stamp.AddTicks(1_234_567).ToOffset(TimeSpan.FromMinutes(150)), 123456);
        VerifyCreate("submicrosecond", stamp.AddTicks(9), null);
        VerifyCreate("before-unix-epoch", DateTimeOffset.UnixEpoch.AddSeconds(-1).AddTicks(1_234_567), 123457);

        void VerifyWire(string name, PreauthenticationTimestamp expected)
        {
            var wire = fixtures[name];
            var decoded = PreauthenticationTimestamp.Decode(wire);
            if (!decoded.Time.EqualsExact(expected.Time) || decoded.Microseconds != expected.Microseconds ||
                !expected.Encode().AsSpan().SequenceEqual(wire) || !decoded.Encode().AsSpan().SequenceEqual(wire))
                throw new InvalidOperationException($"Unexpected PA-ENC-TS-ENC fields or DER for {name}.");
        }

        void VerifyCreate(string name, DateTimeOffset instant, int? microseconds)
        {
            var created = PreauthenticationTimestamp.Create(new FixedClock(instant));
            if (!created.Time.EqualsExact(instant.ToUniversalTime()) || created.Microseconds != microseconds ||
                !created.Encode().AsSpan().SequenceEqual(fixtures[name]))
                throw new InvalidOperationException($"Unexpected PA-ENC-TS-ENC construction for {name}.");

            var wholeSecondTicks = instant.UtcTicks - instant.UtcTicks % TimeSpan.TicksPerSecond;
            VerifyWire(name, new PreauthenticationTimestamp(new DateTimeOffset(wholeSecondTicks, TimeSpan.Zero), microseconds));
        }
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
