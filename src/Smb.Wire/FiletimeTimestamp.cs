namespace Smb.Wire;

public readonly record struct FiletimeTimestamp
{
    private const int NanosecondsPerSecond = 1_000_000_000;
    internal const long GoZeroUnixSeconds = -62_135_596_800;

    public long UnixSeconds { get; init; }
    public int Nanoseconds { get; init; }
    public bool IsZero { get; init; }

    public FiletimeTimestamp(long unixSeconds, int nanoseconds, bool isZero = false)
    {
        UnixSeconds = unixSeconds;
        Nanoseconds = nanoseconds;
        IsZero = isZero;
    }

    /// <summary>Normalizes the Unix time parts and recognizes Go's zero time.</summary>
    public FiletimeTimestamp Normalize()
    {
        var (seconds, nanos, zero) = NormalizeParts();
        return new FiletimeTimestamp(checked((long)seconds), nanos, zero);
    }

    public DateTimeOffset ToDateTimeOffset()
    {
        if (TryToDateTimeOffset(out var time))
            return time;

        throw new ArgumentOutOfRangeException(nameof(UnixSeconds), "Timestamp is outside the DateTimeOffset range.");
    }

    public bool TryToDateTimeOffset(out DateTimeOffset value)
    {
        value = default;

        var time = NormalizeParts();
        if (time.IsZero)
            return true;

        var ticks = time.Seconds * TimeSpan.TicksPerSecond + time.Nanoseconds / 100 + DateTimeOffset.UnixEpoch.Ticks;
        if (ticks < 0 || ticks > DateTimeOffset.MaxValue.Ticks)
            return false;

        value = new DateTimeOffset((long)ticks, TimeSpan.Zero);
        return true;
    }

    internal (Int128 Seconds, int Nanoseconds, bool IsZero) NormalizeParts()
    {
        Int128 seconds = UnixSeconds;

        var nanos = Nanoseconds;
        if ((uint)nanos >= NanosecondsPerSecond)
        {
            var extraSeconds = Math.DivRem(nanos, NanosecondsPerSecond, out nanos);
            seconds += extraSeconds;
            if (nanos < 0)
            {
                seconds--;
                nanos += NanosecondsPerSecond;
            }
        }

        return IsZero || (seconds == GoZeroUnixSeconds && nanos == 0) ? (GoZeroUnixSeconds, 0, true) : (seconds, nanos, false);
    }
}