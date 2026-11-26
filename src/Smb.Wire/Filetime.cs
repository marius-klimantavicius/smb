namespace Smb.Wire;

// The Unix representation also covers the dates outside DateTimeOffset's range
// produced by the reference's unsigned FILETIME subtraction.
public readonly record struct FiletimeTimestamp(long UnixSeconds, int Nanoseconds, bool IsZero = false)
{
    private const int NanosecondsPerSecond = 1_000_000_000;
    private const long GoZeroUnixSeconds = -62_135_596_800;

    /// <summary>Normalizes the Unix time parts as Go's time.Unix does and recognizes its zero time.</summary>
    public FiletimeTimestamp Normalize()
    {
        long seconds = UnixSeconds;
        int nanos = Nanoseconds;
        if ((uint)nanos >= NanosecondsPerSecond)
        {
            int extraSeconds = Math.DivRem(nanos, NanosecondsPerSecond, out nanos);
            seconds = unchecked(seconds + extraSeconds);
            if (nanos < 0)
            {
                seconds = unchecked(seconds - 1);
                nanos += NanosecondsPerSecond;
            }
        }
        return IsZero || (seconds == GoZeroUnixSeconds && nanos == 0)
            ? new(GoZeroUnixSeconds, 0, IsZero: true)
            : new(seconds, nanos);
    }

    public DateTimeOffset ToDateTimeOffset()
    {
        var time = Normalize();
        return time.IsZero ? default : DateTimeOffset.FromUnixTimeSeconds(time.UnixSeconds).AddTicks(time.Nanoseconds / 100);
    }

    public bool TryToDateTimeOffset(out DateTimeOffset value)
    {
        value = default;
        var time = Normalize();
        if (time.IsZero)
            return true;

        var ticks = (Int128)time.UnixSeconds * TimeSpan.TicksPerSecond + time.Nanoseconds / 100 + DateTimeOffset.UnixEpoch.Ticks;
        if (ticks < 0 || ticks > DateTimeOffset.MaxValue.Ticks)
            return false;

        value = new DateTimeOffset((long)ticks, TimeSpan.Zero);
        return true;
    }
}

public static class Filetime
{
    private const ulong TicksPerSecond = 10_000_000;
    private const ulong UnixEpoch = 116_444_736_000_000_000;

    public static ulong TimeToFiletime(DateTimeOffset value)
    {
        if (value == default)
            return 0;

        return unchecked((ulong)(value.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks) + UnixEpoch);
    }

    public static ulong TimeToFiletime(FiletimeTimestamp value)
    {
        var time = value.Normalize();
        return time.IsZero ? 0 : unchecked(UnixEpoch + (ulong)time.UnixSeconds * TicksPerSecond + (uint)time.Nanoseconds / 100);
    }

    public static FiletimeTimestamp FiletimeToTime(ulong filetime)
    {
        if (filetime == 0)
            return new FiletimeTimestamp(-62_135_596_800, 0, IsZero: true);

        var ticks = unchecked(filetime - UnixEpoch);
        return new FiletimeTimestamp((long)(ticks / TicksPerSecond), (int)(ticks % TicksPerSecond) * 100);
    }
}
