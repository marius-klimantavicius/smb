namespace Smb.Wire;

// The Unix representation also covers FILETIME dates outside DateTimeOffset's range.
public readonly record struct FiletimeTimestamp
{
    private const int NanosecondsPerSecond = 1_000_000_000;
    internal const long GoZeroUnixSeconds = -62_135_596_800;

    public long UnixSeconds { get; init; }
    public int Nanoseconds { get; init; }
    public bool IsZero { get; init; }

    public FiletimeTimestamp(long UnixSeconds, int Nanoseconds, bool IsZero = false)
    {
        this.UnixSeconds = UnixSeconds;
        this.Nanoseconds = Nanoseconds;
        this.IsZero = IsZero;
    }

    public void Deconstruct(out long UnixSeconds, out int Nanoseconds, out bool IsZero)
    {
        UnixSeconds = this.UnixSeconds;
        Nanoseconds = this.Nanoseconds;
        IsZero = this.IsZero;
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
        return IsZero || (seconds == GoZeroUnixSeconds && nanos == 0)
            ? (GoZeroUnixSeconds, 0, true)
            : (seconds, nanos, false);
    }
}

public static class Filetime
{
    private const ulong TicksPerSecond = TimeSpan.TicksPerSecond;
    private const ulong UnixEpoch = 116_444_736_000_000_000;

    public static ulong TimeToFiletime(DateTimeOffset value)
    {
        if (value == default)
            return 0;

        return (ulong)value.ToFileTime();
    }

    public static ulong TimeToFiletime(FiletimeTimestamp value)
    {
        if (TryTimeToFiletime(value, out var filetime))
            return filetime;

        throw new ArgumentOutOfRangeException(nameof(value), "Timestamp is outside the FILETIME range.");
    }

    public static bool TryTimeToFiletime(FiletimeTimestamp value, out ulong filetime)
    {
        filetime = 0;
        var time = value.NormalizeParts();
        if (time.IsZero)
            return true;

        var ticks = time.Seconds * TicksPerSecond + time.Nanoseconds / 100 + UnixEpoch;
        if (ticks < 0 || ticks > ulong.MaxValue)
            return false;

        filetime = (ulong)ticks;
        return true;
    }

    public static FiletimeTimestamp FiletimeToTime(ulong filetime)
    {
        if (filetime == 0)
            return new FiletimeTimestamp(FiletimeTimestamp.GoZeroUnixSeconds, 0, IsZero: true);

        // The epoch offset is a whole number of seconds. The quotient fits in Int64
        // across the full UInt64 FILETIME range and the remainder stays nonnegative.
        var seconds = (long)(filetime / TicksPerSecond) - (long)(UnixEpoch / TicksPerSecond);
        return new FiletimeTimestamp(seconds, (int)(filetime % TicksPerSecond) * 100);
    }

    /// <summary>Encodes a timestamp with the pinned Go implementation's wraparound arithmetic.</summary>
    public static ulong TimeToRawFiletime(FiletimeTimestamp value)
    {
        var time = value.NormalizeParts();
        return time.IsZero ? 0 : unchecked(UnixEpoch + (ulong)time.Seconds * TicksPerSecond + (uint)time.Nanoseconds / 100);
    }

    /// <summary>Decodes a timestamp with the pinned Go implementation's unsigned epoch subtraction.</summary>
    public static FiletimeTimestamp RawFiletimeToTime(ulong filetime)
    {
        if (filetime == 0)
            return FiletimeToTime(0);

        var ticks = unchecked(filetime - UnixEpoch);
        return new FiletimeTimestamp((long)(ticks / TicksPerSecond), (int)(ticks % TicksPerSecond) * 100);
    }
}
