namespace Smb.Wire;

// The Unix representation also covers FILETIME dates outside DateTimeOffset's range.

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
            return new FiletimeTimestamp(FiletimeTimestamp.GoZeroUnixSeconds, 0, isZero: true);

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
