namespace Smb.Wire;

// The Unix representation also covers the dates outside DateTimeOffset's range
// produced by the reference's unsigned FILETIME subtraction.
public readonly record struct FiletimeTimestamp(long UnixSeconds, int Nanoseconds, bool IsZero = false)
{
    public DateTimeOffset ToDateTimeOffset() =>
        IsZero ? default : DateTimeOffset.FromUnixTimeSeconds(UnixSeconds).AddTicks(Nanoseconds / 100);

    public bool TryToDateTimeOffset(out DateTimeOffset value)
    {
        value = default;
        if (IsZero)
            return true;

        var ticks = (Int128)UnixSeconds * TimeSpan.TicksPerSecond + Nanoseconds / 100 + DateTimeOffset.UnixEpoch.Ticks;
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

    public static ulong TimeToFiletime(FiletimeTimestamp value) =>
        value.IsZero ? 0 : unchecked(UnixEpoch + (ulong)value.UnixSeconds * TicksPerSecond + (uint)value.Nanoseconds / 100);

    public static FiletimeTimestamp FiletimeToTime(ulong filetime)
    {
        if (filetime == 0)
            return new FiletimeTimestamp(-62_135_596_800, 0, IsZero: true);

        var ticks = unchecked(filetime - UnixEpoch);
        return new FiletimeTimestamp((long)(ticks / TicksPerSecond), (int)(ticks % TicksPerSecond) * 100);
    }
}
