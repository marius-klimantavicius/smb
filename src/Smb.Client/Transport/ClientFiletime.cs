namespace Smb.Client;

internal readonly record struct ClientFiletime
{
    private const long UnixFiletimeOffset = 116_444_736_000_000_000;

    public ulong Value { get; init; }

    internal uint LowDateTime => (uint)Value;
    internal uint HighDateTime => (uint)(Value >> 32);
    internal long Nanoseconds => unchecked(((long)Value - UnixFiletimeOffset) * 100);

    public ClientFiletime(ulong value)
    {
        Value = value;
    }

    internal static DateTimeOffset ToDateTimeOffset(long unixNanoseconds, TimeZoneInfo localZone)
    {
        var utc = DateTimeOffset.UnixEpoch.AddTicks(unixNanoseconds / 100);

        // Go's time.Unix uses the local zone at the original instant.
        // A negative remainder puts the instant in the tick before the truncated value.
        var offsetInstant = unixNanoseconds % 100 < 0 ? utc.AddTicks(-1) : utc;
        return utc.ToOffset(localZone.GetUtcOffset(offsetInstant));
    }

    internal static long ToUnixNanoseconds(DateTimeOffset value) => ToUnixNanoseconds(value.UtcTicks);

    internal static long ToUnixNanoseconds(long utcTicks) => unchecked((utcTicks - DateTimeOffset.UnixEpoch.UtcTicks) * 100);

    internal static ClientFiletime FromNanoseconds(long nanoseconds) => new ClientFiletime((ulong)(nanoseconds / 100 + UnixFiletimeOffset));
}