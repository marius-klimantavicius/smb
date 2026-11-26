using System.Runtime.InteropServices;

namespace Smb.Client;

internal static class LinuxLocalTime
{
    private const string Libc = "libc.so.6";
    internal static bool IsSupported { get; } = OperatingSystem.IsLinux() && Environment.Is64BitProcess && HasGlibc();

    internal static bool TryMatchLocalZone(TimeZoneInfo zone)
    {
        if (!IsSupported)
            return false;

        // A managed TZ change does not change libc's environment. A cached
        // TimeZoneInfo can also retain an earlier zone after a managed change.
        string? tz = Environment.GetEnvironmentVariable("TZ");
        if (string.IsNullOrEmpty(tz) || tz != Marshal.PtrToStringUTF8(GetEnvironmentVariable("TZ")))
            return false;

        ReadOnlySpan<char> id = tz.AsSpan(tz[0] == ':' ? 1 : 0);
        if (id.IsEmpty || id[0] == '/' || !id.SequenceEqual(zone.Id))
            return false;

        string? directory = Environment.GetEnvironmentVariable("TZDIR");
        if (directory != Marshal.PtrToStringUTF8(GetEnvironmentVariable("TZDIR")) ||
            (!string.IsNullOrEmpty(directory) && !Path.IsPathFullyQualified(directory)))
            return false;

        if (!File.Exists(Path.Combine(string.IsNullOrEmpty(directory) ? "/usr/share/zoneinfo" : directory, zone.Id)))
            return false;

        // localtime_r alone need not refresh libc's timezone selection.
        SetTimeZone();
        return true;
    }

    internal static TimeSpan? GetUtcOffset(long unixNanoseconds)
    {
        (long seconds, long remainder) = Math.DivRem(unixNanoseconds, 1_000_000_000L);
        if (remainder < 0)
            seconds--;

        if (LocalTime(in seconds, out Tm local) == IntPtr.Zero || local.Second >= 60)
            return null;

        // Reject leap-second data when libc's civil time does not match its
        // offset at the POSIX instant represented by SMB.
        TimeSpan offset = TimeSpan.FromSeconds(local.UtcOffset);
        DateTime clock = DateTimeOffset.FromUnixTimeSeconds(seconds).UtcDateTime + offset;
        return clock.Year == local.Year + 1900 && clock.Month == local.Month + 1 &&
            clock.Day == local.Day && clock.Hour == local.Hour && clock.Minute == local.Minute &&
            clock.Second == local.Second ? offset : null;
    }

    private static bool HasGlibc()
    {
        try
        {
            return GetGlibcVersion() != IntPtr.Zero;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return false;
        }
    }

    // Linux glibc LP64: nine ints followed by a C long and a pointer.
    [StructLayout(LayoutKind.Sequential)]
    private struct Tm
    {
        public int Second, Minute, Hour, Day, Month, Year, WeekDay, YearDay, IsDst;
        public nint UtcOffset;
        public IntPtr Zone;
    }

    [DllImport(Libc, EntryPoint = "gnu_get_libc_version")]
    private static extern IntPtr GetGlibcVersion();

    [DllImport(Libc, EntryPoint = "getenv")]
    private static extern IntPtr GetEnvironmentVariable([MarshalAs(UnmanagedType.LPUTF8Str)] string name);

    [DllImport(Libc, EntryPoint = "tzset")]
    private static extern void SetTimeZone();

    [DllImport(Libc, EntryPoint = "localtime_r")]
    private static extern IntPtr LocalTime(in long seconds, out Tm result);
}
