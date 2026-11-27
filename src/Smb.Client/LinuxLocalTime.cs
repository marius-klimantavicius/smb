using System.Runtime.InteropServices;

namespace Smb.Client;

internal static class LinuxLocalTime
{
    private const string Libc = "libc.so.6";
    private const string SystemLocalTime = "/etc/localtime";
    private const string ZoneInfoDirectory = "/usr/share/zoneinfo";
    private static volatile SystemZoneMatch? systemZoneMatch;

    internal static bool IsSupported { get; } = OperatingSystem.IsLinux() && Environment.Is64BitProcess && HasGlibc();

    internal static OffsetSource MatchLocalZone(TimeZoneInfo zone)
    {
        if (!IsSupported)
            return OffsetSource.None;

        // A managed TZ change does not change libc's environment. A cached
        // TimeZoneInfo can also retain an earlier zone after a managed change.
        var nativeTz = Marshal.PtrToStringUTF8(GetEnvironmentVariable("TZ"));
        if (Environment.GetEnvironmentVariable("TZ") != nativeTz)
            return OffsetSource.None;

        var directory = Environment.GetEnvironmentVariable("TZDIR");
        if (directory != Marshal.PtrToStringUTF8(GetEnvironmentVariable("TZDIR")) ||
            (!string.IsNullOrEmpty(directory) && !Path.IsPathFullyQualified(directory)))
            return OffsetSource.None;

        // Go and .NET use UTC for an empty TZ. glibc can load a file named
        // Universal from TZDIR in this case, so use the known offset directly.
        if (nativeTz is "")
            return zone.Equals(TimeZoneInfo.Utc) ? OffsetSource.Utc : OffsetSource.None;

        var zoneDirectory = string.IsNullOrEmpty(directory) ? ZoneInfoDirectory : directory;
        if (nativeTz is null)
        {
            // Recheck the files when .NET replaces its local-zone snapshot or TZDIR changes.
            var match = systemZoneMatch;
            if (match is null || !ReferenceEquals(match.Zone, zone) || match.Directory != zoneDirectory)
            {
                match = new SystemZoneMatch(zone, zoneDirectory, VerifySystemZone(zone, zoneDirectory));
                systemZoneMatch = match;
            }
            if (!match.Verified)
                return OffsetSource.None;
        }
        else
        {
            var id = nativeTz.AsSpan(nativeTz[0] == ':' ? 1 : 0);
            if (id.IsEmpty || id[0] == '/' || !id.SequenceEqual(zone.Id) ||
                !File.Exists(Path.Combine(zoneDirectory, zone.Id)))
                return OffsetSource.None;
        }

        // localtime_r alone need not refresh libc's timezone selection.
        SetTimeZone();
        return OffsetSource.Libc;
    }

    internal static int? GetUtcOffsetSeconds(long unixNanoseconds)
    {
        (var seconds, var remainder) = Math.DivRem(unixNanoseconds, 1_000_000_000L);
        if (remainder < 0)
            seconds--;

        if (LocalTime(in seconds, out var local) == IntPtr.Zero || local.Second >= 60)
            return null;

        // Reject leap-second data when libc's civil time does not match its
        // offset at the POSIX instant represented by SMB.
        // TZif stores offsets as signed 32-bit seconds, even though tm_gmtoff is a C long.
        var offset = checked((int)local.UtcOffset);
        var clock = DateTime.UnixEpoch.AddTicks((seconds + offset) * TimeSpan.TicksPerSecond);
        return clock.Year == local.Year + 1900 && clock.Month == local.Month + 1 &&
            clock.Day == local.Day && clock.Hour == local.Hour && clock.Minute == local.Minute &&
            clock.Second == local.Second ? offset : null;
    }

    private static bool VerifySystemZone(TimeZoneInfo zone, string directory)
    {
        // Match the cached managed rules and the TZif data of the installed
        // zone. A copied localtime file can identify the same zone as a link.
        if (zone.Id == "Local" || Path.IsPathRooted(zone.Id) ||
            !TimeZoneInfo.TryFindSystemTimeZoneById(zone.Id, out var installed) ||
            !zone.HasSameRules(installed))
            return false;

        try
        {
            var local = File.ReadAllBytes(SystemLocalTime);
            return local.AsSpan().StartsWith("TZif"u8) &&
                local.AsSpan().SequenceEqual(File.ReadAllBytes(Path.Combine(directory, zone.Id)));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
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

    [DllImport(Libc, EntryPoint = "gnu_get_libc_version")]
    private static extern IntPtr GetGlibcVersion();

    [DllImport(Libc, EntryPoint = "getenv")]
    private static extern IntPtr GetEnvironmentVariable([MarshalAs(UnmanagedType.LPUTF8Str)] string name);

    [DllImport(Libc, EntryPoint = "tzset")]
    private static extern void SetTimeZone();

    [DllImport(Libc, EntryPoint = "localtime_r")]
    private static extern IntPtr LocalTime(in long seconds, out Tm result);

    internal enum OffsetSource { None, Utc, Libc }

    private sealed record SystemZoneMatch
    {
        public TimeZoneInfo Zone { get; init; }
        public string Directory { get; init; }
        public bool Verified { get; init; }

        public SystemZoneMatch(TimeZoneInfo Zone, string Directory, bool Verified)
        {
            this.Zone = Zone;
            this.Directory = Directory;
            this.Verified = Verified;
        }

        public void Deconstruct(out TimeZoneInfo Zone, out string Directory, out bool Verified)
        {
            Zone = this.Zone;
            Directory = this.Directory;
            Verified = this.Verified;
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
}
