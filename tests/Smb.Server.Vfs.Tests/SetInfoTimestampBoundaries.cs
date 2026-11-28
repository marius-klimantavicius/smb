using System.Globalization;
using Smb.Server.Vfs;
using Filetime = Smb.Wire.Filetime;
using FiletimeTimestamp = Smb.Wire.FiletimeTimestamp;

internal static class SetInfoTimestampBoundaries
{
    private static readonly FiletimeTimestamp SeedAccess = new FiletimeTimestamp(1704161045, 123456700);
    private static readonly FiletimeTimestamp SeedWrite = new FiletimeTimestamp(1704164645, 123456700);

    public static void Run()
    {
        var windows = OperatingSystem.IsWindows();
        if (!windows && !(OperatingSystem.IsLinux() && Environment.Is64BitProcess))
            return;

        using var root = new ScratchDirectory();
        var backend = new LocalBackend(root.Path);
        var probe = Path.Combine(root.Path, "probe");
        File.WriteAllBytes(probe, []);
        var vectors = File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "Reference", "set-info-boundaries.txt"));

        foreach (var directory in new[] { false, true })
        {
            var name = directory ? "directory" : "file";
            var path = Path.Combine(root.Path, name);
            if (!directory)
                File.WriteAllBytes(path, []);
            var handle = backend.Open(new OpenOptions(name, CreateDisposition.Open, directory));
            var setter = (ISetInfoer)handle;
            try
            {
                foreach (var vector in vectors)
                {
                    var fields = vector.Split(' ');
                    var label = fields[0];
                    var input = ParseTimestamp(fields, 1);
                    // The remaining columns are the pinned Go results, including UnixNano rollovers.
                    FiletimeTimestamp? expected = label switch
                    {
                        "zero" => null,
                        "negative-one-nanosecond" or "negative-one-nanosecond-remainder" when windows => null,
                        "negative-sub-tick" or "positive-sub-tick" when windows => new FiletimeTimestamp(0, 0),
                        "just-below-min" when windows => new FiletimeTimestamp(-9_223_372_037, 145_224_200),
                        "just-above-max" when windows => new FiletimeTimestamp(9_223_372_036, 854_775_800),
                        _ => input,
                    };
                    if (expected is { } timestamp)
                        expected = OnDisk(timestamp);

                    CheckUpdate($"{label} exact access", new SetInfoRequest { LastAccessTimestamp = input }, expected ?? SeedAccess, SeedWrite);
                    CheckUpdate($"{label} exact write", new SetInfoRequest { LastWriteTimestamp = input }, SeedWrite, expected ?? SeedWrite);
                    if (input.Nanoseconds % 100 == 0)
                    {
                        var legacy = input.ToDateTimeOffset();
                        CheckUpdate($"{label} DateTimeOffset access", new SetInfoRequest { LastAccessTime = legacy }, expected ?? SeedAccess, SeedWrite);
                        CheckUpdate($"{label} DateTimeOffset write", new SetInfoRequest { LastWriteTime = legacy }, SeedWrite, expected ?? SeedWrite);
                    }
                }

                CheckUpdate("both Go zero", new SetInfoRequest
                {
                    LastAccessTime = DateTimeOffset.MinValue.ToOffset(TimeSpan.FromHours(2)),
                    LastWriteTime = DateTimeOffset.UnixEpoch,
                    LastWriteTimestamp = Filetime.FiletimeToTime(0),
                }, SeedAccess, SeedWrite);
                CheckUpdate("both omitted", new SetInfoRequest(), SeedAccess, SeedWrite);
            }
            finally
            {
                handle.Close();
            }

            void CheckUpdate(string step, SetInfoRequest request, FiletimeTimestamp access, FiletimeTimestamp write)
            {
                setter.SetInfo(new SetInfoRequest { LastAccessTimestamp = SeedAccess, LastWriteTimestamp = SeedWrite });
                setter.SetInfo(request);
                var stat = handle.Stat();
                var actualAccess = File.GetLastAccessTimeUtc(path);
                var actualWrite = File.GetLastWriteTimeUtc(path);
                if (stat.LastWriteTimestamp != write || stat.LastWrite != write.ToDateTimeOffset() ||
                    actualAccess != access.ToDateTimeOffset().UtcDateTime || actualWrite != write.ToDateTimeOffset().UtcDateTime)
                    throw new InvalidOperationException($"{name} {step} expected access {access} and write {write}, " +
                        $"got disk access {actualAccess:O}, disk write {actualWrite:O}, and handle write {stat.LastWriteTimestamp}");
            }
        }

        FiletimeTimestamp OnDisk(FiletimeTimestamp expected)
        {
            // Calibrate filesystem range limits independently of the VFS conversion.
            var time = expected.ToDateTimeOffset();
            File.SetLastWriteTimeUtc(probe, time.UtcDateTime);
            var stored = new DateTimeOffset(File.GetLastWriteTimeUtc(probe));
            return stored == time ? expected : new FiletimeTimestamp(stored.ToUnixTimeSeconds(), (int)(stored.UtcTicks % TimeSpan.TicksPerSecond) * 100);
        }
    }

    private static FiletimeTimestamp ParseTimestamp(string[] fields, int index) => new FiletimeTimestamp(long.Parse(fields[index], CultureInfo.InvariantCulture), int.Parse(fields[index + 1], CultureInfo.InvariantCulture));
}
