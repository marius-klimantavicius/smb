using System.Diagnostics;
using System.Globalization;
using System.Reflection;
using Smb.Client;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

internal static class MetadataMeasurements
{
    private const long UnixEpochFiletime = 116_444_736_000_000_000;
    private const long ModernTime = 1_704_164_645_123_456_700;
    private const uint Attributes = (uint)(FileAttributes.Archive | FileAttributes.ReadOnly);
    private static readonly string[] TimeProperties = [nameof(SmbFileStat.CreationTime), nameof(SmbFileStat.LastAccessTime),
        nameof(SmbFileStat.LastWriteTime), nameof(SmbFileStat.ChangeTime)];

    internal static void Run(string offsets, string? verifiedZone = null)
    {
        bool exactApi = offsets switch
        {
            "pre-offset" => false,
            "exact-offset" => true,
            _ => throw new ArgumentException("Expected 'pre-offset' or 'exact-offset'.", nameof(offsets))
        };
        string? tz = Environment.GetEnvironmentVariable("TZ");
        if (!OperatingSystem.IsLinux() || tz is not (null or "" or "Asia/Kolkata") ||
            Environment.GetEnvironmentVariable("TZDIR") is not null)
            throw new InvalidOperationException("Use Linux with TZ unset, empty or Asia/Kolkata and TZDIR unset.");
        verifiedZone ??= tz == "Asia/Kolkata" ? tz : null;

        PropertyInfo?[] exactProperties = Array.ConvertAll(TimeProperties,
            name => typeof(SmbFileStat).GetProperty(name + "ExactLocalOffset"));
        if (exactProperties.Any(property => (property is not null) != exactApi))
            throw new InvalidOperationException("The exact offset API did not match the requested revision mode.");

        const string name = "report-000.bin";
        const string path = @"listing\report-000.bin";
        const long size = 203;
        const long allocation = 4096;
        long[] modern = ModernTimes(0);
        ClientFiletime[] wire = Array.ConvertAll(modern, ClientFiletime.FromNanoseconds);
        var metadata = new ClientFileMetadata(wire[0], wire[1], wire[2], wire[3], allocation, size, Attributes);
        ReadOnlyMemory<byte> create = ClientResponseWire.EncodeCreate(new(0, 0, 1, metadata, default, 0, 0, default), null)
            .AsMemory(HeaderSize);
        byte[] all = new byte[96];
        ClientMetadataWire.EncodeBasic(new(wire[0], wire[1], wire[2], wire[3], Attributes)).CopyTo(all, 0);
        Put64(all.AsSpan(40), allocation);
        Put64(all.AsSpan(48), size);
        ReadOnlyMemory<byte> info = ClientResponseWire.EncodeInfo(all).AsMemory(HeaderSize);

        // Keep the existing Go-derived historical offset and transition vector in the same page as modern times.
        string[] historical = File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "file-times.tsv"))
            .Single(line => line.StartsWith("read-exact-local\tAsia/Kolkata\t", StringComparison.Ordinal)).Split('\t');
        long[] historicalTimes = Array.ConvertAll(historical[3..7], value => long.Parse(value, CultureInfo.InvariantCulture));
        int[] historicalOffsets = Array.ConvertAll(historical[7..], value => int.Parse(value, CultureInfo.InvariantCulture));
        var page = new byte[130 * 96];
        Entry(page, 0, ".", 0, []);
        Entry(page, 1, "..", 0, []);
        for (int index = 0; index < 128; index++)
        {
            long[] times = ModernTimes(index);
            var timestamps = new byte[32];
            for (int field = 0; field < times.Length; field++)
                Put64(timestamps.AsSpan(field * 8), (ulong)(UnixEpochFiletime + times[field] / 100));
            Entry(page, index + 2, Name(index), size + index, index == 1 ? Convert.FromHexString(historical[2]) : timestamps);
        }
        ReadOnlyMemory<byte> directory = ClientResponseWire.EncodeInfo(page).AsMemory(HeaderSize);

        int[]? modernOffsets = verifiedZone switch
        {
            null => null,
            "UTC" => new int[4],
            "Asia/Kolkata" => [19800, 19800, 19800, 19800],
            _ => throw new ArgumentException("Expected 'UTC' or 'Asia/Kolkata'.", nameof(verifiedZone))
        };
        string tzLabel = tz switch { null => "<unset>", "" => "<empty>", _ => tz };
        Console.WriteLine($"TZ={tzLabel} local={TimeZoneInfo.Local.Id} exact-api={exactApi} verified={verifiedZone ?? "<none>"}");
        Measure("ShareStatCreate", () => ClientFileWire.Opened(path, create).Stat,
            stat => Verify(stat, name, size, modern, modernOffsets));
        Measure("FileStatQueryInfo", () =>
        {
            ClientFileAllInformation decoded = ClientMetadataWire.DecodeAll(ClientFileWire.InfoBuffer(info, "query info response"));
            ClientFileStandardInformation standard = decoded.Standard;
            return decoded.Basic.Stat(SmbPath.Base(path), standard.EndOfFile, standard.AllocationSize);
        }, stat => Verify(stat, name, size, modern, modernOffsets));
        Measure("DirectoryPage128", () => ClientFileWire.DirectoryEntries(
            ClientFileWire.InfoBuffer(directory, "query directory response").Span), entries =>
        {
            if (entries.Count != 128)
                throw new InvalidOperationException($"Expected 128 directory entries, received {entries.Count}.");
            for (int index = 0; index < entries.Count; index++)
                Verify(entries[index], Name(index), size + index, index == 1 ? historicalTimes : ModernTimes(index),
                    index == 1 && verifiedZone == "Asia/Kolkata" ? historicalOffsets : modernOffsets);
        });

        void Verify(SmbFileStat stat, string expectedName, long expectedSize, long[] times, int[]? exactSeconds)
        {
            if (stat.Name != expectedName || stat.Size != expectedSize || stat.EndOfFile != expectedSize ||
                stat.AllocationSize != allocation || stat.FileAttributes != (FileAttributes)Attributes || stat.GoFileMode != 0x124)
                throw new InvalidOperationException($"Incorrect metadata for {expectedName}.");

            DateTimeOffset[] dates = [stat.CreationTime, stat.LastAccessTime, stat.LastWriteTime, stat.ChangeTime];
            long[] actual = [stat.CreationTimeUnixNanoseconds, stat.LastAccessTimeUnixNanoseconds,
                stat.LastWriteTimeUnixNanoseconds, stat.ChangeTimeUnixNanoseconds];
            for (int field = 0; field < times.Length; field++)
            {
                DateTimeOffset utc = DateTimeOffset.UnixEpoch.AddTicks(times[field] / 100);
                TimeSpan projected = TimeZoneInfo.Local.GetUtcOffset(times[field] % 100 < 0 ? utc.AddTicks(-1) : utc);
                TimeSpan? exact = exactSeconds is null ? null : TimeSpan.FromSeconds(exactSeconds[field]);
                if (actual[field] != times[field] || !dates[field].EqualsExact(utc.ToOffset(projected)) ||
                    (exactApi && (TimeSpan?)exactProperties[field]!.GetValue(stat) != exact))
                    throw new InvalidOperationException($"Incorrect {TimeProperties[field]} for {expectedName}.");
            }
        }
    }

    private static long[] ModernTimes(int index)
    {
        long time = ModernTime + index * 17_000_000_000L;
        return [time, time + 5_000_000_000, time + 9_000_000_000, time + 9_029_000_000];
    }

    private static string Name(int index) => FormattableString.Invariant($"report-{index:D3}.bin");

    private static void Entry(byte[] page, int index, string name, long size, ReadOnlySpan<byte> timestamps)
    {
        Span<byte> entry = page.AsSpan(index * 96, 96);
        Put32(entry, index == 129 ? 0U : 96U);
        Put32(entry[4..], (uint)index);
        timestamps.CopyTo(entry[8..]);
        Put64(entry[40..], (ulong)size);
        Put64(entry[48..], 4096);
        Put32(entry[56..], Attributes);
        byte[] nameBytes = Utf16(name);
        Put32(entry[60..], (uint)nameBytes.Length);
        nameBytes.CopyTo(entry[FileDirInfoMinSize..]);
    }

    private static void Measure<T>(string name, Func<T> decode, Action<T> verify)
    {
        verify(decode());
        int iterations = 1024;
        TimeSpan warmup;
        do
        {
            long start = Stopwatch.GetTimestamp();
            Run(iterations);
            warmup = Stopwatch.GetElapsedTime(start);
            if (warmup.TotalMilliseconds < 200)
                iterations = checked(iterations * 2);
        } while (warmup.TotalMilliseconds < 200);

        iterations = Math.Max(1, (int)Math.Ceiling(iterations * (300 / warmup.TotalMilliseconds)));
        long beforeBytes = GC.GetAllocatedBytesForCurrentThread();
        long beforeTime = Stopwatch.GetTimestamp();
        T result = Run(iterations);
        TimeSpan elapsed = Stopwatch.GetElapsedTime(beforeTime);
        long allocated = GC.GetAllocatedBytesForCurrentThread() - beforeBytes;
        verify(result);
        Console.WriteLine(FormattableString.Invariant(
            $"{name}\t{iterations}\t{elapsed.TotalNanoseconds / iterations:F2} ns/op\t{(double)allocated / iterations:F2} B/op"));

        T Run(int count)
        {
            T last = default!;
            for (int index = 0; index < count; index++)
                last = decode();
            return last;
        }
    }
}
