using System.Diagnostics;
using System.Globalization;
using Smb.Client;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
    private const string TimestampFile = "remote.bin";
    private static string TimestampVectors => Path.Combine(AppContext.BaseDirectory, "Reference", "file-times.tsv");

    internal static Task RunExactLocalFileTimesAsync(string? systemZone) =>
        RunScenarioAsync(token => TestExactLocalFileTimesAsync(systemZone, token));

    private static async Task TestExactLocalFileTimesAsync(string? systemZone, CancellationToken token)
    {
        string? zone = Environment.GetEnvironmentVariable("TZ");
        if ((zone ?? systemZone) is null || (zone is not null && systemZone is not null))
            throw new InvalidOperationException("Specify the fixture zone only when TZ is unset.");

        bool utc = zone is "";
        string? vectorZone = zone ?? systemZone;
        int checkedVectors = 0;
        await using Peer peer = await Peer.CreateAsync(token);
        SmbShare share = await peer.MountAsync(token);
        foreach (string line in File.ReadLines(TimestampVectors))
        {
            string[] row = line.Split('\t');
            if (row[0] is not ("read-local" or "read-exact-local") || (!utc && row[1] != vectorZone))
                continue;

            TimeSpan[] offsets = utc ? new TimeSpan[4] :
                Array.ConvertAll(row[7..], value => TimeSpan.FromSeconds(ParseNanoseconds(value)));
            byte[] wire = Convert.FromHexString(row[2]);
            long[] times = Array.ConvertAll(row[3..7], ParseNanoseconds);
            TimeSpan[]? projectedOffsets = utc || row[0] == "read-local" ? offsets : null;
            await TestReadTimesAsync(peer, share, row[1], wire, times, projectedOffsets, token, offsets);
            checkedVectors++;
            if (row[0] == "read-exact-local" && vectorZone == "Asia/Kolkata")
                TestDirectoryTimeZoneChanges(wire, times, offsets);
        }
        if (checkedVectors == 0)
            throw new InvalidOperationException($"No timestamp vectors for {vectorZone}.");

        if (vectorZone == "Asia/Manila")
        {
            SmbFileStat limits = new()
            {
                CreationTimeUnixNanoseconds = long.MinValue,
                LastWriteTimeUnixNanoseconds = long.MaxValue
            };
            if (limits.CreationTimeUnixNanoseconds != long.MinValue || limits.LastWriteTimeUnixNanoseconds != long.MaxValue ||
                limits.CreationTimeExactLocalOffset != TimeSpan.FromSeconds(-57_368) ||
                limits.LastWriteTimeExactLocalOffset != TimeSpan.FromHours(8))
                throw new InvalidOperationException("The signed nanosecond limits lost their instants or exact local offsets.");
        }

        // Managed-only zone changes must not expose offsets from the launch zone.
        string otherZone = utc ? "Asia/Kolkata" : "Etc/UTC";
        TimeSpan otherOffset = utc ? TimeSpan.FromHours(5.5) : TimeSpan.Zero;
        try
        {
            Environment.SetEnvironmentVariable("TZ", otherZone);
            TimeZoneInfo.ClearCachedData();
            var stat = new SmbFileStat { LastWriteTimeUnixNanoseconds = 1_704_164_645_123_456_700 };
            if (stat.LastWriteTime.Offset != otherOffset || stat.LastWriteTimeExactLocalOffset is not null)
                throw new InvalidOperationException("A managed-only TZ change exposed the native launch offset.");
            Environment.SetEnvironmentVariable("TZ", zone);
            stat = stat with { LastWriteTimeUnixNanoseconds = stat.LastWriteTimeUnixNanoseconds };
            if (stat.LastWriteTimeExactLocalOffset is not null)
                throw new InvalidOperationException("The native launch offset was used with a different cached zone.");
        }
        finally
        {
            Environment.SetEnvironmentVariable("TZ", zone);
            TimeZoneInfo.ClearCachedData();
        }
    }

    private static void TestDirectoryTimeZoneChanges(byte[] wire, long[] times, TimeSpan[] exact)
    {
        byte[] first = FileTimeDirectoryEntry(wire, "first.bin");
        byte[] second = FileTimeDirectoryEntry(wire, "second.bin");
        int alignedSize = (first.Length + 7) & ~7;
        byte[] page = new byte[alignedSize + second.Length];
        first.CopyTo(page, 0);
        second.CopyTo(page, alignedSize);
        Put32(page, (uint)alignedSize);

        string? launchZone = Environment.GetEnvironmentVariable("TZ");
        IReadOnlyList<SmbFileStat> original = ClientFileWire.DirectoryEntries(page);
        try
        {
            Environment.SetEnvironmentVariable("TZ", "Etc/UTC");
            TimeZoneInfo.ClearCachedData();
            CheckUnverified(ClientFileWire.DirectoryEntries(page));

            Environment.SetEnvironmentVariable("TZ", launchZone);
            CheckUnverified(ClientFileWire.DirectoryEntries(page));

            TimeZoneInfo.ClearCachedData();
            foreach (SmbFileStat entry in ClientFileWire.DirectoryEntries(page))
                CheckTimestamps(entry, times, "directory page after restoring launch zone", null, exact);
            foreach (SmbFileStat entry in original)
                CheckTimestamps(entry, times, "directory page decoded before TZ change", null, exact);
        }
        finally
        {
            Environment.SetEnvironmentVariable("TZ", launchZone);
            TimeZoneInfo.ClearCachedData();
        }

        void CheckUnverified(IReadOnlyList<SmbFileStat> entries)
        {
            if (entries.Count != 2)
                throw new InvalidOperationException("Expected two timestamped entries on the directory page.");
            foreach (SmbFileStat entry in entries)
            {
                CheckTimestamps(entry, times, "directory page with unverified zone", new TimeSpan[4]);
                if (entry.CreationTimeExactLocalOffset is not null || entry.LastAccessTimeExactLocalOffset is not null ||
                    entry.LastWriteTimeExactLocalOffset is not null || entry.ChangeTimeExactLocalOffset is not null)
                    throw new InvalidOperationException("A directory page used the previous verified zone.");
            }
        }
    }

    private static async Task TestExactLocalTimeProcessesAsync(CancellationToken token)
    {
        if (!LinuxLocalTime.IsSupported)
            return;

        foreach (string zone in new[] { "Asia/Kolkata", "Asia/Manila", "America/New_York", "" })
        {
            if (!File.Exists(Path.Combine("/usr/share/zoneinfo", zone == "" ? "Asia/Kolkata" : zone)))
                continue;

            var start = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = false };
            if (Path.GetFileNameWithoutExtension(start.FileName) == "dotnet")
                start.ArgumentList.Add(typeof(ResponseBufferTests).Assembly.Location);
            start.ArgumentList.Add("exact-local-offsets");
            start.Environment["TZ"] = zone;
            start.Environment.Remove("TZDIR");
            using Process child = Process.Start(start)!;
            await child.WaitForExitAsync(token);
            if (child.ExitCode != 0)
                throw new InvalidOperationException($"The {zone} local-offset tests exited with status {child.ExitCode}.");
        }
    }

    private static async Task TestFileTimesAsync(CancellationToken token)
    {
        TestCallerFileTimes();
        await using Peer peer = await Peer.CreateAsync(token);
        SmbShare share = await peer.MountAsync(token);
        foreach (string line in File.ReadLines(TimestampVectors))
        {
            if (line.StartsWith('#'))
                continue;

            string[] row = line.Split('\t');
            string label = row[1];
            switch (row[0])
            {
                case "read":
                    await TestReadTimesAsync(peer, share, label, Convert.FromHexString(row[2]),
                        Array.ConvertAll(row[3..], ParseNanoseconds), null, token);
                    break;
                case "read-local":
                    if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
                        await TestLocalReadTimesAsync(peer, share, row, token);
                    break;
                case "read-exact-local":
                    break;
                case "write":
                    byte[] expected = Convert.FromHexString(row[4]);
                    long access = ParseNanoseconds(row[2]), modification = ParseNanoseconds(row[3]);
                    await CheckSetTimesAsync(peer, label, share.SetTimesUnixNanosecondsAsync(TimestampFile,
                        access, modification, token), expected, token);
                    DateTimeOffset accessTime = label is "zero-time" or "zero-access" or "date-time-offset"
                        ? default : DateTimeOffset.UnixEpoch.AddTicks(access / 100);
                    DateTimeOffset modificationTime = label switch
                    {
                        "zero-time" or "zero-modification" => default,
                        "date-time-offset" => new DateTimeOffset(2500, 1, 2, 3, 4, 5, TimeSpan.FromHours(-7)).AddTicks(1_234_567),
                        _ => DateTimeOffset.UnixEpoch.AddTicks(modification / 100)
                    };
                    await CheckSetTimesAsync(peer, label, share.SetTimesAsync(TimestampFile, accessTime,
                        modificationTime, token), expected, token);
                    break;
                default:
                    throw new InvalidOperationException($"Unknown file timestamp fixture {line}.");
            }
        }

        await TestExactLocalTimeProcessesAsync(token);
    }

    private static void TestCallerFileTimes()
    {
        DateTimeOffset earliest = DateTimeOffset.MinValue.ToOffset(TimeSpan.FromHours(14));
        DateTimeOffset latest = DateTimeOffset.MaxValue.ToOffset(TimeSpan.FromHours(-14));
        var stat = new SmbFileStat(CreationTime: earliest, LastWriteTime: latest);
        var replaced = stat with { CreationTime = DateTimeOffset.MinValue, LastAccessTime = latest };
        var updated = new SmbFileStat();
        updated.UpdateFrom(replaced);

        if (!stat.CreationTime.EqualsExact(earliest) || !stat.LastWriteTime.EqualsExact(latest) ||
            !updated.CreationTime.EqualsExact(DateTimeOffset.MinValue) || !updated.LastAccessTime.EqualsExact(latest) ||
            !updated.LastWriteTime.EqualsExact(latest) || !updated.ChangeTime.EqualsExact(default) ||
            updated.CreationTimeExactLocalOffset is not null || updated.LastAccessTimeExactLocalOffset is not null ||
            updated.LastWriteTimeExactLocalOffset is not null || updated.ChangeTimeExactLocalOffset is not null)
            throw new InvalidOperationException("Caller-supplied timestamps lost their offsets or gained local provenance.");

        SmbFileStat sameInstant = stat with { CreationTime = DateTimeOffset.MinValue };
        if (sameInstant != stat || sameInstant.GetHashCode() != stat.GetHashCode())
            throw new InvalidOperationException("Timestamp equality must compare instants and sub-tick remainders.");
    }

    private static long ParseNanoseconds(string value) => long.Parse(value, CultureInfo.InvariantCulture);

    private static async Task TestLocalReadTimesAsync(Peer peer, SmbShare share, string[] row,
        CancellationToken token)
    {
        string zone = row[1];
        string? previousZone = Environment.GetEnvironmentVariable("TZ");
        try
        {
            Environment.SetEnvironmentVariable("TZ", zone);
            TimeZoneInfo.ClearCachedData();
            TimeSpan[] offsets = Array.ConvertAll(row[7..], value => TimeSpan.FromSeconds(ParseNanoseconds(value)));
            await TestReadTimesAsync(peer, share, zone, Convert.FromHexString(row[2]),
                Array.ConvertAll(row[3..7], ParseNanoseconds), offsets, token);
        }
        finally
        {
            Environment.SetEnvironmentVariable("TZ", previousZone);
            TimeZoneInfo.ClearCachedData();
        }
    }

    private static async Task TestReadTimesAsync(Peer peer, SmbShare share, string label, byte[] wire,
        long[] expected, TimeSpan[]? offsets, CancellationToken token, TimeSpan[]? exact = null)
    {
        Task<SmbFileStat> stat = share.StatAsync(TimestampFile, token);
        await peer.RespondCreateAsync(token, timestamps: wire);
        await peer.RespondCloseAsync(token);
        SmbFileStat result = await stat;
        CheckTimestamps(result, expected, $"Stat {label}", offsets, exact);

        Task<SmbFileStat> lstat = share.LstatAsync(TimestampFile, token);
        await peer.RespondCreateAsync(token, timestamps: wire);
        await peer.RespondCloseAsync(token);
        CheckTimestamps(await lstat, expected, $"Lstat {label}", offsets, exact);

        SmbDirectoryFileSystem dir = share.DirFS("directory");
        Task<SmbFileStat> dirStat = dir.StatAsync(TimestampFile, token);
        await peer.RespondCreateAsync(token, timestamps: wire, expectedPath: @"directory\remote.bin");
        await peer.RespondCloseAsync(token);
        CheckTimestamps(await dirStat, expected, $"DirFS Stat {label}", offsets, exact);

        var (statName, size, allocation, attributes, creation, access, write, change) = result;
        TimeSpan[] originalOffsets = [creation.Offset, access.Offset, write.Offset, change.Offset];
        CheckTimestamps(result with { Name = "copy" }, expected, $"record copy {label}", originalOffsets, exact);
        var assigned = new SmbFileStat(statName, size, allocation, attributes, default(DateTimeOffset), default, default, default)
        {
            CreationTimeUnixNanoseconds = expected[0],
            LastAccessTimeUnixNanoseconds = expected[1],
            LastWriteTimeUnixNanoseconds = expected[2],
            ChangeTimeUnixNanoseconds = expected[3]
        };
        CheckTimestamps(assigned, expected, $"exact initializer {label}", originalOffsets, exact);
        var updated = new SmbFileStat();
        updated.UpdateFrom(result);
        CheckTimestamps(updated, expected, $"UpdateFrom {label}", originalOffsets, exact);
        CheckTimestamps(assigned with { LastWriteTimeUnixNanoseconds = long.MinValue, ChangeTimeUnixNanoseconds = long.MaxValue },
            [expected[0], expected[1], long.MinValue, long.MaxValue], $"signed limits {label}", null);
        DateTimeOffset changed = DateTimeOffset.UnixEpoch.AddTicks(123).ToOffset(TimeSpan.FromMinutes(345));
        CheckTimestamps(result with { CreationTime = changed, LastWriteTime = changed },
            [12_300, expected[1], 12_300, expected[3]], $"creation and write copy {label}",
            [changed.Offset, access.Offset, changed.Offset, change.Offset]);
        CheckTimestamps(result with { LastAccessTime = changed, ChangeTime = changed },
            [expected[0], 12_300, expected[2], 12_300], $"access and change copy {label}",
            [creation.Offset, changed.Offset, write.Offset, changed.Offset]);
        SmbFileStat replaced = result with { LastAccessTime = result.LastAccessTime };
        CheckTimestamps(replaced,
            [expected[0], expected[1] / 100 * 100, expected[2], expected[3]], $"same-tick copy {label}", originalOffsets);
        if (replaced.LastAccessTimeExactLocalOffset is not null ||
            replaced.CreationTimeExactLocalOffset != result.CreationTimeExactLocalOffset ||
            replaced.LastWriteTimeExactLocalOffset != result.LastWriteTimeExactLocalOffset ||
            replaced.ChangeTimeExactLocalOffset != result.ChangeTimeExactLocalOffset)
            throw new InvalidOperationException($"Replacing a DateTimeOffset changed local offset provenance incorrectly for {label}.");
        CheckTimestamps(new SmbFileStat(statName, size, allocation, attributes, changed, access, write, change),
            [12_300, expected[1] / 100 * 100, expected[2] / 100 * 100, expected[3] / 100 * 100],
            $"DateTimeOffset constructor {label}", [changed.Offset, access.Offset, write.Offset, change.Offset]);

        Task<SmbFile> open = share.OpenAsync(TimestampFile, token);
        await peer.RespondCreateAsync(token);
        SmbFile file = await open;
        stat = file.StatAsync(token);
        Message query = await peer.ReceiveAsync(CmdQueryInfo, token);
        byte[] allInformation = new byte[96];
        wire.CopyTo(allInformation, 0);
        await peer.RespondAsync(query, ClientResponseWire.EncodeInfo(allInformation), token);
        CheckTimestamps(await stat, expected, $"file Stat {label}", offsets, exact);
        Task close = file.DisposeAsync().AsTask();
        await peer.RespondCloseAsync(token);
        await close;

        Task<IReadOnlyList<SmbFileStat>> entries = dir.ReadDirectoryAsync(".", token);
        await peer.RespondCreateAsync(token);
        query = await peer.ReceiveAsync(CmdQueryDirectory, token);
        await peer.RespondAsync(query, ClientResponseWire.EncodeInfo(FileTimeDirectoryEntry(wire, TimestampFile)), token);
        query = await peer.ReceiveAsync(CmdQueryDirectory, token);
        await peer.RespondErrorAsync(query, StatusNoMoreFiles, token);
        await peer.RespondCloseAsync(token);
        CheckTimestamps((await entries).Single(), expected, $"DirFS directory entry {label}", offsets, exact);
    }

    private static byte[] FileTimeDirectoryEntry(byte[] wire, string name)
    {
        byte[] nameBytes = Utf16(name);
        byte[] entry = new byte[FileDirInfoMinSize + nameBytes.Length];
        wire.CopyTo(entry, 8);
        Put32(entry.AsSpan(60), (uint)nameBytes.Length);
        nameBytes.CopyTo(entry, FileDirInfoMinSize);
        return entry;
    }

    private static void CheckTimestamps(SmbFileStat stat, long[] expected, string label, TimeSpan[]? offsets, TimeSpan[]? exact = null)
    {
        long[] actual = [stat.CreationTimeUnixNanoseconds, stat.LastAccessTimeUnixNanoseconds,
            stat.LastWriteTimeUnixNanoseconds, stat.ChangeTimeUnixNanoseconds];
        if (!actual.SequenceEqual(expected) || stat.ModificationTimeUnixNanoseconds != expected[2])
            throw new InvalidOperationException($"{label}: expected Unix nanoseconds [{string.Join(", ", expected)}], " +
                $"received [{string.Join(", ", actual)}] and modification time {stat.ModificationTimeUnixNanoseconds}.");

        DateTimeOffset[] dates = [stat.CreationTime, stat.LastAccessTime, stat.LastWriteTime, stat.ChangeTime];
        if (!dates.SequenceEqual(expected.Select(static time => DateTimeOffset.UnixEpoch.AddTicks(time / 100))) ||
            !stat.ModificationTime.EqualsExact(stat.LastWriteTime))
            throw new InvalidOperationException($"{label}: incorrect DateTimeOffset projection.");

        if (offsets is not null && !dates.Select(static date => date.Offset).SequenceEqual(offsets))
            throw new InvalidOperationException($"{label}: expected UTC offsets [{string.Join(", ", offsets)}], " +
                $"received [{string.Join(", ", dates.Select(static date => date.Offset))}].");

        TimeSpan?[] exactOffsets = [stat.CreationTimeExactLocalOffset, stat.LastAccessTimeExactLocalOffset,
            stat.LastWriteTimeExactLocalOffset, stat.ChangeTimeExactLocalOffset];
        if (stat.ModificationTimeExactLocalOffset != stat.LastWriteTimeExactLocalOffset ||
            (exact is not null && !exactOffsets.SequenceEqual(exact.Select(static offset => (TimeSpan?)offset))))
            throw new InvalidOperationException($"{label}: expected exact UTC offsets [{string.Join(", ", exact ?? [])}], " +
                $"received [{string.Join(", ", exactOffsets)}].");
    }

    private static async Task CheckSetTimesAsync(Peer peer, string label, Task setTimes, byte[] expected,
        CancellationToken token)
    {
        await peer.RespondCreateAsync(token, expectedPath: TimestampFile);
        Message set = await peer.ReceiveAsync(CmdSetInfo, token);
        ClientSetInfoRequest fields = ClientRequestWire.DecodeSetInfo(set.Body);
        if (fields.InfoType != InfoFile || fields.FileInfoClass != FileBasicInfoClass ||
            fields.BufferOffset != 96 || fields.BufferLength != 40 || fields.AdditionalInformation != 0 ||
            !fields.FileId.Equals(Peer.FileId) ||
            !fields.Input.Span.SequenceEqual(expected))
            throw new InvalidOperationException($"{label}: expected FILE_BASIC_INFORMATION {Convert.ToHexString(expected)}, " +
                $"received {Convert.ToHexString(fields.Input.Span)}.");

        await peer.RespondAsync(set, ClientResponseWire.EncodeEmpty(CmdSetInfo), token);
        await peer.RespondCloseAsync(token);
        await setTimes;
    }
}
