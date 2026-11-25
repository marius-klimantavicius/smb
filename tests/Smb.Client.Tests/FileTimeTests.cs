using System.Globalization;
using Smb.Client;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
    private const string TimestampFile = "remote.bin";

    private static async Task TestFileTimesAsync(CancellationToken token)
    {
        await using Peer peer = await Peer.CreateAsync(token);
        SmbShare share = await peer.MountAsync(token);
        foreach (string line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "file-times.tsv")))
        {
            if (line.StartsWith('#'))
                continue;

            string[] row = line.Split('\t');
            string label = row[1];
            switch (row[0])
            {
                case "read":
                    await TestReadTimesAsync(peer, share, label, Convert.FromHexString(row[2]),
                        Array.ConvertAll(row[3..], ParseNanoseconds), token);
                    break;
                case "write":
                    byte[] expected = Convert.FromHexString(row[4]);
                    await CheckSetTimesAsync(peer, label, share.SetTimesUnixNanosecondsAsync(TimestampFile,
                        ParseNanoseconds(row[2]), ParseNanoseconds(row[3]), token), expected, token);
                    if (label == "date-time-offset")
                    {
                        var distant = new DateTimeOffset(2500, 1, 2, 3, 4, 5, TimeSpan.FromHours(-7)).AddTicks(1_234_567);
                        await CheckSetTimesAsync(peer, label, share.SetTimesAsync(TimestampFile, default, distant, token),
                            expected, token);
                    }
                    break;
                default:
                    throw new InvalidOperationException($"Unknown file timestamp fixture {line}.");
            }
        }
    }

    private static long ParseNanoseconds(string value) => long.Parse(value, CultureInfo.InvariantCulture);

    private static async Task TestReadTimesAsync(Peer peer, SmbShare share, string label, byte[] wire,
        long[] expected, CancellationToken token)
    {
        Task<SmbFileStat> stat = share.StatAsync(TimestampFile, token);
        await peer.RespondCreateAsync(token, timestamps: wire);
        await peer.RespondCloseAsync(token);
        SmbFileStat result = await stat;
        CheckTimestamps(result, expected, $"Stat {label}");

        Task<SmbFileStat> lstat = share.LstatAsync(TimestampFile, token);
        await peer.RespondCreateAsync(token, timestamps: wire);
        await peer.RespondCloseAsync(token);
        CheckTimestamps(await lstat, expected, $"Lstat {label}");

        CheckTimestamps(result with { Name = "copy" }, expected, $"record copy {label}");
        DateTimeOffset changed = DateTimeOffset.UnixEpoch.AddTicks(123);
        CheckTimestamps(result with { CreationTime = changed, LastWriteTime = changed },
            [12_300, expected[1], 12_300, expected[3]], $"creation and write copy {label}");
        CheckTimestamps(result with { LastAccessTime = changed, ChangeTime = changed },
            [expected[0], 12_300, expected[2], 12_300], $"access and change copy {label}");
        CheckTimestamps(result with { LastAccessTime = result.LastAccessTime },
            [expected[0], expected[1] / 100 * 100, expected[2], expected[3]], $"same-tick copy {label}");
        var (statName, size, allocation, attributes, creation, access, write, change) = result;
        CheckTimestamps(new SmbFileStat(statName, size, allocation, attributes, creation, access, write, change),
            Array.ConvertAll(expected, static time => time / 100 * 100), $"DateTimeOffset constructor {label}");

        Task<SmbFile> open = share.OpenAsync(TimestampFile, token);
        await peer.RespondCreateAsync(token);
        SmbFile file = await open;
        stat = file.StatAsync(token);
        Message query = await peer.ReceiveAsync(CmdQueryInfo, token);
        byte[] allInformation = new byte[96];
        wire.CopyTo(allInformation, 0);
        await peer.RespondAsync(query, ClientResponseWire.EncodeInfo(allInformation), token);
        CheckTimestamps(await stat, expected, $"file Stat {label}");
        Task close = file.DisposeAsync().AsTask();
        await peer.RespondCloseAsync(token);
        await close;

        Task<IReadOnlyList<SmbFileStat>> entries = share.ReadDirectoryAsync("directory", token);
        await peer.RespondCreateAsync(token);
        query = await peer.ReceiveAsync(CmdQueryDirectory, token);
        byte[] name = Utf16(TimestampFile);
        byte[] directoryInformation = new byte[FileDirInfoMinSize + name.Length];
        wire.CopyTo(directoryInformation, 8);
        Put32(directoryInformation.AsSpan(60), (uint)name.Length);
        name.CopyTo(directoryInformation, FileDirInfoMinSize);
        await peer.RespondAsync(query, ClientResponseWire.EncodeInfo(directoryInformation), token);
        query = await peer.ReceiveAsync(CmdQueryDirectory, token);
        await peer.RespondErrorAsync(query, StatusNoMoreFiles, token);
        await peer.RespondCloseAsync(token);
        CheckTimestamps((await entries).Single(), expected, $"directory entry {label}");
    }

    private static void CheckTimestamps(SmbFileStat stat, long[] expected, string label)
    {
        long[] actual = [stat.CreationTimeUnixNanoseconds, stat.LastAccessTimeUnixNanoseconds,
            stat.LastWriteTimeUnixNanoseconds, stat.ChangeTimeUnixNanoseconds];
        if (!actual.SequenceEqual(expected) || stat.ModificationTimeUnixNanoseconds != expected[2])
            throw new InvalidOperationException($"{label}: expected Unix nanoseconds [{string.Join(", ", expected)}], " +
                $"received [{string.Join(", ", actual)}] and modification time {stat.ModificationTimeUnixNanoseconds}.");

        DateTimeOffset[] dates = [stat.CreationTime, stat.LastAccessTime, stat.LastWriteTime, stat.ChangeTime];
        if (!dates.SequenceEqual(expected.Select(static time => DateTimeOffset.UnixEpoch.AddTicks(time / 100))) ||
            stat.ModificationTime != stat.LastWriteTime)
            throw new InvalidOperationException($"{label}: incorrect DateTimeOffset projection.");
    }

    private static async Task CheckSetTimesAsync(Peer peer, string label, Task setTimes, byte[] expected,
        CancellationToken token)
    {
        await peer.RespondCreateAsync(token);
        Message set = await peer.ReceiveAsync(CmdSetInfo, token);
        ClientSetInfoRequest fields = ClientRequestWire.DecodeSetInfo(set.Body);
        if (fields.InfoType != InfoFile || fields.FileInfoClass != FileBasicInfoClass ||
            !fields.Input.Span.SequenceEqual(expected))
            throw new InvalidOperationException($"{label}: expected FILE_BASIC_INFORMATION {Convert.ToHexString(expected)}, " +
                $"received {Convert.ToHexString(fields.Input.Span)}.");

        await peer.RespondAsync(set, ClientResponseWire.EncodeEmpty(CmdSetInfo), token);
        await peer.RespondCloseAsync(token);
        await setTimes;
    }
}
