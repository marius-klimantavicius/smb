using System.Net;
using System.Text;
using Smb.Authentication;
using Smb.Server;
using Smb.Server.Vfs;
using Smb.Wire;
using static System.Buffers.Binary.BinaryPrimitives;
using static Smb.Wire.WireConstants;
using FileInfo = Smb.Server.Vfs.FileInfo;

internal static class ChangeNotifyBatches
{
    private const ChangeNotifyFilter All = ChangeNotifyFilter.FileName | ChangeNotifyFilter.Size;
    private const int RepeatedTrials = 160;

    private static readonly FileInfo[] Before =
        [Entry("a-grow"), Entry("b-gone"), Entry("c-grow"), Entry("d-gone"), Entry("e-same")];
    private static readonly FileInfo[] After =
        [Entry("a-grow", 4), Entry("b-é"), Entry("c-grow", 3), Entry("d-😀"), Entry("e-same"), Entry("f-long-name")];

    private static readonly (uint Action, string Bytes)[] CurrentEvents =
    [
        (3, Record(3, "a-grow")), (1, Record(1, "b-é")), (3, Record(3, "c-grow")),
        (1, Record(1, "d-😀")), (1, Record(1, "f-long-name"))
    ];
    private static readonly string[] RemovedEvents = [Record(2, "b-gone"), Record(2, "d-gone")];

    public static async Task RunAsync()
    {
        var backend = new DirectoryFixture();
        await using var server = new SmbServer(new SmbServerOptions
        {
            EndPoint = new(IPAddress.Loopback, 0),
            Shares = [new DiskShare("share", backend)],
            Authentication = GuestAuthentication.CreateFactory()
        });
        _ = server.ListenAndServeAsync();
        // The batches share one peer and queue thousands of watches across seven polling rounds.
        await using var client = await Peer.ConnectGuestAsync(server, TimeSpan.FromSeconds(30));
        await client.TreeConnectAsync("share");
        var directory = new WireId((await client.CreateAsync("", FileOpen)).Body[64..80]);

        await VerifyAsync(client, directory, backend,
            [Entry("").WithUtf8Name([0xff])], [Entry("").WithUtf8Name([0xfe])],
            [new(ChangeNotifyFilter.FileName, 28, 1, [Record(1, "\uFFFD") + Record(2, "\uFFFD")])]);

        await VerifyAsync(client, directory, backend, Before, After,
        [
            SmallMapCase(All, 0), SmallMapCase(All, 17), SmallMapCase(All, 18, RepeatedTrials),
            SmallMapCase(All, 41, RepeatedTrials), SmallMapCase(All, 42, RepeatedTrials),
            SmallMapCase(All, 165), SmallMapCase(All, 166), SmallMapCase(ChangeNotifyFilter.Size, 4096),
            SmallMapCase(ChangeNotifyFilter.FileName, 4096), SmallMapCase(ChangeNotifyFilter.DirectoryName, 4096),
            SmallMapCase(ChangeNotifyFilter.LastWrite, 4096), SmallMapCase(0, 4096)
        ]);

        FileInfo[] unchanged = [Entry("g-same"), Entry("h-same"), Entry("i-same"), Entry("j-same")];
        await VerifyAsync(client, directory, backend, [.. Before, .. unchanged], [.. After, .. unchanged],
        [
            new(All, 34, RepeatedTrials, CurrentEvents.Select(item => item.Bytes).ToHashSet())
        ]);
        await VerifyAsync(client, directory, backend, [.. Before, .. unchanged], [Before[0], Before[2], Before[4], .. unchanged],
        [
            new(All, 24, RepeatedTrials, RemovedEvents.ToHashSet())
        ]);

        // First-record probabilities measured with Go 1.26.0 on linux/amd64 across fresh snapshots.
        await VerifyFirstRecordBiasAsync(client, directory, backend,
            [0.311, 0.172, 0.110, 0.081, 0.072, 0.065, 0.063, 0.064, 0.062]);
        await VerifyFirstRecordBiasAsync(client, directory, backend,
            [0.157, 0.125, 0.101, 0.083, 0.072, 0.060, 0.052, 0.047, 0.044, 0.041, 0.042, 0.045, 0.048, 0.052, 0.032]);
        await VerifyTableSplitsAsync(client, directory, backend);
        await client.CloseAsync(directory);
    }

    private static async Task VerifyFirstRecordBiasAsync(Peer client, WireId directory, DirectoryFixture backend,
        double[] reference)
    {
        const int trials = 768;
        var entries = NumberedEntries(reference.Length);
        string[] records = entries.Select(entry => Record(1, entry.Name)).ToArray();
        var test = new BatchCase(All, 30, trials, records.ToHashSet());
        await VerifyAsync(client, directory, backend, [], entries, [test]);
        for (int index = 0; index < records.Length; index++)
        {
            double observed = (double)test.Observed.GetValueOrDefault(records[index]) / trials;
            double expected = reference[index];
            double tolerance = 5 * Math.Sqrt(expected * (1 - expected) / trials);
            if (Math.Abs(observed - expected) > tolerance)
                throw new InvalidOperationException($"CHANGE_NOTIFY with {entries.Length} entries selected " +
                    $"{entries[index].Name} first in {observed:P1} of trials. Go selected it in {expected:P1}.");
        }
    }

    private static async Task VerifyTableSplitsAsync(Peer client, WireId directory, DirectoryFixture backend)
    {
        var entries = NumberedEntries(1800);
        backend.SetEntries([]);
        var interim = await client.NotifyAsync(directory, All, 54_000);
        backend.SetEntries(entries);
        var reply = await client.ReceiveAsync();
        if (reply.Header.Status != StatusSuccess || reply.Header.AsyncId != interim.Header.AsyncId)
            throw new InvalidOperationException("Unexpected CHANGE_NOTIFY completion after table splits.");

        var expected = entries.Select(entry => Record(1, entry.Name)).ToHashSet();
        ReadOnlySpan<byte> body = reply.Body;
        while (body.Length >= 30 && expected.Remove(Convert.ToHexString(body[..30])))
            body = body[30..];
        if (!body.IsEmpty || expected.Count != 0)
            throw new InvalidOperationException("CHANGE_NOTIFY after table splits must contain each added file once.");
    }

    private static FileInfo[] NumberedEntries(int count) =>
        Enumerable.Range(0, count).Select(index => Entry($"file-{index:D4}")).ToArray();

    private static async Task VerifyAsync(Peer client, WireId directory, DirectoryFixture backend,
        FileInfo[] before, FileInfo[] after, BatchCase[] cases)
    {
        backend.SetEntries(before);
        var pending = new Dictionary<ulong, (ulong MessageId, BatchCase Case)>();
        foreach (var test in cases)
        {
            for (int trial = 0; trial < test.Trials; trial++)
            {
                var interim = await client.NotifyAsync(directory, test.Filter, test.MaximumLength);
                pending.Add(interim.Header.AsyncId, (interim.Header.MessageId, test));
            }
        }

        backend.SetEntries(after);
        while (pending.Count > 0)
        {
            var reply = await client.ReceiveAsync();
            if (!pending.Remove(reply.Header.AsyncId, out var watch) || reply.Header.Command != CmdChangeNotify ||
                reply.Header.Status != StatusSuccess || reply.Header.MessageId != watch.MessageId ||
                (reply.Header.Flags & FlagAsyncCommand) == 0)
                throw new InvalidOperationException("Unexpected CHANGE_NOTIFY completion.");

            string body = Convert.ToHexString(reply.Body);
            if (!watch.Case.Allowed.Contains(body))
                throw new InvalidOperationException($"Unexpected CHANGE_NOTIFY body for {watch.Case.Filter} " +
                    $"with a {watch.Case.MaximumLength}-byte buffer ({body}).");
            watch.Case.Observed[body] = watch.Case.Observed.GetValueOrDefault(body) + 1;
        }

        foreach (var test in cases)
        {
            if (test.Trials == RepeatedTrials && test.Observed.Count != test.Allowed.Count)
                throw new InvalidOperationException($"Expected {test.Allowed.Count} CHANGE_NOTIFY bodies for {test.Filter} " +
                    $"with a {test.MaximumLength}-byte buffer, observed {test.Observed.Count}.");
        }
    }

    private static BatchCase SmallMapCase(ChangeNotifyFilter filter, uint limit, int trials = 4)
    {
        string[] current = CurrentEvents.Where(item => item.Action == 1 || (filter & ChangeNotifyFilter.Size) != 0)
            .Select(item => item.Bytes).ToArray();
        string[] removed = (filter & (ChangeNotifyFilter.FileName | ChangeNotifyFilter.DirectoryName)) != 0 ? RemovedEvents : [];
        var allowed = new HashSet<string>();
        for (int first = 0; first < current.Length; first++)
        {
            for (int firstRemoval = 0; firstRemoval < Math.Max(1, removed.Length); firstRemoval++)
            {
                string body = "";
                var records = current.Skip(first).Concat(current.Take(first))
                    .Concat(removed.Skip(firstRemoval)).Concat(removed.Take(firstRemoval));
                foreach (string record in records)
                {
                    if ((body.Length + record.Length) / 2 > limit)
                        break;
                    body += record;
                }
                allowed.Add(body);
            }
        }
        return new BatchCase(filter, limit, trials, allowed);
    }

    private static string Record(uint action, string name)
    {
        // Go writes one little-endian unit per scalar, including U+1F600 as 00 F6.
        byte[] bytes = name == "d-😀" ? [0x64, 0, 0x2d, 0, 0, 0xf6] : Encoding.Unicode.GetBytes(name);
        byte[] record = new byte[12 + bytes.Length];
        WriteUInt32LittleEndian(record.AsSpan(4), action);
        WriteUInt32LittleEndian(record.AsSpan(8), (uint)bytes.Length);
        bytes.CopyTo(record, 12);
        return Convert.ToHexString(record);
    }

    private static FileInfo Entry(string name, long size = 1) => new(name, size, false, 0, default, default, default, default);

    private sealed record BatchCase(ChangeNotifyFilter Filter, uint MaximumLength, int Trials, HashSet<string> Allowed)
    {
        public Dictionary<string, int> Observed { get; } = [];
    }

    private sealed class DirectoryFixture : IBackend, IHandle
    {
        private FileInfo[] entries = [];

        public void SetEntries(FileInfo[] value) => Volatile.Write(ref entries, value);
        public IHandle Open(OpenOptions options, CancellationToken cancellationToken) => this;
        public int Read(long offset, Span<byte> buffer, CancellationToken cancellationToken) => throw new NotSupportedException();
        public int Write(long offset, ReadOnlySpan<byte> buffer, CancellationToken cancellationToken) => throw new NotSupportedException();
        public FileInfo Stat(CancellationToken cancellationToken) => new("", 0, true, 0, default, default, default, default);
        public IEnumerable<FileInfo> Enumerate(string pattern, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (pattern != "*")
                throw new NotSupportedException();
            return Volatile.Read(ref entries);
        }
        public void Close(CancellationToken cancellationToken) { }
    }
}
