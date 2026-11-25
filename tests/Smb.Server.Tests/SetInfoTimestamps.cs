using System.Buffers;
using System.Net;
using System.Threading.Channels;
using Smb.Authentication;
using Smb.Server;
using Smb.Server.Vfs;
using Smb.Wire;
using static Smb.Wire.FileSystemInformation;
using static Smb.Wire.WireConstants;
using FileInfo = Smb.Server.Vfs.FileInfo;
using SetInfoRequest = Smb.Server.Vfs.SetInfoRequest;

internal static class SetInfoTimestamps
{
    public static async Task RunAsync()
    {
        using var scratch = new Scratch();
        const string name = "timestamps";
        string path = Path.Combine(scratch.Path, name);
        string expectedPath = Path.Combine(scratch.Path, "expected");
        File.WriteAllBytes(path, []);
        File.WriteAllBytes(expectedPath, []);
        var backend = new RecordingBackend(new LocalBackend(scratch.Path));
        await using var server = new SmbServer(new SmbServerOptions
        {
            EndPoint = new(IPAddress.Loopback, 0),
            Shares = [new DiskShare("share", backend)],
            Authentication = GuestAuthentication.CreateFactory()
        });
        _ = server.ListenAndServeAsync();
        await using var client = await Peer.ConnectGuestAsync(server);
        await client.TreeConnectAsync("share");
        var id = new WireId((await client.CreateAsync(name, FileOpen)).Body[64..80]);

        string fixture = OperatingSystem.IsWindows() ? "set-info-timestamps-windows.txt" : "set-info-timestamps.txt";
        string vectors = Path.Combine(AppContext.BaseDirectory, "Reference", fixture);
        foreach (string line in File.ReadLines(vectors))
        {
            var values = line.Split(' ');
            string label = values[0];
            ulong filetime = ulong.Parse(values[1]);
            FiletimeTimestamp? callbackTime = filetime == 0 ? null : new(long.Parse(values[2]), int.Parse(values[3]));
            var diskTime = new FiletimeTimestamp(long.Parse(values[4]), int.Parse(values[5]));
            ulong diskFiletime = ulong.Parse(values[6]);

            var basic = new ArrayBufferWriter<byte>();
            new FileBasicInformation
            {
                CreationTime = filetime, LastAccessTime = filetime, LastWriteTime = filetime, ChangeTime = filetime
            }.Append(basic);
            await client.SetInfoAsync(id, FileBasicInfoClass, basic.WrittenSpan.ToArray());
            Verify(backend.Updates.Reader.TryRead(out var request), label, "callback ran");
            Verify(request!.CreationTimestamp == callbackTime && request.LastAccessTimestamp == callbackTime &&
                request.LastWriteTimestamp == callbackTime && request.ChangeTimestamp == callbackTime, label, "exact callback values");

            DateTimeOffset? dateTime = label == "normal"
                ? new DateTimeOffset(2024, 1, 2, 3, 4, 5, TimeSpan.Zero).AddTicks(1_234_567)
                : null;
            Verify(request.CreationTime == dateTime && request.LastAccessTime == dateTime &&
                request.LastWriteTime == dateTime && request.ChangeTime == dateTime, label, "DateTimeOffset callback values");
            if (callbackTime is { } exact)
                Verify(Filetime.TimeToFiletime(exact) == filetime, label, "exact FILETIME round trip");

            // Use the current filesystem's range and precision. Ext4 clamps January 1900 to 1901.
            DateTimeOffset expected = label == "1900" ? new(1900, 1, 1, 0, 0, 0, TimeSpan.Zero) : diskTime.ToDateTimeOffset();
            File.SetLastWriteTimeUtc(expectedPath, expected.UtcDateTime);
            DateTimeOffset stored = File.GetLastWriteTimeUtc(expectedPath);
            ulong expectedFiletime = stored == diskTime.ToDateTimeOffset() ? diskFiletime : Filetime.TimeToFiletime(stored);

            var response = new FileBasicInformation();
            response.Parse((await client.QueryInfoAsync(id, InfoFile, FileBasicInfoClass, 40)).Body[8..]);
            Verify(response.CreationTime == expectedFiletime && response.LastAccessTime == expectedFiletime &&
                response.LastWriteTime == expectedFiletime, label, "disk QUERY_INFO timestamp values");
        }

        var mixed = new ArrayBufferWriter<byte>();
        new FileBasicInformation { CreationTime = 94354848000000000, LastWriteTime = 1, ChangeTime = ulong.MaxValue }.Append(mixed);
        await client.SetInfoAsync(id, FileBasicInfoClass, mixed.WrittenSpan.ToArray());
        Verify(backend.Updates.Reader.TryRead(out var update), "mixed", "callback ran");
        Verify(update!.CreationTimestamp == Filetime.FiletimeToTime(94354848000000000) &&
            update.LastAccessTimestamp is null && update.LastWriteTimestamp == Filetime.FiletimeToTime(1) &&
            update.ChangeTimestamp == Filetime.FiletimeToTime(ulong.MaxValue), "mixed", "independent timestamp fields");
        var revised = update with { LastWriteTime = DateTimeOffset.UnixEpoch };
        Verify(revised.LastWriteTimestamp is null && revised.LastWriteTime == DateTimeOffset.UnixEpoch,
            "mixed", "DateTimeOffset replacement clears exact timestamp");
        await client.CloseAsync(id);
    }

    private static void Verify(bool condition, string label, string description)
    {
        if (!condition)
            throw new InvalidOperationException($"SET_INFO {label}: {description}");
    }

    private sealed class RecordingBackend(IBackend backend) : IBackend
    {
        public Channel<SetInfoRequest> Updates { get; } = Channel.CreateUnbounded<SetInfoRequest>();

        public IHandle Open(OpenOptions options, CancellationToken cancellationToken) =>
            new RecordingHandle(backend.Open(options, cancellationToken), Updates.Writer);
    }

    private sealed class RecordingHandle(IHandle handle, ChannelWriter<SetInfoRequest> updates) : IHandle, ISetInfoer
    {
        public int Read(long offset, Span<byte> buffer, CancellationToken cancellationToken) =>
            handle.Read(offset, buffer, cancellationToken);
        public int Write(long offset, ReadOnlySpan<byte> buffer, CancellationToken cancellationToken) =>
            handle.Write(offset, buffer, cancellationToken);
        public void Close(CancellationToken cancellationToken) => handle.Close(cancellationToken);
        public FileInfo Stat(CancellationToken cancellationToken) => handle.Stat(cancellationToken);
        public IEnumerable<FileInfo> Enumerate(string pattern, CancellationToken cancellationToken) =>
            handle.Enumerate(pattern, cancellationToken);

        public void SetInfo(SetInfoRequest request, CancellationToken cancellationToken)
        {
            updates.TryWrite(request);
            ((ISetInfoer)handle).SetInfo(request, cancellationToken);
        }
    }
}
