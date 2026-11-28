using System.Buffers;
using System.Net;
using System.Threading.Channels;
using Smb.Authentication;
using Smb.Server;
using Smb.Server.Vfs;
using Smb.Wire;
using static Smb.Wire.WireConstants;
using FileInfo = Smb.Server.Vfs.FileInfo;
using SetInfoRequest = Smb.Server.Vfs.SetInfoRequest;

internal static class SetInfoTimestamps
{
    public static async Task RunAsync()
    {
        using var scratch = new Scratch();
        const string name = "timestamps";
        var path = Path.Combine(scratch.Path, name);
        var expectedPath = Path.Combine(scratch.Path, "expected");
        File.WriteAllBytes(path, []);
        File.WriteAllBytes(expectedPath, []);
        var backend = new RecordingBackend(new LocalBackend(scratch.Path));
        var accounts = new MemoryCredentials();
        accounts.Add("TEST", "alice", "secret");
        await using var server = new SmbServer(new SmbServerOptions
        {
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            Shares = [new DiskShare("share", backend)],
            Authentication = NtlmServer.CreateFactory(accounts, "SRV"),
            RequireSigning = true,
        });
        _ = server.ListenAndServeAsync();
        await using var client = await Peer.ConnectAsync(server);
        await client.NegotiateAsync([DialectSMB302], SigningEnabled | SigningRequired, default, CapLargeMTU);
        await client.AuthenticateNtlmAsync("alice", "secret", "TEST", SigningEnabled | SigningRequired);
        await client.TreeConnectAsync("share");
        var id = new WireId((await client.CreateAsync(name, FileOpen)).Body[64..80]);

        var preEpoch = new DateTime(1965, 1, 2, 3, 4, 5, DateTimeKind.Utc).AddTicks(1_234_567);
        foreach (var timestamp in new[]
        {
            new DateTime(2024, 1, 2, 3, 4, 5, DateTimeKind.Utc).AddTicks(1_234_567),
            preEpoch,
            DateTime.UnixEpoch.AddTicks(-1),
            DateTime.UnixEpoch,
            new DateTime(1900, 1, 1, 0, 0, 0, DateTimeKind.Utc),
            new DateTime(2500, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddTicks(1_234_567),
        })
        {
            var label = $"{timestamp:O}";
            var filetime = (ulong)timestamp.ToFileTimeUtc();
            var callbackTime = new FiletimeTimestamp(new DateTimeOffset(timestamp).ToUnixTimeSeconds(),
                (int)(timestamp.Ticks % TimeSpan.TicksPerSecond) * 100);
            var request = await SetBasicInfoAsync(new FileBasicInformation
            {
                CreationTime = filetime, LastAccessTime = filetime, LastWriteTime = filetime, ChangeTime = filetime,
            }, label);
            Verify(request.CreationTimestamp == callbackTime && request.LastAccessTimestamp == callbackTime &&
                request.LastWriteTimestamp == callbackTime && request.ChangeTimestamp == callbackTime, label, "exact callback values");
            Verify(request.CreationTime == timestamp && request.LastAccessTime == timestamp &&
                request.LastWriteTime == timestamp && request.ChangeTime == timestamp, label, "DateTimeOffset callback values");

            // Calibrate the filesystem's range for the boundary dates with an independent file.
            File.SetLastWriteTimeUtc(expectedPath, timestamp);
            var expected = timestamp == preEpoch ? preEpoch : File.GetLastWriteTimeUtc(expectedPath);
            var actual = File.GetLastWriteTimeUtc(path);
            Verify(actual == expected, label, $"local mtime expected {expected:O}, got {actual:O}");
            var expectedFiletime = (ulong)expected.ToFileTimeUtc();
            var response = new FileBasicInformation();
            response.Parse((await client.QueryInfoAsync(id, InfoFile, FileBasicInfoClass, 40)).Body[8..]);
            Verify(response.CreationTime == expectedFiletime && response.LastAccessTime == expectedFiletime &&
                response.LastWriteTime == expectedFiletime, label, "disk QUERY_INFO timestamp values");
        }

        var previous = File.GetLastWriteTimeUtc(path);
        var omitted = await SetBasicInfoAsync(new FileBasicInformation { LastAccessTime = ulong.MaxValue, ChangeTime = ulong.MaxValue - 1 }, "omit");
        Verify(omitted.CreationTimestamp is null && omitted.LastAccessTimestamp is null &&
            omitted.LastWriteTimestamp is null && omitted.ChangeTimestamp is null && File.GetLastWriteTimeUtc(path) == previous,
            "omit", "omitted fields preserve mtime");

        var mixed = await SetBasicInfoAsync(new FileBasicInformation { CreationTime = 1, ChangeTime = long.MaxValue }, "mixed");
        Verify(mixed.CreationTimestamp == new FiletimeTimestamp(-11_644_473_600, 100) &&
            mixed.CreationTime == DateTimeOffset.FromFileTime(1) && mixed.LastAccessTimestamp is null &&
            mixed.LastWriteTimestamp is null && mixed.ChangeTimestamp.HasValue && mixed.ChangeTime is null,
            "mixed", "independent timestamp fields and out-of-calendar projection");
        var revised = mixed with { CreationTime = DateTimeOffset.UnixEpoch };
        Verify(revised.CreationTimestamp is null && revised.CreationTime == DateTimeOffset.UnixEpoch,
            "mixed", "DateTimeOffset replacement clears exact timestamp");

        var invalid = new ArrayBufferWriter<byte>();
        new FileBasicInformation { LastWriteTime = 1UL << 63 }.Append(invalid);
        await client.SetInfoAsync(id, FileBasicInfoClass, invalid.WrittenSpan.ToArray(), expectedStatus: StatusInvalidParameter);
        Verify(!backend.Updates.Reader.TryRead(out _) && File.GetLastWriteTimeUtc(path) == previous,
            "invalid", "negative timestamp does not reach the backend");
        await client.CloseAsync(id);

        async Task<SetInfoRequest> SetBasicInfoAsync(FileBasicInformation information, string label)
        {
            var basic = new ArrayBufferWriter<byte>();
            information.Append(basic);
            var reply = await client.SetInfoAsync(id, FileBasicInfoClass, basic.WrittenSpan.ToArray());
            Verify((reply.Header.Flags & FlagSigned) != 0 && client.Signer!.Verify(reply.Packet), label, "signed SET_INFO response");
            Verify(backend.Updates.Reader.TryRead(out var request), label, "callback ran");
            return request!;
        }
    }

    private static void Verify(bool condition, string label, string description)
    {
        if (!condition)
            throw new InvalidOperationException($"SET_INFO {label}: {description}");
    }

    private sealed class RecordingBackend : IBackend
    {
        private readonly IBackend _backend;

        public Channel<SetInfoRequest> Updates { get; } = Channel.CreateUnbounded<SetInfoRequest>();

        public RecordingBackend(IBackend backend)
        {
            _backend = backend;
        }

        public IHandle Open(OpenOptions options, CancellationToken cancellationToken) =>
            new RecordingHandle(_backend.Open(options, cancellationToken), Updates.Writer);
    }

    private sealed class RecordingHandle : IHandle, ISetInfoer
    {
        private readonly IHandle _handle;
        private readonly ChannelWriter<SetInfoRequest> _updates;

        public RecordingHandle(IHandle handle, ChannelWriter<SetInfoRequest> updates)
        {
            _handle = handle;
            _updates = updates;
        }

        public int Read(long offset, Span<byte> buffer, CancellationToken cancellationToken) =>
            _handle.Read(offset, buffer, cancellationToken);
        public int Write(long offset, ReadOnlySpan<byte> buffer, CancellationToken cancellationToken) =>
            _handle.Write(offset, buffer, cancellationToken);
        public void Close(CancellationToken cancellationToken) => _handle.Close(cancellationToken);
        public FileInfo Stat(CancellationToken cancellationToken) => _handle.Stat(cancellationToken);
        public IEnumerable<FileInfo> Enumerate(string pattern, CancellationToken cancellationToken) =>
            _handle.Enumerate(pattern, cancellationToken);

        public void SetInfo(SetInfoRequest request, CancellationToken cancellationToken)
        {
            _updates.TryWrite(request);
            ((ISetInfoer)_handle).SetInfo(request, cancellationToken);
        }
    }
}
