using System.Collections.Concurrent;
using System.Net;
using Smb.Authentication;
using Smb.Host;
using Smb.Server;
using Smb.Server.Vfs;
using Smb.Wire;
using static System.Buffers.Binary.BinaryPrimitives;
using static Smb.Wire.WireConstants;
using FileInfo = Smb.Server.Vfs.FileInfo;

internal static class BackendContract
{
    private static readonly DateTimeOffset Modified = new DateTimeOffset(2024, 1, 2, 3, 4, 5, TimeSpan.Zero);
    private static readonly DateTimeOffset CreatedAt = Modified.AddYears(-1);
    private static readonly DateTimeOffset AccessedAt = Modified.AddMinutes(1);
    private static readonly DateTimeOffset WrittenAt = Modified.AddMinutes(2);
    private static readonly DateTimeOffset ChangedAt = Modified.AddMinutes(3);

    public static async Task CreateStatFailureAsync()
    {
        var backend = new StatFailureBackend();
        await using var server = new SmbServer(new SmbServerOptions
        {
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            Shares = [new DiskShare("share", backend)],
            Authentication = GuestAuthentication.CreateFactory(),
            Log = _ => { },
        });
        _ = server.ListenAndServeAsync();
        await using var client = await Peer.ConnectGuestAsync(server);
        await client.TreeConnectAsync("share");
        var response = await client.SendAsync(CmdCreate, Peer.CreateBody("ordinary", FileOpenIf),
            expectedStatus: StatusObjectNameNotFound);
        if (!response.Body.SequenceEqual(new byte[] { 9, 0, 0, 0, 0, 0, 0, 0 }))
            throw new InvalidOperationException("CREATE did not return the empty error response for Stat.");
        var callbacks = backend.Callbacks.ToArray();
        if (callbacks.Length != 3 || !callbacks[0].CanBeCanceled || callbacks[0].IsCancellationRequested ||
            callbacks[0] != callbacks[1] || callbacks[0] != callbacks[2] || backend.Releases != 1)
            throw new InvalidOperationException("Open, Stat and cleanup Close must receive the same live connection token.");
        var next = await client.CreateAsync("next", FileOpenIf);
        await client.CloseAsync(new WireId(next.Body[64..80]));

        // Cancel the connection while Close is still waiting on its token.
        await client.WritePacketAsync(client.Build(CmdCreate, Peer.CreateBody("shutdown", FileOpenIf)));
        await backend.Closing.Task.WaitAsync(TimeSpan.FromSeconds(3));
        await server.DisposeAsync();
        if (backend.Releases != 2)
            throw new InvalidOperationException("The handle opened during shutdown was never released.");
    }

    public static async Task RunAsync()
    {
        using var scratch = new Scratch();
        var path = Path.Combine(scratch.Path, "ordinary.txt");
        File.WriteAllText(path, "abc");
        File.SetLastWriteTimeUtc(path, Modified.UtcDateTime);
        Directory.CreateDirectory(Path.Combine(scratch.Path, "folder"));
        var backend = new Backend(new LocalBackend(scratch.Path));
        await using var server = new SmbServer(new SmbServerOptions
        {
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            Shares = [new DiskShare("share", backend)],
            Authentication = GuestAuthentication.CreateFactory(),
            Log = _ => { },
        });
        _ = server.ListenAndServeAsync();
        await using var client = await Peer.ConnectGuestAsync(server);
        await client.TreeConnectAsync("share");
        var file = await client.CreateAsync("ordinary.txt", FileOpen);
        var id = new WireId(file.Body[64..80]);
        CheckMetadata(file.Body[8..]);

        var data = await client.ReadAsync(id, 8, offset: 1);
        if (ReadUInt16LittleEndian(data.Body[2..]) != HeaderSize + 16 ||
            ReadUInt32LittleEndian(data.Body[4..]) != 2 || !data.Body[16..].SequenceEqual("bc"u8))
            throw new InvalidOperationException("A short read with EOF must return the available bytes.");
        await client.ReadAsync(id, 8, offset: 3, expectedStatus: StatusEndOfFile);
        await client.ReadAsync(id, 0, expectedStatus: StatusEndOfFile);
        if (Volatile.Read(ref backend.Reads) != 3)
            throw new InvalidOperationException("The server did not dispatch all reads through ReadWithResult.");

        var query = await client.QueryInfoAsync(id, InfoFile, FileBasicInfoClass, 40);
        CheckMetadata(query.Body[8..]);

        // These 60-byte bodies come from TestPortBackendMetadataAndRead in the pinned Go server.
        const string times = "800082df561ed90180060c7c283dda01804ccf9f283dda01809292c3283dda01";
        const string fileSizesAndAttributes = "0300000000000000030000000000000020000000";
        const string directorySizesAndAttributes = "0200000001000000020000000100000010000000";
        await CheckCloseAsync(id, 0, "3c00000000000000" + times + fileSizesAndAttributes);
        var reopened = await client.CreateAsync("ordinary.txt", FileOpen);
        await CheckCloseAsync(new WireId(reopened.Body[64..80]), CloseFlagPostQueryAttrib,
            "3c00010000000000" + times + fileSizesAndAttributes);
        var directory = await client.CreateAsync("folder", FileOpen, FileDirectoryFile);
        await CheckCloseAsync(new WireId(directory.Body[64..80]), 0x8000,
            "3c00000000000000" + times + directorySizesAndAttributes);
        directory = await client.CreateAsync("folder", FileOpen, FileDirectoryFile);
        await CheckCloseAsync(new WireId(directory.Body[64..80]), 0x8001,
            "3c00010000000000" + times + directorySizesAndAttributes);

        var last = await client.CreateAsync("ordinary.txt", FileOpen);
        var lastId = new WireId(last.Body[64..80]);
        backend.LatestHandle.Close();
        await client.QueryInfoAsync(lastId, InfoFile, FileBasicInfoClass, 40,
            expectedStatus: OperatingSystem.IsWindows() ? StatusAccessDenied : StatusInvalidHandle);
        await client.ReadAsync(lastId, 1, expectedStatus: StatusInvalidHandle);

        async Task CheckCloseAsync(WireId fileId, ushort flags, string expected)
        {
            var request = Peer.CloseBody(fileId);
            WriteUInt16LittleEndian(request.AsSpan(2), flags);
            var reply = await client.SendAsync(CmdClose, request);
            if (!reply.Body.SequenceEqual(Convert.FromHexString(expected)))
                throw new InvalidOperationException($"CLOSE flags 0x{flags:x4} returned {Convert.ToHexString(reply.Body)}, expected {expected}.");
        }
    }

    private static void CheckMetadata(ReadOnlySpan<byte> times)
    {
        if (ReadUInt64LittleEndian(times) != Filetime.TimeToFiletime(CreatedAt) ||
            ReadUInt64LittleEndian(times[8..]) != Filetime.TimeToFiletime(AccessedAt) ||
            ReadUInt64LittleEndian(times[16..]) != Filetime.TimeToFiletime(WrittenAt) ||
            ReadUInt64LittleEndian(times[24..]) != Filetime.TimeToFiletime(ChangedAt))
            throw new InvalidOperationException("The server did not report the timestamps supplied by the backend wrapper.");
    }

    private sealed class StatFailureBackend : IBackend
    {
        private readonly Smb.Host.MemoryBackend _inner = new MemoryBackend();
        public readonly ConcurrentQueue<CancellationToken> Callbacks = new ConcurrentQueue<CancellationToken>();
        public readonly TaskCompletionSource Closing = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        public int Releases;

        public IHandle Open(OpenOptions options, CancellationToken cancellationToken)
        {
            var handle = _inner.Open(options, cancellationToken);
            if (options.Path == "next")
                return handle;
            Callbacks.Enqueue(cancellationToken);
            return new Handle(this, handle, options.Path == "shutdown");
        }

        private sealed class Handle : IHandle
        {
            private readonly StatFailureBackend _backend;
            private readonly IHandle _inner;
            private readonly bool _waitForShutdown;

            public Handle(StatFailureBackend backend, IHandle inner, bool waitForShutdown)
            {
                _backend = backend;
                _inner = inner;
                _waitForShutdown = waitForShutdown;
            }

            public FileInfo Stat(CancellationToken cancellationToken)
            {
                _backend.Callbacks.Enqueue(cancellationToken);
                throw new FileNotFoundException();
            }

            public void Close(CancellationToken cancellationToken)
            {
                _backend.Callbacks.Enqueue(cancellationToken);
                if (_waitForShutdown && cancellationToken.CanBeCanceled && !_backend.Closing.Task.IsCompleted)
                {
                    _backend.Closing.SetResult();
                    if (!cancellationToken.WaitHandle.WaitOne(TimeSpan.FromSeconds(3)))
                        throw new TimeoutException();
                }
                cancellationToken.ThrowIfCancellationRequested();
                this._inner.Close(cancellationToken);
                Interlocked.Increment(ref _backend.Releases);
                throw new UnauthorizedAccessException();
            }

            public int Read(long offset, Span<byte> buffer, CancellationToken cancellationToken) => this._inner.Read(offset, buffer, cancellationToken);
            public int Write(long offset, ReadOnlySpan<byte> buffer, CancellationToken cancellationToken) => this._inner.Write(offset, buffer, cancellationToken);
            public IEnumerable<FileInfo> Enumerate(string pattern, CancellationToken cancellationToken) => this._inner.Enumerate(pattern, cancellationToken);
        }
    }

    private sealed class Backend : IBackend
    {
        private readonly LocalBackend _local;

        public int Reads;
        public IHandle LatestHandle { get; private set; } = null!;

        public Backend(LocalBackend local)
        {
            _local = local;
        }

        public IHandle Open(OpenOptions options, CancellationToken cancellationToken = default) =>
            LatestHandle = new Handle(this, (IReadResultHandle)_local.Open(options, cancellationToken));

        private sealed class Handle : IReadResultHandle
        {
            private readonly Backend _backend;
            private readonly IReadResultHandle _inner;

            public Handle(Backend backend, IReadResultHandle inner)
            {
                _backend = backend;
                _inner = inner;
            }

            public int Read(long offset, Span<byte> buffer, CancellationToken cancellationToken) =>
                _inner.Read(offset, buffer, cancellationToken);

            public HandleReadResult ReadWithResult(long offset, Span<byte> buffer, CancellationToken cancellationToken)
            {
                Interlocked.Increment(ref _backend.Reads);
                return _inner.ReadWithResult(offset, buffer, cancellationToken);
            }

            public int Write(long offset, ReadOnlySpan<byte> buffer, CancellationToken cancellationToken) =>
                _inner.Write(offset, buffer, cancellationToken);

            public void Close(CancellationToken cancellationToken) => _inner.Close(cancellationToken);

            public IEnumerable<FileInfo> Enumerate(string pattern, CancellationToken cancellationToken) =>
                _inner.Enumerate(pattern, cancellationToken);

            public FileInfo Stat(CancellationToken cancellationToken)
            {
                var info = _inner.Stat(cancellationToken) with
                {
                    ChangeTimestamp = Filetime.FiletimeToTime(Filetime.TimeToFiletime(Modified)),
                };
                return info with
                {
                    Attributes = 0x03,
                    Size = info.IsDir ? 0x100000002 : info.Size,
                    CreationTime = CreatedAt, LastAccess = AccessedAt, ChangeTime = ChangedAt,
                    // The extra nanosecond falls within the same 100 ns FILETIME tick.
                    LastWriteTimestamp = new FiletimeTimestamp(WrittenAt.ToUnixTimeSeconds() + 1, -999_999_999),
                };
            }
        }
    }
}
