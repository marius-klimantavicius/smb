using System.Diagnostics;
using System.IO.Pipelines;
using System.Net;
using System.Net.Sockets;
using Smb.Authentication;
using Smb.Server;
using Smb.Server.Vfs;
using Smb.Transport;
using Smb.Wire;
using static System.Buffers.Binary.BinaryPrimitives;
using static Smb.Wire.WireConstants;
using BackendFileInfo = Smb.Server.Vfs.FileInfo;

internal static partial class LifecycleMeasurements
{
    private const int IdleClients = 4;
    private const int FragmentedWriters = 4;
    private const int NotifyClients = 8;
    private const int Clients = IdleClients + FragmentedWriters + NotifyClients;
    private const int OpenHandles = FragmentedWriters + NotifyClients;

    public static async Task RunAsync()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        Console.WriteLine("payload bytes | frame count | allocated B/frame | ns/frame | caller cancellation");
        foreach (var size in new[] { 256, 4096, 128 * 1024 })
        {
            await MeasureFramesAsync(size, CancellationToken.None).WaitAsync(timeout.Token);
            await MeasureFramesAsync(size, timeout.Token);
        }

        for (var round = 0; round < 4; round++)
            await RunBatchAsync(disconnectFirst: round % 2 == 0, timeout.Token);
        var baseline = Capture();
        Console.WriteLine($"Warm baseline managed heap bytes {baseline.ManagedBytes}");
        Console.WriteLine("round | teardown | loaded heap delta | drained heap delta | loaded socket delta | drained socket delta | VFS handles loaded/drained | reachable fixtures");
        for (var round = 1; round <= 4; round++)
        {
            var disconnectFirst = round % 2 == 1;
            var (loaded, open, drainedHandles, tracked, operations) = await RunBatchAsync(disconnectFirst, timeout.Token);
            await Task.Yield();
            var drained = Capture();
            Console.WriteLine($"{round} | {(disconnectFirst ? "disconnect then dispose" : "dispose then disconnect")} | " +
                $"{loaded.ManagedBytes - baseline.ManagedBytes} | {drained.ManagedBytes - baseline.ManagedBytes} | " +
                $"{SocketDelta(loaded, baseline)} | {SocketDelta(drained, baseline)} | {open}/{drainedHandles} | " +
                $"{tracked.Count(item => item.IsAlive)}/{tracked.Count}");
            if (operations is { } evidence)
            {
                var firstStep = disconnectFirst ? "client disconnect" : "server dispose";
                Console.WriteLine($"  live read tasks / CHANGE_NOTIFY records: " +
                    $"loaded {evidence.Loaded.Counts}; before teardown {evidence.BeforeTeardown.Counts}; " +
                    $"completed while connected and still reachable {evidence.Completed.LiveCounts} of {evidence.Completed.Counts}; " +
                    $"remaining after {firstStep} {evidence.BeforeTeardown.LiveCounts} of {evidence.BeforeTeardown.Counts}");
                Console.WriteLine($"  after {firstStep}: socket delta {SocketDelta(evidence.FirstTeardown, baseline)}, " +
                    $"open VFS handles {evidence.OpenHandles}");
            }
        }
    }

    private static async Task MeasureFramesAsync(int size, CancellationToken cancellationToken)
    {
        var channel = new Pipe(new PipeOptions(pauseWriterThreshold: 64 * 1024, resumeWriterThreshold: 32 * 1024));
        var reverse = new Pipe();
        await using var sender = new DirectTcpConnection(reverse.Reader, channel.Writer, DirectTcpRole.Client);
        await using var receiver = new DirectTcpConnection(channel.Reader, reverse.Writer, DirectTcpRole.Server);
        var payload = new byte[size];
        payload[0] = 0x7e;
        payload[^1] = 0xa1;

        await RoundTripAsync(256);
        var count = size <= 4096 ? 10_000 : 2_000;
        var before = GC.GetTotalAllocatedBytes(precise: true);
        var start = Stopwatch.GetTimestamp();
        await RoundTripAsync(count);
        var bytes = GC.GetTotalAllocatedBytes(precise: true) - before;
        var elapsed = Stopwatch.GetElapsedTime(start).TotalNanoseconds;
        Console.WriteLine($"{size} | {count} | {bytes / (double)count:F1} | {elapsed / count:F0} | {cancellationToken.CanBeCanceled}");

        async Task RoundTripAsync(int count)
        {
            for (var i = 0; i < count; i++)
            {
                var write = sender.WriteMessageAsync(payload, cancellationToken);
                using (var frame = await receiver.ReadMessageAsync(cancellationToken))
                {
                    var data = frame?.Payload ?? throw new EndOfStreamException();
                    if (data.Length != payload.Length || data.FirstSpan[0] != 0x7e || data.Slice(data.Length - 1).FirstSpan[0] != 0xa1)
                        throw new InvalidDataException("Unexpected transport payload.");
                }
                if (await write != DirectTcpConnection.HeaderLength + payload.Length)
                    throw new InvalidDataException("Unexpected transport frame length.");
            }
        }
    }

    private static async Task<BatchResult> RunBatchAsync(
        bool disconnectFirst, CancellationToken cancellationToken)
    {
        var backend = new LifecycleBackend();
        var probe = PendingOperations.Create();
        await using var server = new SmbServer(new SmbServerOptions
        {
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            Authentication = GuestAuthentication.CreateFactory(),
            Shares = [new DiskShare("share", backend)],
#if SMB_LIFECYCLE_PROBES
            LifecycleProbe = probe
#endif
        });
        var accepting = server.ListenAndServeAsync(cancellationToken);
        var payload = new byte[96 * 1024];
        var fixtures = new LifecycleClient[Clients];
        try
        {
            for (var i = 0; i < fixtures.Length; i++)
                fixtures[i] = await PrepareClientAsync(server, i, payload, cancellationToken);

            var tracked = new List<WeakReference> { new WeakReference(server) };
            tracked.AddRange(backend.Handles);
            tracked.AddRange(fixtures.Select(client => new WeakReference(client.Peer)));
            var loadedOperations = probe is null ? null : await probe.GetPendingAsync(fixtures, cancellationToken);
            var loaded = Capture();
            loadedOperations?.RequireLive();
            var open = backend.OpenCount;
            if (open != OpenHandles)
                throw new InvalidOperationException($"Expected {OpenHandles} active VFS handles, found {open}.");

            foreach (var client in fixtures)
            {
                if (client.Remainder is { } remainder)
                {
                    await client.Stream.WriteAsync(remainder, cancellationToken);
                    var reply = await client.Peer.ReceiveAsync();
                    if (reply.Header.Command != CmdWrite || reply.Header.Status != StatusSuccess ||
                        ReadUInt32LittleEndian(reply.Body[4..]) != payload.Length)
                        throw new InvalidDataException("The fragmented write did not complete.");
                }
            }

            backend.PublishChange();
            for (var i = 0; i < fixtures.Length; i++)
            {
                var client = fixtures[i];
                if (client.NotificationId != 0)
                {
                    var reply = await client.Peer.ReceiveAsync();
                    if (reply.Header.Command != CmdChangeNotify || reply.Header.Status != StatusSuccess ||
                        reply.Header.AsyncId != client.NotificationId)
                        throw new InvalidDataException("Unexpected change notification completion.");
                    var replacement = await client.Peer.NotifyAsync(client.Directory);
                    fixtures[i] = client with { NotificationId = replacement.Header.AsyncId };
                }
            }

            PendingBatch? beforeTeardown = null;
            PendingBatch? completed = null;
            if (probe is not null)
            {
                beforeTeardown = await probe.GetPendingAsync(fixtures, cancellationToken);
                completed = loadedOperations!.Except(beforeTeardown);
                var expectedCompletedReads = FragmentedWriters + NotifyClients;
                if (completed.Reads.Length != expectedCompletedReads || completed.Notifications.Length != NotifyClients)
                    throw new InvalidOperationException(
                        $"Expected {expectedCompletedReads} completed reads and {NotifyClients} delivered notifications, found {completed.Counts}.");
                await WaitForCollectionAsync(completed, "after successful SMB replies", cancellationToken);
                beforeTeardown.RequireLive();
            }

            Snapshot firstTeardown = default;
            var firstTeardownHandles = 0;
            if (disconnectFirst)
            {
                await Task.WhenAll(fixtures.Select(client => client.Peer.DisposeAsync().AsTask()));
                await backend.AllHandlesClosed.Task.WaitAsync(cancellationToken);
                Array.Clear(fixtures);
                if (beforeTeardown is not null)
                {
                    firstTeardown = await WaitForCollectionAsync(beforeTeardown, "after client disconnect", cancellationToken);
                    firstTeardownHandles = backend.OpenCount;
                    if (server.LocalEndPoint is null || firstTeardownHandles != 0)
                        throw new InvalidOperationException("Expected a listening server with no open VFS handles after client disconnect.");
                }
            }
            await server.DisposeAsync();
            await accepting;
            if (backend.OpenCount != 0 || server.LocalEndPoint is not null)
                throw new InvalidOperationException("Server dispose left resources open.");

            if (!disconnectFirst && beforeTeardown is not null)
            {
                var eof = new byte[1];
                foreach (var client in fixtures)
                {
                    if (await client.Stream.ReadAsync(eof, cancellationToken) != 0)
                        throw new InvalidDataException("Expected EOF after server dispose.");
                }
                firstTeardown = await WaitForCollectionAsync(beforeTeardown, "after server dispose", cancellationToken);
                firstTeardownHandles = backend.OpenCount;
            }
            var evidence = beforeTeardown is null ? null :
                new OperationEvidence(loadedOperations!, completed!, beforeTeardown, firstTeardown, firstTeardownHandles);
            return new BatchResult(loaded, open, backend.OpenCount, tracked, evidence);
        }
        finally
        {
            foreach (var client in fixtures)
            {
                if (client is not null)
                    await client.Peer.DisposeAsync();
            }
        }
    }

    private static async Task<LifecycleClient> PrepareClientAsync(SmbServer server, int index, byte[] data,
        CancellationToken cancellationToken)
    {
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        Peer? peer = null;
        try
        {
            await socket.ConnectAsync(server.LocalEndPoint!, cancellationToken);
            var port = ((IPEndPoint)socket.LocalEndPoint!).Port;
            var transport = new DirectTcpConnection(socket, DirectTcpRole.Client);
            peer = new Peer(transport);
            var stream = transport.UnderlyingStream!;
            await peer.NegotiateAsync(DialectSMB302);
            await peer.SetupAsync([], StatusSuccess);
            await peer.TreeConnectAsync("share");
            if (index < IdleClients)
                return new LifecycleClient(peer, stream, port);

            var slowWriter = index < IdleClients + FragmentedWriters;
            var opened = await peer.CreateAsync(slowWriter ? $"upload-{index}.bin" : "", FileOpen);
            var id = new WireId(opened.Body[64..80]);
            if (!slowWriter)
            {
                var pending = await peer.NotifyAsync(id);
                return new LifecycleClient(peer, stream, port, NotificationId: pending.Header.AsyncId, Directory: id);
            }

            var request = peer.Build(CmdWrite, Peer.WriteBody(id, data));
            var opening = new byte[DirectTcpConnection.HeaderLength + 1024];
            WriteUInt32BigEndian(opening, (uint)request.Length);
            request.AsSpan(0, 1024).CopyTo(opening.AsSpan(DirectTcpConnection.HeaderLength));
            await stream.WriteAsync(opening, cancellationToken);
            return new LifecycleClient(peer, stream, port, request.AsMemory(1024));
        }
        catch
        {
            if (peer is null)
                socket.Dispose();
            else
                await peer.DisposeAsync();
            throw;
        }
    }

    private static Snapshot Capture()
    {
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
        GC.WaitForPendingFinalizers();
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
        int? sockets = OperatingSystem.IsLinux()
            ? new DirectoryInfo("/proc/self/fd").EnumerateFiles().Count(fd => fd.LinkTarget?.StartsWith("socket:[", StringComparison.Ordinal) == true)
            : null;
        return new Snapshot(GC.GetTotalMemory(forceFullCollection: false), sockets);
    }

    private static string SocketDelta(Snapshot current, Snapshot baseline) =>
        (current.SocketDescriptors - baseline.SocketDescriptors)?.ToString() ?? "unavailable";

    private readonly record struct Snapshot
    {
        public long ManagedBytes { get; init; }
        public int? SocketDescriptors { get; init; }

        public Snapshot(long ManagedBytes, int? SocketDescriptors)
        {
            this.ManagedBytes = ManagedBytes;
            this.SocketDescriptors = SocketDescriptors;
        }

        public void Deconstruct(out long ManagedBytes, out int? SocketDescriptors)
        {
            ManagedBytes = this.ManagedBytes;
            SocketDescriptors = this.SocketDescriptors;
        }
    }

    private sealed record BatchResult
    {
        public Snapshot Loaded { get; init; }
        public int Open { get; init; }
        public int Drained { get; init; }
        public List<WeakReference> Tracked { get; init; }
        public OperationEvidence? Operations { get; init; }

        public BatchResult(
            Snapshot Loaded,
            int Open,
            int Drained,
            List<WeakReference> Tracked,
            OperationEvidence? Operations)
        {
            this.Loaded = Loaded;
            this.Open = Open;
            this.Drained = Drained;
            this.Tracked = Tracked;
            this.Operations = Operations;
        }

        public void Deconstruct(
            out Snapshot Loaded,
            out int Open,
            out int Drained,
            out List<WeakReference> Tracked,
            out OperationEvidence? Operations)
        {
            Loaded = this.Loaded;
            Open = this.Open;
            Drained = this.Drained;
            Tracked = this.Tracked;
            Operations = this.Operations;
        }
    }

    private sealed record LifecycleClient
    {
        public Peer Peer { get; init; }
        public Stream Stream { get; init; }
        public int Port { get; init; }
        public ReadOnlyMemory<byte>? Remainder { get; init; }
        public ulong NotificationId { get; init; }
        public WireId Directory { get; init; }

        public LifecycleClient(
            Peer Peer,
            Stream Stream,
            int Port,
            ReadOnlyMemory<byte>? Remainder = null,
            ulong NotificationId = 0,
            WireId Directory = default)
        {
            this.Peer = Peer;
            this.Stream = Stream;
            this.Port = Port;
            this.Remainder = Remainder;
            this.NotificationId = NotificationId;
            this.Directory = Directory;
        }

        public void Deconstruct(
            out Peer Peer,
            out Stream Stream,
            out int Port,
            out ReadOnlyMemory<byte>? Remainder,
            out ulong NotificationId,
            out WireId Directory)
        {
            Peer = this.Peer;
            Stream = this.Stream;
            Port = this.Port;
            Remainder = this.Remainder;
            NotificationId = this.NotificationId;
            Directory = this.Directory;
        }
    }

    private sealed class LifecycleBackend : IBackend
    {
        private static readonly BackendFileInfo NewFile = new BackendFileInfo("created.txt", 0, false, 0, default, default, default, default);

        private int _openCount;
        private int _changed;
        public List<WeakReference> Handles { get; } = [];
        public int OpenCount => Volatile.Read(ref _openCount);
        public TaskCompletionSource AllHandlesClosed { get; } = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        public IHandle Open(OpenOptions options, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _openCount);
            var handle = new LifecycleHandle(this, options.Path);
            lock (Handles)
                Handles.Add(new WeakReference(handle));
            return handle;
        }

        public void PublishChange() => Volatile.Write(ref _changed, 1);

        private sealed class LifecycleHandle : IHandle
        {
            private readonly LifecycleBackend _backend;
            private readonly string _name;

            public LifecycleHandle(LifecycleBackend backend, string name)
            {
                _backend = backend;
                _name = name;
            }

            public int Read(long offset, Span<byte> buffer, CancellationToken cancellationToken) => 0;
            public int Write(long offset, ReadOnlySpan<byte> buffer, CancellationToken cancellationToken) => buffer.Length;
            public BackendFileInfo Stat(CancellationToken cancellationToken) => new BackendFileInfo(_name, 0, _name.Length == 0, 0, default, default, default, default);
            public IEnumerable<BackendFileInfo> Enumerate(string pattern, CancellationToken cancellationToken) =>
                Volatile.Read(ref _backend._changed) == 0 ? [] : [NewFile];
            public void Close(CancellationToken cancellationToken)
            {
                if (Interlocked.Decrement(ref _backend._openCount) == 0)
                    _backend.AllHandlesClosed.TrySetResult();
            }
        }
    }
}
