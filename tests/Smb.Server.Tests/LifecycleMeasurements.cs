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

internal static class LifecycleMeasurements
{
    private const int Clients = 16;

    public static async Task RunAsync()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        Console.WriteLine("payload bytes | frame count | allocated B/frame | ns/frame | caller cancellation");
        foreach (int size in new[] { 256, 4096, 128 * 1024 })
        {
            await MeasureFramesAsync(size, CancellationToken.None).WaitAsync(timeout.Token);
            await MeasureFramesAsync(size, timeout.Token);
        }

        for (int round = 0; round < 4; round++)
            await RunBatchAsync(disconnectFirst: round % 2 == 0, timeout.Token);
        Snapshot baseline = Capture();
        Console.WriteLine($"Warm baseline managed heap bytes {baseline.ManagedBytes}");
        Console.WriteLine("round | teardown | loaded heap delta | drained heap delta | loaded socket delta | drained socket delta | VFS handles loaded/drained | reachable fixtures");
        for (int round = 1; round <= 4; round++)
        {
            bool disconnectFirst = round % 2 == 1;
            var (loaded, open, drainedHandles, tracked) = await RunBatchAsync(disconnectFirst, timeout.Token);
            await Task.Yield();
            Snapshot drained = Capture();
            Console.WriteLine($"{round} | {(disconnectFirst ? "disconnect then dispose" : "dispose then disconnect")} | " +
                $"{loaded.ManagedBytes - baseline.ManagedBytes} | {drained.ManagedBytes - baseline.ManagedBytes} | " +
                $"{SocketDelta(loaded, baseline)} | {SocketDelta(drained, baseline)} | {open}/{drainedHandles} | " +
                $"{tracked.Count(item => item.IsAlive)}/{tracked.Count}");
        }
    }

    private static async Task MeasureFramesAsync(int size, CancellationToken cancellationToken)
    {
        var channel = new Pipe(new PipeOptions(pauseWriterThreshold: 64 * 1024, resumeWriterThreshold: 32 * 1024));
        var reverse = new Pipe();
        await using var sender = new DirectTcpConnection(reverse.Reader, channel.Writer, DirectTcpRole.Client);
        await using var receiver = new DirectTcpConnection(channel.Reader, reverse.Writer, DirectTcpRole.Server);
        byte[] payload = new byte[size];
        payload[0] = 0x7e;
        payload[^1] = 0xa1;

        await RoundTripAsync(256);
        int count = size <= 4096 ? 10_000 : 2_000;
        long before = GC.GetTotalAllocatedBytes(precise: true);
        long start = Stopwatch.GetTimestamp();
        await RoundTripAsync(count);
        long bytes = GC.GetTotalAllocatedBytes(precise: true) - before;
        double elapsed = Stopwatch.GetElapsedTime(start).TotalNanoseconds;
        Console.WriteLine($"{size} | {count} | {bytes / (double)count:F1} | {elapsed / count:F0} | {cancellationToken.CanBeCanceled}");

        async Task RoundTripAsync(int count)
        {
            for (int i = 0; i < count; i++)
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

    private static async Task<(Snapshot Loaded, int Open, int Drained, List<WeakReference> Tracked)> RunBatchAsync(
        bool disconnectFirst, CancellationToken cancellationToken)
    {
        var backend = new LifecycleBackend();
        await using var server = new SmbServer(new SmbServerOptions
        {
            EndPoint = new(IPAddress.Loopback, 0),
            Authentication = GuestAuthentication.CreateFactory(),
            Shares = [new DiskShare("share", backend)]
        });
        Task accepting = server.ListenAndServeAsync(cancellationToken);
        byte[] payload = new byte[96 * 1024];
        var fixtures = new LifecycleClient[Clients];
        try
        {
            for (int i = 0; i < fixtures.Length; i++)
                fixtures[i] = await PrepareClientAsync(server, i, payload, cancellationToken);

            var tracked = new List<WeakReference> { new(server) };
            tracked.AddRange(backend.Handles);
            tracked.AddRange(fixtures.Select(client => new WeakReference(client.Peer)));
            Snapshot loaded = Capture();
            int open = backend.OpenCount;
            if (open != 12)
                throw new InvalidOperationException($"Expected 12 active VFS handles, found {open}.");

            foreach (var client in fixtures)
            {
                if (client.Remainder is { } remainder)
                {
                    await client.Stream.WriteAsync(remainder, cancellationToken);
                    var reply = await client.Peer.ReceiveAsync();
                    if (reply.Header.Status != StatusSuccess || ReadUInt32LittleEndian(reply.Body[4..]) != payload.Length)
                        throw new InvalidDataException("The fragmented write did not complete.");
                }
            }

            backend.PublishChange();
            foreach (var client in fixtures)
            {
                if (client.NotificationId != 0)
                {
                    var reply = await client.Peer.ReceiveAsync();
                    if (reply.Header.Status != StatusSuccess || reply.Header.AsyncId != client.NotificationId)
                        throw new InvalidDataException("Unexpected change notification completion.");
                    await client.Peer.NotifyAsync(client.Directory);
                }
            }

            if (disconnectFirst)
            {
                await Task.WhenAll(fixtures.Select(client => client.Peer.DisposeAsync().AsTask()));
                await backend.AllHandlesClosed.Task.WaitAsync(cancellationToken);
                Array.Clear(fixtures);
            }
            await server.DisposeAsync();
            await accepting;
            if (backend.OpenCount != 0 || server.LocalEndPoint is not null)
                throw new InvalidOperationException("Server dispose left resources open.");
            return (loaded, open, backend.OpenCount, tracked);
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
            var transport = new DirectTcpConnection(socket, DirectTcpRole.Client);
            peer = new Peer(transport);
            var stream = transport.UnderlyingStream!;
            await peer.NegotiateAsync(DialectSMB302);
            await peer.SetupAsync([], StatusSuccess);
            await peer.TreeConnectAsync("share");
            if (index < 4)
                return new LifecycleClient(peer, stream);

            bool slowWriter = index < 8;
            var opened = await peer.CreateAsync(slowWriter ? $"upload-{index}.bin" : "", FileOpen);
            var id = new WireId(opened.Body[64..80]);
            if (!slowWriter)
            {
                var pending = await peer.NotifyAsync(id);
                return new LifecycleClient(peer, stream, NotificationId: pending.Header.AsyncId, Directory: id);
            }

            byte[] request = peer.Build(CmdWrite, Peer.WriteBody(id, data));
            byte[] opening = new byte[DirectTcpConnection.HeaderLength + 1024];
            WriteUInt32BigEndian(opening, (uint)request.Length);
            request.AsSpan(0, 1024).CopyTo(opening.AsSpan(DirectTcpConnection.HeaderLength));
            await stream.WriteAsync(opening, cancellationToken);
            return new LifecycleClient(peer, stream, request.AsMemory(1024));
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

    private readonly record struct Snapshot(long ManagedBytes, int? SocketDescriptors);

    private sealed record LifecycleClient(Peer Peer, Stream Stream, ReadOnlyMemory<byte>? Remainder = null,
        ulong NotificationId = 0, WireId Directory = default);

    private sealed class LifecycleBackend : IBackend
    {
        private int openCount;
        private int changed;
        private static readonly BackendFileInfo NewFile = new("created.txt", 0, false, 0, default, default, default, default);
        public List<WeakReference> Handles { get; } = [];
        public int OpenCount => Volatile.Read(ref openCount);
        public TaskCompletionSource AllHandlesClosed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public IHandle Open(OpenOptions options, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref openCount);
            var handle = new LifecycleHandle(this, options.Path);
            lock (Handles)
                Handles.Add(new WeakReference(handle));
            return handle;
        }

        public void PublishChange() => Volatile.Write(ref changed, 1);

        private sealed class LifecycleHandle(LifecycleBackend backend, string name) : IHandle
        {
            public int Read(long offset, Span<byte> buffer, CancellationToken cancellationToken) => 0;
            public int Write(long offset, ReadOnlySpan<byte> buffer, CancellationToken cancellationToken) => buffer.Length;
            public BackendFileInfo Stat(CancellationToken cancellationToken) =>
                new(name, 0, name.Length == 0, 0, default, default, default, default);
            public IEnumerable<BackendFileInfo> Enumerate(string pattern, CancellationToken cancellationToken) =>
                Volatile.Read(ref backend.changed) == 0 ? [] : [NewFile];
            public void Close(CancellationToken cancellationToken)
            {
                if (Interlocked.Decrement(ref backend.openCount) == 0)
                    backend.AllHandlesClosed.TrySetResult();
            }
        }
    }
}
