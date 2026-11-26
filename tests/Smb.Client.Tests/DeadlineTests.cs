using System.Buffers;
using System.Net;
using System.Net.Sockets;
using Smb.Authentication;
using Smb.Client;
using Smb.Transport;
using Smb.Wire;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
    private static async Task TestDeadlinesAsync(CancellationToken guard)
    {
        var original = new OperationCanceledException("caller timeout", new TimeoutException(), guard);
        var wrapped = new SmbContextException(original);
        if (!wrapped.IsTimeout || wrapped.Message != original.Message || !ReferenceEquals(wrapped.InnerException, original))
            throw new InvalidOperationException("Wrapping an existing cancellation must preserve its message and cause.");
        await TestDeadlineClockAsync();
        foreach (bool during in new[] { false, true })
        {
            foreach (bool timeout in new[] { false, true })
            {
                await TestDeadlineDialAsync(during, timeout, guard);
                await TestDeadlineReadAsync(during, timeout, guard);
            }
        }
        await TestDeadlineViewsAsync(guard);
        await TestDeadlineShareEnumerationAsync(guard);
        await TestDeadlineCopyAndCloseAsync(guard);
        await TestLengthContextAsync(guard);
    }

    private static async Task TestLengthContextAsync(CancellationToken guard)
    {
        await using Peer peer = await Peer.CreateAsync(guard);
        SmbShare share = await peer.MountAsync(guard);
        foreach (bool timeout in new[] { false, true })
        {
            using var cancel = new CancellationTokenSource();
            var clock = new DeadlineClock();
            using var deadline = new SmbDeadline(clock.GetUtcNow().AddSeconds(1), timeProvider: clock);
            SmbShare view = timeout ? share.WithDeadline(deadline) : share.WithContext(cancel.Token);
            Task<SmbFile> opening = view.OpenAsync("remote.bin", guard);
            await peer.RespondCreateAsync(guard);
            Stream file = await opening;

            Task<long> length = Task.Run(() => file.Length, guard);
            Message query = await peer.ReceiveAsync(CmdQueryInfo, guard);
            if (ClientRequestWire.DecodeQueryInfo(query.Body) is not
                { InfoType: InfoFile, FileInfoClass: FileStandardInfoClass, OutputBufferLength: 24 })
                throw new InvalidOperationException("Expected a file standard information query for Stream.Length.");
            if (timeout)
                clock.Advance(TimeSpan.FromSeconds(1));
            else
                cancel.Cancel();
            await ExpectContextAsync(length.WaitAsync(guard), timeout);
            await peer.RespondAsync(query, ClientResponseWire.EncodeInfo(new byte[24]), guard);

            await ExpectContextAsync(Task.Run(() => file.Length, guard).WaitAsync(guard), timeout);
            Task dispose = file.DisposeAsync().AsTask();
            await peer.RespondCloseAsync(guard);
            await dispose;
        }
    }

    private static async Task TestCanceledClientOperationsAsync(CancellationToken guard)
    {
        await using Peer peer = await Peer.CreateAsync(guard);
        SmbSession session = await peer.EstablishSessionAsync(guard);
        SmbShare share = await peer.CompleteMountAsync(session.MountAsync("fixture", guard), guard);
        using var cancellation = new CancellationTokenSource();
        SmbSession sessionView = session.WithContext(cancellation.Token);
        SmbShare view = share.WithContext(cancellation.Token);
        const string path = "remote.bin";
        Task<SmbFile> opening = view.CreateAsync(path, guard);
        await peer.RespondCreateAsync(guard);
        SmbFile file = await opening;
        cancellation.Cancel();

        await ExpectContextAsync(sessionView.MountAsync("fixture"), timeout: false);
        await ExpectContextAsync(sessionView.ListShareNamesAsync(), timeout: false);
        await ExpectContextAsync(sessionView.LogoffAsync(), timeout: false);
        await ExpectContextAsync(view.UnmountAsync(), timeout: false);

        using var stream = new MemoryStream(new byte[] { 1, 2, 3 });
        byte[] data = [42];
        (string Operation, Func<Task> Invoke)[] operations =
        [
            ("chmod", () => view.ChmodAsync(path, 0)),
            ("chtimes", () => view.SetTimesAsync(path, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch)),
            ("open", () => view.CreateAsync(path)),
            ("stat", () => view.LstatAsync(path)),
            ("mkdir", () => view.CreateDirectoryAsync(path)),
            ("mkdir", () => view.CreateDirectoryAllAsync(path)),
            ("open", () => view.OpenAsync(path)),
            ("open", () => view.OpenFileAsync(path, SmbOpenFlags.ReadOnly)),
            ("open", () => view.ReadDirectoryAsync(path)),
            ("open", () => view.ReadFileAsync(path)),
            ("readlink", () => view.ReadLinkAsync(path)),
            ("remove", () => view.RemoveAsync(path)),
            ("stat", () => view.RemoveAllAsync(path)),
            ("stat", () => view.StatAsync(path)),
            ("statfs", () => view.StatFileSystemAsync(path)),
            ("truncate", () => view.TruncateAsync(path, 1)),
            ("open", () => view.WriteFileAsync(path, data)),
            ("chmod", () => file.ChmodAsync(0)),
            ("read", () => file.ReadAsync(data).AsTask()),
            ("read", () => file.ReadAtAsync(data, 0).AsTask()),
            ("write", () => file.ReadFromAsync(stream)),
            ("readdir", () => file.ReadDirectoryAsync(-1)),
            ("readdir", () => file.ReadDirectoryNamesAsync(-1)),
            ("seek", () => file.SeekAsync(1, SeekOrigin.End)),
            ("stat", () => file.StatAsync()),
            ("statfs", () => file.StatFileSystemAsync()),
            ("sync", () => file.FlushAsync()),
            ("truncate", () => file.TruncateAsync(1)),
            ("write", () => file.WriteAsync(data).AsTask()),
            ("write", () => file.WriteAtAsync(data, 0).AsTask()),
            ("write", () => file.WriteStringAsync("a")),
            ("read", () => file.WriteToAsync(stream))
        ];
        foreach ((string operation, Func<Task> invoke) in operations)
        {
            await file.SeekAsync(0, SeekOrigin.Begin, guard);
            await ExpectContextAsync(invoke(), timeout: false, operation);
        }

        await ExpectLinkAsync(view.RenameAsync(path, "new"), "rename");
        await ExpectLinkAsync(view.CreateSymbolicLinkAsync(path, "new"), "symlink");
        await peer.ExpectNoMessageAsync();
        Task dispose = file.DisposeAsync().AsTask();
        await peer.RespondCloseAsync(guard);
        await dispose;

        static async Task ExpectLinkAsync(Task operation, string name)
        {
            try
            {
                await operation;
            }
            catch (SmbLinkException error) when (error.Operation == name && error.OldPath == path && error.NewPath == "new" &&
                error.InnerException is SmbContextException { IsTimeout: false, Message: "context canceled" })
            {
                return;
            }
            throw new InvalidOperationException($"Expected context cancellation for {name}.");
        }
    }

    private static async Task TestDeadlineDialAsync(bool during, bool timeout, CancellationToken guard)
    {
        var (socket, server) = await Peer.OpenPairAsync(guard);
        using (socket)
        await using (server)
        {
            var clock = new DeadlineClock();
            using var cancel = new CancellationTokenSource();
            DateTimeOffset at = clock.GetUtcNow() + (during || !timeout ? TimeSpan.FromSeconds(1) : TimeSpan.Zero);
            using var deadline = new SmbDeadline(at, cancel.Token, clock);
            using var initiator = new NtlmInitiator("local", "synthetic", "FIXTURE");
            var dialer = new Dialer { Initiator = initiator, Negotiator = new() { SpecifiedDialect = SmbDialect.Smb210 } };

            if (!during && !timeout)
                cancel.Cancel();
            Task<SmbSession> dial = timeout
                ? dialer.DialWithDeadlineAsync(socket, deadline)
                : dialer.DialWithDeadlineAsync(new NetworkStream(socket, ownsSocket: true), "loopback", deadline);
            if (during)
            {
                using DirectTcpFrame frame = await server.ReadMessageAsync(guard) ?? throw new EndOfStreamException();
                var header = new Header();
                header.Parse(frame.Payload.ToArray());
                if (header.Command != CmdNegotiate)
                    throw new InvalidOperationException("Expected negotiation before stopping the dial.");
                if (timeout)
                    clock.Advance(TimeSpan.FromSeconds(1));
                else
                    cancel.Cancel();
            }
            await ExpectContextAsync(dial.WaitAsync(guard), timeout);
            using DirectTcpFrame? extra = await server.ReadMessageAsync(guard);
            if (extra is not null)
                throw new InvalidOperationException("A canceled dial sent an unexpected SMB request.");

            if (!during && timeout)
            {
                using var listener = new TcpListener(IPAddress.Loopback, 0);
                listener.Start();
                await ExpectContextAsync(dialer.ConnectWithDeadlineAsync("127.0.0.1", deadline,
                    ((IPEndPoint)listener.LocalEndpoint).Port).WaitAsync(guard), timeout: true);
                if (listener.Pending())
                    throw new InvalidOperationException("An expired context opened a TCP connection.");
            }
        }
    }

    private static async Task TestDeadlineReadAsync(bool during, bool timeout, CancellationToken guard)
    {
        await using Peer peer = await Peer.CreateAsync(guard);
        SmbShare share = await peer.MountAsync(guard);
        var clock = new DeadlineClock();
        using var parent = new CancellationTokenSource();
        using var requestCancellation = new CancellationTokenSource();
        using var deadline = new SmbDeadline(clock.GetUtcNow().AddSeconds(1), parent.Token, clock);

        Task<SmbFile> opening = share.WithDeadline(deadline).DirFS("").OpenAsync("remote.bin", guard);
        await peer.RespondCreateAsync(guard);
        SmbFile file = await opening;

        if (!during)
        {
            if (timeout)
                clock.Advance(TimeSpan.FromSeconds(1));
            else
                parent.Cancel();
        }

        byte[] data = new byte[4];
        Task<int> read = file.ReadAsync(data.AsMemory(), requestCancellation.Token).AsTask();
        if (during)
        {
            Message pending = await peer.ReceiveReadAsync(0, (uint)data.Length, guard);
            if (!timeout)
                requestCancellation.Cancel();
            clock.Advance(TimeSpan.FromSeconds(1));
            if (timeout)
                requestCancellation.Cancel();
            await ExpectContextAsync(read.WaitAsync(guard), timeout, "read");
            await peer.RespondReadAsync(pending, [42], guard);
        }
        else
        {
            await ExpectContextAsync(read.WaitAsync(guard), timeout, "read");
        }

        await ExpectContextAsync(file.CloseAsync().WaitAsync(guard), timeout || during, "close");
        if (await file.SeekAsync(0, SeekOrigin.Begin, guard) != 0)
            throw new InvalidOperationException("The context affected a local seek.");

        Task dispose = file.DisposeAsync().AsTask();
        await peer.RespondCloseAsync(guard);
        await dispose.WaitAsync(guard);
        if (data.Any(static value => value != 0))
            throw new InvalidOperationException("The canceled READ changed the caller's buffer.");
    }

    private static async Task TestDeadlineViewsAsync(CancellationToken guard)
    {
        await using Peer peer = await Peer.CreateAsync(guard);
        SmbSession session = await peer.EstablishSessionAsync(guard);
        var clock = new DeadlineClock();
        using var deadline = new SmbDeadline(clock.GetUtcNow().AddSeconds(1), timeProvider: clock);
        SmbSession view = session.WithDeadline(deadline);
        SmbShare share = await peer.CompleteMountAsync(view.MountAsync("fixture", guard), guard);
        clock.Advance(TimeSpan.FromSeconds(1));

        await ExpectContextAsync(view.MountAsync("fixture", guard).WaitAsync(guard), timeout: true);
        await ExpectContextAsync(view.LogoffAsync(guard).WaitAsync(guard), timeout: true);
        await ExpectContextAsync(share.WithDeadline(deadline).UnmountAsync(guard).WaitAsync(guard), timeout: true);
        await ExpectContextAsync(share.WithDeadline(deadline).OpenAsync("remote.bin", guard).WaitAsync(guard),
            timeout: true, "open");

        Task<SmbFile> open = share.OpenAsync("remote.bin", guard);
        await peer.RespondCreateAsync(guard);
        SmbFile file = await open;
        Task close = file.CloseAsync(guard);
        await peer.RespondCloseAsync(guard);
        await close.WaitAsync(guard);

        SmbShare replacement = share.WithDeadline(deadline).WithContext(default);
        Task unmount = replacement.UnmountAsync(guard);
        Message disconnect = await peer.ReceiveAsync(CmdTreeDisconnect, guard);
        await peer.RespondAsync(disconnect, ClientRequestWire.EncodeEmpty(CmdTreeDisconnect), guard);
        await unmount.WaitAsync(guard);
    }

    private static async Task TestDeadlineShareEnumerationAsync(CancellationToken guard)
    {
        await using Peer peer = await Peer.CreateAsync(guard);
        SmbSession session = await peer.EstablishSessionAsync(guard);
        foreach (ushort pendingCommand in new[] { CmdCreate, CmdIoctl })
        {
            var clock = new DeadlineClock();
            using var deadline = new SmbDeadline(clock.GetUtcNow().AddSeconds(1), timeProvider: clock);
            Task<IReadOnlyList<string>> listing = session.WithDeadline(deadline).ListShareNamesAsync(guard);
            Message mount = await peer.ReceiveAsync(CmdTreeConnect, guard);
            await peer.RespondTreeConnectAsync(mount, guard);
            if (pendingCommand == CmdIoctl)
                await peer.RespondCreateAsync(guard, expectedPath: "srvsvc");
            Message pending = await peer.ReceiveAsync(pendingCommand, guard);
            clock.Advance(TimeSpan.FromSeconds(1));
            Message disconnect = await peer.ReceiveAsync(CmdTreeDisconnect, guard);
            if (listing.IsCompleted)
                throw new InvalidOperationException("Share enumeration returned before IPC$ was disconnected.");
            await peer.RespondErrorAsync(pending, StatusAccessDenied, guard);
            await peer.RespondAsync(disconnect, ClientResponseWire.EncodeEmpty(CmdTreeDisconnect), guard);
            await ExpectContextAsync(listing.WaitAsync(guard), timeout: true,
                pendingCommand == CmdCreate ? "open" : "listSharenames", "srvsvc");
        }
    }

    private static async Task TestDeadlineCopyAndCloseAsync(CancellationToken guard)
    {
        await using Peer peer = await Peer.CreateAsync(guard);
        SmbShare share = await peer.MountAsync(guard);
        var clock = new DeadlineClock();
        using var deadline = new SmbDeadline(clock.GetUtcNow().AddSeconds(1), timeProvider: clock);
        Task<SmbFile> open = share.WithDeadline(deadline).OpenFileAsync("remote.bin", FileMode.Open, FileAccess.Write,
            cancellationToken: guard);
        await peer.RespondCreateAsync(guard);
        SmbFile file = await open;
        using var source = new WaitingCopySource();
        Task<long> copy = file.ReadFromAsync(source, guard);
        await source.Started.Task.WaitAsync(guard);

        Task close = file.CloseAsync(guard);
        Message pending = await peer.ReceiveAsync(CmdClose, guard);
        clock.Advance(TimeSpan.FromSeconds(1));
        await ExpectContextAsync(close.WaitAsync(guard), timeout: true, "close");
        if (copy.IsCompleted)
            throw new InvalidOperationException("A share deadline interrupted the ordinary source stream.");
        source.Ready.SetResult(1);
        await ExpectContextAsync(copy.WaitAsync(guard), timeout: true, "write");

        using var perCall = new CancellationTokenSource();
        using var canceledSource = new WaitingCopySource();
        Task<SmbCopyResult> canceledCopy = file.ReadFromWithResultAsync(canceledSource, perCall.Token);
        await canceledSource.Started.Task.WaitAsync(guard);
        perCall.Cancel();
        try { await canceledCopy.WaitAsync(guard); }
        catch (OperationCanceledException error) when (error.CancellationToken == perCall.Token) { }
        if (!canceledCopy.IsCanceled)
            throw new InvalidOperationException("The per-call token must cancel the pending ordinary stream read.");

        await peer.RespondErrorAsync(pending, StatusAccessDenied, guard);
        Task dispose = file.DisposeAsync().AsTask();
        await peer.RespondCloseAsync(guard);
        await dispose.WaitAsync(guard);
    }

    private sealed class WaitingCopySource : MemoryStream
    {
        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource<int> Ready { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            buffer.Span[0] = 1;
            Started.TrySetResult();
            return new ValueTask<int>(Ready.Task.WaitAsync(cancellationToken));
        }
    }

    private static async Task ExpectContextAsync(Task operation, bool timeout, string? pathOperation = null,
        string path = "remote.bin")
    {
        string message = timeout ? "context deadline exceeded" : "context canceled";
        Exception expectedCause = timeout ? SmbContextException.DeadlineExceeded : SmbContextException.Canceled;
        try
        {
            await operation;
        }
        catch (SmbContextException error) when (pathOperation is null && error.IsTimeout == timeout && SmbFileErrors.IsTimeout(error) == timeout &&
            error.Message == message && ReferenceEquals(error.Cause, expectedCause))
        {
            return;
        }
        catch (SmbPathException error) when (error.Operation == pathOperation && error.Path == path &&
            error.IsTimeout == timeout && SmbFileErrors.IsTimeout(error) == timeout &&
            error.InnerException is SmbContextException cause && cause.IsTimeout == timeout &&
            cause.Message == message && ReferenceEquals(cause.Cause, expectedCause))
        {
            return;
        }
        throw new InvalidOperationException($"Expected {(timeout ? "a deadline" : "manual cancellation")} for {pathOperation ?? "the context"}.");
    }

    private static async Task TestDeadlineClockAsync()
    {
        using (var systemTimer = new SmbDeadline(DateTimeOffset.UtcNow.AddDays(60)))
        {
            if (systemTimer.Context.Token.IsCancellationRequested)
                throw new InvalidOperationException("A long deadline expired when using the system timer.");
        }

        var clock = new DeadlineClock();
        using (var deadline = new SmbDeadline(clock.GetUtcNow().AddDays(60), timeProvider: clock))
        {
            OperationCancellation operation = deadline.Context;
            clock.Advance(TimeSpan.FromDays(50));
            if (operation.Token.IsCancellationRequested || !clock.HasTimer || clock.ScheduleCount != 2)
                throw new InvalidOperationException("A long deadline did not rearm its first one-shot timer.");
            clock.Advance(TimeSpan.FromDays(10));
            if (!operation.Token.IsCancellationRequested || !operation.IsTimeout || clock.HasTimer)
                throw new InvalidOperationException("A long deadline missed expiry or kept its timer.");
        }

        clock = new DeadlineClock();
        using (var deadline = new SmbDeadline(clock.GetUtcNow().AddTicks(1), timeProvider: clock))
        {
            if (deadline.Context.Token.IsCancellationRequested)
                throw new InvalidOperationException("A future sub-millisecond deadline expired while being created.");
            clock.Advance(TimeSpan.FromMilliseconds(1) - TimeSpan.FromTicks(1));
            if (deadline.Context.Token.IsCancellationRequested)
                throw new InvalidOperationException("The timer delay was rounded down.");
            clock.Advance(TimeSpan.FromTicks(1));
            if (!deadline.Context.IsTimeout)
                throw new InvalidOperationException("The sub-millisecond deadline did not expire.");
        }

        clock = new DeadlineClock();
        using (var parent = new CancellationTokenSource())
        {
            var deadline = new SmbDeadline(clock.GetUtcNow().AddDays(60), parent.Token, clock);
            OperationCancellation operation = deadline.Context;
            deadline.Dispose();
            deadline.Dispose();
            parent.Cancel();
            clock.RunQueuedCallback();
            if (clock.HasTimer || operation.Token.IsCancellationRequested)
                throw new InvalidOperationException("Disposal left work scheduled or changed the cancellation signal.");
        }

        clock = new DeadlineClock();
        using (var parent = new CancellationTokenSource())
        using (var deadline = new SmbDeadline(clock.GetUtcNow().AddSeconds(1), parent.Token, clock))
        {
            parent.Cancel();
            if (clock.HasTimer || !deadline.Context.Token.IsCancellationRequested || deadline.Context.IsTimeout)
                throw new InvalidOperationException("Manual cancellation kept its timer or lost its cause.");
            clock.RunQueuedCallback();
            if (deadline.Context.IsTimeout)
                throw new InvalidOperationException("A queued timer callback changed the cancellation cause.");
        }

        for (int iteration = 0; iteration < 20; iteration++)
        {
            clock = new DeadlineClock();
            using var parent = new CancellationTokenSource();
            using var deadline = new SmbDeadline(clock.GetUtcNow().AddSeconds(1), parent.Token, clock);
            using var request = new CancellationTokenSource();
            using var scope = new CancellationScope(deadline.Context, request.Token);
            await Task.WhenAll(Task.Run(() => clock.Advance(TimeSpan.FromSeconds(1))), Task.Run(parent.Cancel),
                Task.Run(request.Cancel));
            bool timedOut = scope.Context.IsTimeout;
            if (!scope.Token.IsCancellationRequested || !deadline.Context.Token.IsCancellationRequested || clock.HasTimer)
                throw new InvalidOperationException("Competing signals failed to cancel and release the timer.");
            if (timedOut && !deadline.Context.IsTimeout)
                throw new InvalidOperationException("The operation attributed manual cancellation to its deadline.");
            clock.RunQueuedCallback();
            if (timedOut != scope.Context.IsTimeout)
                throw new InvalidOperationException("Competing signals changed the operation's cancellation cause.");
        }

        clock = new DeadlineClock();
        using (var parent = new CancellationTokenSource())
        using (var deadline = new SmbDeadline(clock.GetUtcNow().AddSeconds(1), parent.Token, clock))
        {
            await Task.WhenAll(Task.Run(() => clock.Advance(TimeSpan.FromSeconds(1))), Task.Run(parent.Cancel),
                Task.Run(deadline.Dispose));
            if (clock.HasTimer)
                throw new InvalidOperationException("Concurrent cancellation and disposal kept the deadline timer.");
        }
    }

    private sealed class DeadlineClock : TimeProvider
    {
        private long ticks;
        private DeadlineTimer? timer;

        public bool HasTimer => timer is { Disposed: false };
        public int ScheduleCount => timer?.ScheduleCount ?? 0;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => Interlocked.Read(ref ticks);
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UnixEpoch.AddTicks(GetTimestamp());

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            timer = new DeadlineTimer(this, callback, state);
            timer.Change(dueTime, period);
            return timer;
        }

        public void Advance(TimeSpan elapsed)
        {
            Interlocked.Add(ref ticks, elapsed.Ticks);
            timer?.FireWhenDue();
        }

        public void RunQueuedCallback() => timer?.Invoke();

        private sealed class DeadlineTimer(DeadlineClock clock, TimerCallback callback, object? state) : ITimer
        {
            private long due = long.MaxValue;
            public bool Disposed { get; private set; }
            public int ScheduleCount { get; private set; }

            public bool Change(TimeSpan dueTime, TimeSpan period)
            {
                if (period != Timeout.InfiniteTimeSpan)
                    throw new InvalidOperationException("Expected one-shot scheduling.");
                if (dueTime != Timeout.InfiniteTimeSpan)
                {
                    ScheduleCount++;
                    Interlocked.Exchange(ref due, clock.GetTimestamp() + dueTime.Ticks);
                }
                return !Disposed;
            }

            public void FireWhenDue()
            {
                long scheduled = Interlocked.Read(ref due);
                if (clock.GetTimestamp() >= scheduled && Interlocked.CompareExchange(ref due, long.MaxValue, scheduled) == scheduled)
                    Invoke();
            }

            public void Invoke() => callback(state);

            public void Dispose()
            {
                Disposed = true;
                Interlocked.Exchange(ref due, long.MaxValue);
            }

            public ValueTask DisposeAsync()
            {
                Dispose();
                return ValueTask.CompletedTask;
            }
        }
    }
}
