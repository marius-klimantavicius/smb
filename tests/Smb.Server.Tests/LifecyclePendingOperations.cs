using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

internal static partial class LifecycleMeasurements
{
    private static async Task<Snapshot> WaitForCollectionAsync(PendingBatch batch, string stage,
        CancellationToken cancellationToken)
    {
        // A task completing on another thread can still be on that thread's stack at the first collection.
        var start = Stopwatch.GetTimestamp();
        while (true)
        {
            var snapshot = Capture();
            var retained = batch.Remaining().ToArray();
            if (retained.Length == 0)
                return snapshot;
            if (Stopwatch.GetElapsedTime(start) >= TimeSpan.FromSeconds(2))
                throw new InvalidOperationException($"Pending operations remained reachable {stage}: " +
                    $"{string.Join(", ", retained.Select(item => item.Name))}.");
            await Task.Delay(25, cancellationToken);
        }
    }

    private sealed class PendingOperations
#if SMB_LIFECYCLE_PROBES
        : Smb.Server.ILifecycleProbe
#endif
    {
        private readonly object _sync = new object();
        private readonly Dictionary<int, ObservedOperation> _reads = [];
        private readonly Dictionary<(int Port, ulong AsyncId), ObservedOperation> _notifications = [];
        private TaskCompletionSource _readStarted = NewSignal();

        public static PendingOperations? Create()
        {
#if SMB_LIFECYCLE_PROBES
            return new PendingOperations();
#else
            return null;
#endif
        }

        public void PendingRead(Socket socket, Task task)
        {
            var port = ((IPEndPoint)socket.RemoteEndPoint!).Port;
            lock (_sync)
            {
                _reads[port] = new ObservedOperation($"read task {task.Id} on client port {port}", new WeakReference(task));
                _readStarted.TrySetResult();
            }
        }

        public void PendingNotification(Socket socket, ulong asyncId, object notification)
        {
            var port = ((IPEndPoint)socket.RemoteEndPoint!).Port;
            lock (_sync)
            {
                _notifications.Add((port, asyncId),
                    new ObservedOperation($"notification {asyncId} on client port {port}", new WeakReference(notification)));
            }
        }

        public async Task<PendingBatch> GetPendingAsync(LifecycleClient[] clients, CancellationToken cancellationToken)
        {
            // Each client's last complete request has been acknowledged. The next incomplete read is
            // for the fragmented WRITE or for the next frame on a connection that is now idle.
            while (true)
            {
                Task wait;
                lock (_sync)
                {
                    if (TryCapture(clients) is { } batch)
                        return batch;
                    if (_readStarted.Task.IsCompleted)
                        _readStarted = NewSignal();
                    wait = _readStarted.Task;
                }
                await wait.WaitAsync(cancellationToken);
            }
        }

        private PendingBatch? TryCapture(LifecycleClient[] clients)
        {
            var pendingReads = new List<ObservedOperation>(clients.Length);
            var pendingNotifications = new List<ObservedOperation>();
            foreach (var client in clients)
            {
                if (!_reads.TryGetValue(client.Port, out var read) || read.Reference.Target is not Task { IsCompleted: false })
                    return null;
                pendingReads.Add(read);
                if (client.NotificationId != 0)
                    pendingNotifications.Add(_notifications[(client.Port, client.NotificationId)]);
            }
            if (pendingNotifications.Count != NotifyClients)
                throw new InvalidOperationException($"Expected {NotifyClients} pending notifications, found {pendingNotifications.Count}.");
            return new PendingBatch(pendingReads.ToArray(), pendingNotifications.ToArray());
        }

        private static TaskCompletionSource NewSignal() => new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private sealed record ObservedOperation
    {
        public string Name { get; init; }
        public WeakReference Reference { get; init; }

        public ObservedOperation(string Name, WeakReference Reference)
        {
            this.Name = Name;
            this.Reference = Reference;
        }

        public void Deconstruct(out string Name, out WeakReference Reference)
        {
            Name = this.Name;
            Reference = this.Reference;
        }
    }

    private sealed record PendingBatch
    {
        public ObservedOperation[] Reads { get; init; }
        public ObservedOperation[] Notifications { get; init; }

        public string Counts => $"{Reads.Length}/{Notifications.Length}";
        public string LiveCounts => $"{Reads.Count(IsLive)}/{Notifications.Count(IsLive)}";

        public PendingBatch(ObservedOperation[] Reads, ObservedOperation[] Notifications)
        {
            this.Reads = Reads;
            this.Notifications = Notifications;
        }

        public void Deconstruct(out ObservedOperation[] Reads, out ObservedOperation[] Notifications)
        {
            Reads = this.Reads;
            Notifications = this.Notifications;
        }

        public PendingBatch Except(PendingBatch current) => new PendingBatch(Reads.Except(current.Reads).ToArray(), Notifications.Except(current.Notifications).ToArray());

        public void RequireLive()
        {
            var missing = Reads.Concat(Notifications).Where(operation => !IsLive(operation)).ToArray();
            if (missing.Length != 0)
                throw new InvalidOperationException($"Pending operations disappeared: {string.Join(", ", missing.Select(item => item.Name))}.");
        }

        public IEnumerable<ObservedOperation> Remaining() => Reads.Concat(Notifications).Where(IsLive);

        private static bool IsLive(ObservedOperation operation) => operation.Reference.IsAlive;
    }

    private sealed record OperationEvidence
    {
        public PendingBatch Loaded { get; init; }
        public PendingBatch Completed { get; init; }
        public PendingBatch BeforeTeardown { get; init; }
        public Snapshot FirstTeardown { get; init; }
        public int OpenHandles { get; init; }

        public OperationEvidence(
            PendingBatch Loaded,
            PendingBatch Completed,
            PendingBatch BeforeTeardown,
            Snapshot FirstTeardown,
            int OpenHandles)
        {
            this.Loaded = Loaded;
            this.Completed = Completed;
            this.BeforeTeardown = BeforeTeardown;
            this.FirstTeardown = FirstTeardown;
            this.OpenHandles = OpenHandles;
        }

        public void Deconstruct(
            out PendingBatch Loaded,
            out PendingBatch Completed,
            out PendingBatch BeforeTeardown,
            out Snapshot FirstTeardown,
            out int OpenHandles)
        {
            Loaded = this.Loaded;
            Completed = this.Completed;
            BeforeTeardown = this.BeforeTeardown;
            FirstTeardown = this.FirstTeardown;
            OpenHandles = this.OpenHandles;
        }
    }
}
