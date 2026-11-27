using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

internal static partial class LifecycleMeasurements
{
    private sealed class PendingOperations
#if SMB_LIFECYCLE_PROBES
        : Smb.Server.ILifecycleProbe
#endif
    {
        private readonly object sync = new object();
        private readonly Dictionary<int, ObservedOperation> reads = [];
        private readonly Dictionary<(int Port, ulong AsyncId), ObservedOperation> notifications = [];
        private TaskCompletionSource readStarted = NewSignal();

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
            lock (sync)
            {
                reads[port] = new ObservedOperation($"read task {task.Id} on client port {port}", new WeakReference(task));
                readStarted.TrySetResult();
            }
        }

        public void PendingNotification(Socket socket, ulong asyncId, object notification)
        {
            var port = ((IPEndPoint)socket.RemoteEndPoint!).Port;
            lock (sync)
            {
                notifications.Add((port, asyncId),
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
                lock (sync)
                {
                    if (TryCapture(clients) is { } batch)
                        return batch;
                    if (readStarted.Task.IsCompleted)
                        readStarted = NewSignal();
                    wait = readStarted.Task;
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
                if (!reads.TryGetValue(client.Port, out var read) || read.Reference.Target is not Task { IsCompleted: false })
                    return null;
                pendingReads.Add(read);
                if (client.NotificationId != 0)
                    pendingNotifications.Add(notifications[(client.Port, client.NotificationId)]);
            }
            if (pendingNotifications.Count != NotifyClients)
                throw new InvalidOperationException($"Expected {NotifyClients} pending notifications, found {pendingNotifications.Count}.");
            return new PendingBatch(pendingReads.ToArray(), pendingNotifications.ToArray());
        }

        private static TaskCompletionSource NewSignal() => new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private sealed record ObservedOperation(string Name, WeakReference Reference);

    private sealed record PendingBatch(ObservedOperation[] Reads, ObservedOperation[] Notifications)
    {
        public string Counts => $"{Reads.Length}/{Notifications.Length}";
        public string LiveCounts => $"{Reads.Count(IsLive)}/{Notifications.Count(IsLive)}";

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

    private sealed record OperationEvidence(PendingBatch Loaded, PendingBatch Completed, PendingBatch BeforeTeardown,
        Snapshot FirstTeardown, int OpenHandles);
}
