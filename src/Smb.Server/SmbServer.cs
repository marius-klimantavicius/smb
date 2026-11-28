using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using Smb.Authentication;
using Smb.Server.Vfs;
using Smb.Wire;

namespace Smb.Server;

public sealed class SmbServerOptions
{
    /// <summary>The pre-resolved listener endpoint. Defaults to the wildcard address on port 445.</summary>
    public IPEndPoint EndPoint { get; init; } = new IPEndPoint(Socket.OSSupportsIPv6 ? IPAddress.IPv6Any : IPAddress.Any, 445);

    /// <summary>
    /// A TCP listen address in host:port form, resolved on each start. A non-null value takes
    /// precedence over <see cref="EndPoint"/>. An empty string requests a wildcard, ephemeral listener.
    /// </summary>
    public string? Address { get; init; }

    public required IReadOnlyList<IShare> Shares { get; init; }
    public required AuthenticatorFactory Authentication { get; init; }
    public ushort MaximumDialect { get; init; } = WireConstants.DialectSMB302;
    public uint MaximumCredits { get; init; } = 8192;
    public bool RequireEncryption { get; init; }
    public bool RequireSigning { get; init; }

    /// <summary>Receives existing formatted startup and connection messages and replaces the default stderr output.</summary>
    public Action<string>? Log { get; init; }

    /// <summary>Replaces the default stderr output with structured events filtered by the source switch.</summary>
    public TraceSource? Logger { get; init; }

#if SMB_LIFECYCLE_PROBES
    internal ILifecycleProbe? LifecycleProbe { get; init; }
#endif
}

#if SMB_LIFECYCLE_PROBES
internal interface ILifecycleProbe
{
    void PendingRead(Socket socket, Task task);
    void PendingNotification(Socket socket, ulong asyncId, object notification);
}
#endif

/// <summary>Serves SMB shares over Direct-TCP with an authenticator for each SMB session.</summary>
public sealed class SmbServer : IAsyncDisposable
{
    private readonly Lock _sync = new Lock();
    private readonly SmbServerOptions _options;
    private readonly HashSet<Serving> _runs = [];
    private Serving? _accepting;
    private long _nextSessionId;
    private bool _disposed;

    internal IReadOnlyDictionary<string, RegisteredShare> Shares { get; }
    internal WireId ServerGuid { get; }

    /// <summary>The bound endpoint, including the allocated port, or null while starting or stopped.</summary>
    public IPEndPoint? LocalEndPoint
    {
        get { lock (_sync) return _accepting?.LocalEndPoint; }
    }

    public SmbServer(SmbServerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.Shares);
        ArgumentNullException.ThrowIfNull(options.Authentication);
        
        if (options.Address is null)
            ArgumentNullException.ThrowIfNull(options.EndPoint);

        // Copy caller registrations before invoking any share callbacks.
        var registrations = options.Shares.ToArray();
        if (registrations.Length == 0)
            throw new ArgumentException("server: at least one share is required", nameof(options));

        _options = options;

        var shares = new Dictionary<string, RegisteredShare>(registrations.Length, StringComparer.Ordinal);
        foreach (var share in registrations)
            shares[share.Name] = new RegisteredShare(share);

        if (!shares.ContainsKey("IPC$"))
        {
            var names = new (string Name, string Remark)[registrations.Length + 1];
            names[0] = ("IPC$", "Remote IPC");
            for (var i = 0; i < registrations.Length; i++)
                names[i + 1] = (registrations[i].Name, string.Empty);

            var backend = new PipeBackend();
            backend.Register("srvsvc", Srvsvc.CreateHandler(names, registrations));
            shares.Add("IPC$", new RegisteredShare(new DiskShare("IPC$", backend)));
        }

        Shares = shares;
        ServerGuid = new WireId(RandomNumberGenerator.GetBytes(16));
    }

    public Task ListenAndServeAsync(CancellationToken cancellationToken = default)
    {
        Serving serving;
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_accepting is not null)
                throw new InvalidOperationException("The server is already listening.");

            serving = new Serving(cancellationToken);
            if (_options.Address is null)
            {
                try
                {
                    serving.Bind(_options.EndPoint);
                }
                catch
                {
                    serving.Stop.Dispose();
                    throw;
                }
            }

            _accepting = serving;
            _runs.Add(serving);
        }

        return _options.Address is { } address ? ResolveAndAcceptAsync(serving, address) : AcceptAsync(serving);
    }

    /// <summary>Stops pending startup or closes the listening socket. Established clients can continue.</summary>
    public void Shutdown()
    {
        lock (_sync)
        {
            if (_accepting is not { } serving)
                return;

            _accepting = null;
            serving.ListenerStopped = true;
            if (serving.Listener is { } listener)
                listener.Stop();
            else
                _ = serving.Stop.CancelAsync();
        }
    }

    /// <summary>Stops pending startup or closes the listening socket. Established clients can continue.</summary>
    public ValueTask ShutdownAsync()
    {
        Shutdown();
        return ValueTask.CompletedTask;
    }

    /// <summary>Stops accepting connections, cancels active clients, and waits for their cleanup.</summary>
    public async ValueTask DisposeAsync()
    {
        Task[] drains;
        lock (_sync)
        {
            _disposed = true;
            drains = new Task[_runs.Count];

            var index = 0;
            foreach (var serving in _runs)
            {
                drains[index++] = serving.Drained.Task;
                _ = serving.Stop.CancelAsync();
            }
        }

        await Task.WhenAll(drains).ConfigureAwait(false);
    }

    // Session IDs are part of the opaque FileId and must not collide across connections.
    internal ulong AllocateSessionId() => (ulong)Interlocked.Increment(ref _nextSessionId);

    internal void Trace(TraceEventType level, int id, string message, string? address = null, Exception? error = null)
    {
        if (_options.Logger is { } logger && logger.Switch.ShouldTrace(level))
            logger.TraceData(level, id, new SmbServerLogEvent(message, address, error));
    }

    private async Task ResolveAndAcceptAsync(Serving serving, string address)
    {
        try
        {
            var endpoint = await TcpListenAddress.ResolveAsync(address, serving.Stop.Token).ConfigureAwait(false);
            lock (_sync)
            {
                serving.Stop.Token.ThrowIfCancellationRequested();
                serving.Bind(endpoint);
            }
        }
        catch (OperationCanceledException) when (serving.Stop.IsCancellationRequested)
        {
            return;
        }
        finally
        {
            if (serving.Listener is null)
                Complete(serving);
        }

        await AcceptAsync(serving).ConfigureAwait(false);
    }

    private async Task AcceptAsync(Serving serving)
    {
        const string listeningMessage = "smb server listening";

        var listener = serving.Listener!;
        var clients = new HashSet<Task>();

        try
        {
            var address = serving.LocalEndPoint!.ToString();
            _options.Log?.Invoke($"SMB server listening on {address}");
            if (_options.Logger is not null)
                Trace(TraceEventType.Information, 1, listeningMessage, address: address);
            else if (_options.Log is null)
                await Console.Error.WriteLineAsync(FormattableString.Invariant($"{DateTime.Now:yyyy/MM/dd HH:mm:ss} INFO {listeningMessage} addr={address}"));

            while (!serving.Stop.IsCancellationRequested)
            {
                var socket = await listener.AcceptSocketAsync(serving.Stop.Token).ConfigureAwait(false);
                socket.NoDelay = true;
                clients.RemoveWhere(task => task.IsCompletedSuccessfully);
                clients.Add(Task.Run(() => ServeAsync(socket, serving.Stop.Token), CancellationToken.None));
            }
        }
        catch (Exception error) when (serving.Stop.IsCancellationRequested && error is OperationCanceledException or SocketException or InvalidOperationException or ObjectDisposedException)
        {
        }
        catch (Exception error) when (serving.ListenerStopped && error is SocketException or InvalidOperationException or ObjectDisposedException)
        {
            throw new IOException("server: accept: the listener is closed", error);
        }
        finally
        {
            lock (_sync)
            {
                listener.Stop();
                if (ReferenceEquals(_accepting, serving))
                    _accepting = null;
            }

            if (serving.ListenerStopped && !serving.Stop.IsCancellationRequested)
                _ = DrainAsync(serving, clients, cancel: false);
            else
                await DrainAsync(serving, clients, cancel: true).ConfigureAwait(false);
        }
    }

    private async Task DrainAsync(Serving serving, HashSet<Task> clients, bool cancel)
    {
        try
        {
            if (cancel)
                await serving.Stop.CancelAsync().ConfigureAwait(false);

            await Task.WhenAll(clients).ConfigureAwait(false);
        }
        finally
        {
            Complete(serving);
        }
    }

    private void Complete(Serving serving)
    {
        lock (_sync)
        {
            if (ReferenceEquals(_accepting, serving))
                _accepting = null;

            _runs.Remove(serving);
            serving.Stop.Dispose();
            serving.Drained.TrySetResult();
        }
    }

    private async Task ServeAsync(Socket socket, CancellationToken cancellationToken)
    {
        using (socket)
        {
            try
            {
                await new ServerConnection(this, _options, socket).RunAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
            }
            catch (Exception error)
            {
                _options.Log?.Invoke($"SMB connection closed ({error.GetType().Name})");
            }
        }
    }

    internal sealed class RegisteredShare
    {
        private readonly IShare _share;

        public IBackend Backend => _share.Backend;
        public ByteRangeLocks ByteRanges { get; } = new ByteRangeLocks();

        public RegisteredShare(IShare share)
        {
            _share = share;
        }
    }

    private sealed class Serving
    {
        private readonly bool _cancelAfterBind;
        public volatile bool ListenerStopped;

        public TcpListener? Listener { get; private set; }
        public IPEndPoint? LocalEndPoint { get; private set; }
        public CancellationTokenSource Stop { get; }
        public TaskCompletionSource Drained { get; } = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        public Serving(CancellationToken cancellationToken)
        {
            // An already-canceled start still resolves and binds. Shutdown and disposal can stop pending resolution.
            _cancelAfterBind = cancellationToken.IsCancellationRequested;
            Stop = _cancelAfterBind ? new CancellationTokenSource() : CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        }

        public void Bind(IPEndPoint endpoint)
        {
            var listener = new TcpListener(endpoint);
            try
            {
                if (endpoint.Address.Equals(IPAddress.IPv6Any))
                    listener.Server.DualMode = true;

                listener.Start();
                LocalEndPoint = (IPEndPoint)listener.LocalEndpoint;
                Listener = listener;
            }
            catch
            {
                listener.Stop();
                throw;
            }

            if (_cancelAfterBind)
                Stop.Cancel();
        }
    }
}
