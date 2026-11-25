using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using Smb.Authentication;
using Smb.Server.Vfs;
using Smb.Wire;

namespace Smb.Server;

public sealed class SmbServerOptions
{
    public IPEndPoint EndPoint { get; init; } = new(Socket.OSSupportsIPv6 ? IPAddress.IPv6Any : IPAddress.Any, 445);
    public required IReadOnlyList<IShare> Shares { get; init; }
    public required AuthenticatorFactory Authentication { get; init; }
    public ushort MaximumDialect { get; init; } = WireConstants.DialectSMB302;
    public uint MaximumCredits { get; init; } = 8192;
    public bool RequireEncryption { get; init; }
    public bool RequireSigning { get; init; }
    public Action<string>? Log { get; init; }
}

/// <summary>Serves SMB shares over Direct-TCP with an authenticator for each SMB session.</summary>
public sealed class SmbServer : IAsyncDisposable
{
    private readonly object sync = new();
    private readonly SmbServerOptions options;
    private readonly HashSet<Serving> runs = [];
    private Serving? accepting;
    private bool disposed;

    public SmbServer(SmbServerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.Shares);
        ArgumentNullException.ThrowIfNull(options.Authentication);
        ArgumentNullException.ThrowIfNull(options.EndPoint);
        if (options.Shares.Count == 0)
            throw new ArgumentException("server: at least one share is required", nameof(options));
        this.options = options;
        var shares = new Dictionary<string, IShare>(StringComparer.Ordinal);
        foreach (var share in options.Shares)
            shares[share.Name] = share;
        if (!shares.ContainsKey("IPC$"))
        {
            var names = new List<(string Name, string Remark)> { ("IPC$", "Remote IPC") };
            names.AddRange(options.Shares.Select(share => (share.Name, string.Empty)));
            var backend = new PipeBackend();
            backend.Register("srvsvc", Srvsvc.CreateHandler(names));
            shares.Add("IPC$", new DiskShare("IPC$", backend));
        }

        Shares = shares;
        ServerGuid = new WireId(RandomNumberGenerator.GetBytes(16));
    }

    internal IReadOnlyDictionary<string, IShare> Shares { get; }
    internal WireId ServerGuid { get; }

    /// <summary>The bound endpoint, including the allocated port when configured with port zero.</summary>
    public IPEndPoint? LocalEndPoint
    {
        get { lock (sync) return accepting?.LocalEndPoint; }
    }

    public Task ListenAndServeAsync(CancellationToken cancellationToken = default)
    {
        lock (sync)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (accepting is not null)
                throw new InvalidOperationException("The server is already listening.");

            var endpoint = options.EndPoint;
            var listener = new TcpListener(endpoint);
            if (endpoint.Address.Equals(IPAddress.IPv6Any))
                listener.Server.DualMode = true;
            listener.Start();
            var serving = new Serving(listener, cancellationToken);
            accepting = serving;
            runs.Add(serving);
            return AcceptAsync(serving);
        }
    }

    /// <summary>Closes the listening socket and lets established clients continue.</summary>
    public void Shutdown()
    {
        lock (sync)
        {
            if (accepting is not { } serving)
                return;

            accepting = null;
            serving.ListenerStopped = true;
            serving.Listener.Stop();
        }
    }

    /// <summary>Closes the listening socket and lets established clients continue.</summary>
    public ValueTask ShutdownAsync()
    {
        Shutdown();
        return ValueTask.CompletedTask;
    }

    /// <summary>Stops accepting connections, cancels active clients, and waits for their cleanup.</summary>
    public async ValueTask DisposeAsync()
    {
        Task[] drains;
        lock (sync)
        {
            disposed = true;
            drains = new Task[runs.Count];
            int index = 0;
            foreach (var serving in runs)
            {
                drains[index++] = serving.Drained.Task;
                _ = serving.Stop.CancelAsync();
            }
        }
        await Task.WhenAll(drains).ConfigureAwait(false);
    }

    private async Task AcceptAsync(Serving serving)
    {
        var clients = new HashSet<Task>();
        try
        {
            options.Log?.Invoke($"SMB server listening on {serving.LocalEndPoint}");
            while (!serving.Stop.IsCancellationRequested)
            {
                var socket = await serving.Listener.AcceptSocketAsync(serving.Stop.Token).ConfigureAwait(false);
                socket.NoDelay = true;
                clients.RemoveWhere(task => task.IsCompletedSuccessfully);
                clients.Add(Task.Run(() => ServeAsync(socket, serving.Stop.Token), CancellationToken.None));
            }
        }
        catch (Exception error) when (serving.Stop.IsCancellationRequested &&
            error is OperationCanceledException or SocketException or InvalidOperationException or ObjectDisposedException)
        {
        }
        catch (Exception error) when (serving.ListenerStopped &&
            error is SocketException or InvalidOperationException or ObjectDisposedException)
        {
            throw new IOException("server: accept: the listener is closed", error);
        }
        finally
        {
            lock (sync)
            {
                serving.Listener.Stop();
                if (ReferenceEquals(accepting, serving))
                    accepting = null;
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
            lock (sync)
            {
                runs.Remove(serving);
                serving.Stop.Dispose();
                serving.Drained.TrySetResult();
            }
        }
    }

    private async Task ServeAsync(Socket socket, CancellationToken cancellationToken)
    {
        using (socket)
        {
            try
            {
                await new ServerConnection(this, options, socket).RunAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
            }
            catch (Exception error)
            {
                options.Log?.Invoke($"SMB connection closed ({error.GetType().Name})");
            }
        }
    }

    private sealed class Serving(TcpListener listener, CancellationToken cancellationToken)
    {
        public TcpListener Listener { get; } = listener;
        public IPEndPoint LocalEndPoint { get; } = (IPEndPoint)listener.LocalEndpoint;
        public CancellationTokenSource Stop { get; } = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        public TaskCompletionSource Drained { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public volatile bool ListenerStopped;
    }
}
