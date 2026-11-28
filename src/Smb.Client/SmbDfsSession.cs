using static Smb.Client.ClientDfsWire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

namespace Smb.Client;

internal sealed class SmbDfsSession : IAsyncDisposable
{
    private readonly ClientConnection _origin;
    private readonly IDisposable? _credentials;
    private readonly Func<string, OperationCancellation, Task<ClientConnection>> _connect;
    private readonly Dictionary<string, ClientConnection> _servers = new Dictionary<string, ClientConnection>(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<ClientConnection, SmbTree> _ipcTrees = new Dictionary<ClientConnection, SmbTree>();
    private readonly SemaphoreSlim _gate = new SemaphoreSlim(1);
    private readonly CancellationTokenSource _lifetime = new CancellationTokenSource();
    private readonly object _disposeGate = new object();
    private Task? _disposeTask;

    internal string Host { get; }

    internal SmbDfsSession(ClientConnection origin, string host, IDisposable? credentials,
        Func<string, OperationCancellation, Task<ClientConnection>> connect)
    {
        _origin = origin;
        Host = host;
        _credentials = credentials;
        _connect = connect;
        _servers.Add(host, origin);
    }

    public ValueTask DisposeAsync()
    {
        lock (_disposeGate)
            return new ValueTask(_disposeTask ??= DisposeCoreAsync());
    }

    internal static bool CanQueryRoot(Exception error) => error is
        SmbResponseException { Status: PathNotCovered or StatusBadNetworkName or NoSuchFile } or
        FileNotFoundException { InnerException: SmbResponseException { Status: StatusObjectPathNotFound } };

    internal static bool IsMissingReferral(Exception error) => error is
        SmbResponseException { Status: NotFound or StatusBadNetworkName or StatusNotSupported or NoSuchFile } or
        FileNotFoundException { InnerException: SmbResponseException { Status: StatusObjectNameNotFound } };

    internal static bool IsUnavailable(SmbResponseException error) =>
        error.Status is StatusBadNetworkName or StatusNetworkNameDeleted or DfsUnavailable
            or 0xC00000BE // STATUS_BAD_NETWORK_PATH
            or 0xC00000C4 // STATUS_UNEXPECTED_NETWORK_ERROR
            or 0xC000020C // STATUS_CONNECTION_DISCONNECTED
            or 0xC000023C // STATUS_NETWORK_UNREACHABLE
            or 0xC000023D; // STATUS_HOST_UNREACHABLE

    internal Task<DfsReferral> GetRootReferralAsync(string path, OperationCancellation cancellation) =>
        GetReferralAsync(_origin, Host, path, cancellation);

    internal async Task<(SmbTree Tree, string RelativePath)> MountRootAsync(DfsReferral referral, string path,
        OperationCancellation cancellation)
    {
        Exception? failure = null;
        foreach (var target in referral.Targets)
        {
            try
            {
                var connection = await GetServerAsync(target.Host, cancellation).ConfigureAwait(false);
                var tree = await SmbSession.ConnectTreeAsync(connection, target.TreePath, target.Host,
                    cancellation).ConfigureAwait(false);
                return (tree, SmbPath.CombineRoot(target.RelativePath, path[referral.Prefix.Length..].TrimStart('\\')));
            }
            catch (Exception error) when (error is SmbTransportException || CanQueryRoot(error) ||
                error is SmbResponseException response && IsUnavailable(response))
            {
                failure = error;
            }
        }
        throw failure ?? new SmbInternalException("The DFS referral contained no targets.");
    }

    internal async Task<ClientConnection> GetServerAsync(string host, OperationCancellation cancellation)
    {
        using var scope = new CancellationScope(cancellation, _lifetime.Token);
        await WaitForGateAsync(scope.Context).ConfigureAwait(false);
        try
        {
            if (_servers.TryGetValue(host, out var connection) && (!connection.IsClosed || connection == _origin))
                return connection;

            if (connection is not null)
            {
                _servers.Remove(host);
                _ipcTrees.Remove(connection);
                await connection.DisposeAsync().ConfigureAwait(false);
            }

            connection = await _connect(host, scope.Context).ConfigureAwait(false);
            _servers.Add(host, connection);
            return connection;
        }
        finally
        {
            _gate.Release();
        }
    }

    internal async Task<DfsReferral> GetReferralAsync(ClientConnection connection, string host, string path,
        OperationCancellation cancellation)
    {
        using var scope = new CancellationScope(cancellation, _lifetime.Token);
        var tree = await GetIpcTreeAsync(connection, host, scope.Context).ConfigureAwait(false);
        var ipc = new SmbShare(tree, default);
        var maximum = ipc.MaximumPayload(ipc.Parameters.MaxTransactSize);
        var outputSize = Math.Min(4096, maximum);
        while (true)
        {
            var packet = EncodeRequest(path, outputSize);
            try
            {
                return await ipc.ExchangeFileAsync(CmdIoctl, packet, scope.Context, response =>
                {
                    var ioctl = ClientResponseWire.DecodeIoctl(response.Accept(CmdIoctl));
                    if (ioctl.ControlCode != FSCTLDfsGetReferrals)
                        throw Broken("DFS referral IOCTL response");
                    return DecodeResponse(ioctl.Output.Span, path);
                }, payloadSize: Math.Max(outputSize, checked((int)U32(packet.Body()[28..]))))
                    .ConfigureAwait(false);
            }
            catch (SmbResponseException error) when (error.Status == BufferOverflow &&
                outputSize < maximum && U32(packet.Body()[44..]) == outputSize)
            {
                outputSize = Math.Min(outputSize * 2, maximum);
            }
        }
    }

    private async Task<SmbTree> GetIpcTreeAsync(ClientConnection connection, string host,
        OperationCancellation cancellation)
    {
        await WaitForGateAsync(cancellation).ConfigureAwait(false);
        try
        {
            if (_ipcTrees.TryGetValue(connection, out var tree))
                return tree;
            var path = $@"\\{host}\IPC$";
            tree = await SmbSession.ConnectTreeAsync(connection, path, host, cancellation).ConfigureAwait(false);
            _ipcTrees.Add(connection, tree);
            return tree;
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task WaitForGateAsync(OperationCancellation cancellation)
    {
        try
        {
            await _gate.WaitAsync(cancellation.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException error)
        {
            throw cancellation.CreateException(error);
        }
    }

    private async Task DisposeCoreAsync()
    {
        _lifetime.Cancel();
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            _credentials?.Dispose();
            await Task.WhenAll(_servers.Values.Select(connection => connection.DisposeAsync().AsTask())).ConfigureAwait(false);
        }
        finally
        {
            _servers.Clear();
            _ipcTrees.Clear();
            _gate.Release();
        }
    }
}
