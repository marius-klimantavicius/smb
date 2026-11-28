using Smb.Cryptography;
using static Smb.Client.ClientDfsWire;
using static Smb.Wire.WireConstants;

namespace Smb.Client;

public sealed partial class SmbSession : IAsyncDisposable
{
    private readonly ClientConnection _connection;
    private readonly string _serverName;
    private readonly OperationCancellation _context;
    private readonly SmbDfsSession? _dfs;

    public SmbDialect Dialect => _connection.Parameters.Dialect;
    public bool RequiresSigning => _connection.Parameters.RequireSigning;
    public bool IsGuest => _connection.IsGuest;
    public bool IsEncrypted => _connection.EncryptData;
    public SmbCipherAlgorithm? Cipher => _connection.Parameters.Cipher;

    internal SmbSession(ClientConnection connection, string serverName, OperationCancellation context,
        SmbDfsSession? dfs = null)
    {
        _connection = connection;
        _serverName = serverName;
        _context = context;
        _dfs = dfs;
    }

    /// <summary>Returns a view that supplies the given cancellation token to operations on this session.</summary>
    public SmbSession WithContext(CancellationToken token) => new SmbSession(_connection, _serverName, token, _dfs);

    /// <summary>Returns a view that uses the given deadline context for session operations.</summary>
    public SmbSession WithDeadline(SmbDeadline deadline)
    {
        ArgumentNullException.ThrowIfNull(deadline);
        return new SmbSession(_connection, _serverName, deadline.Context, _dfs);
    }

    public async Task LogoffAsync(CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(_context, cancellationToken);
        var response = await _connection.ExchangeAsync(CmdLogoff, ClientRequestWire.EncodeEmpty(CmdLogoff), scope.Context)
            .ConfigureAwait(false);
        response.Accept(CmdLogoff);
        try
        {
            await DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception error) when (error is IOException or System.Net.Sockets.SocketException or ObjectDisposedException)
        {
            // The reference returns the peer's successful LOGOFF result even if closing the transport fails.
        }
    }

    /// <summary>Connects to a share by name or by UNC path.</summary>
    public async Task<SmbShare> MountAsync(string shareName, CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(_context, cancellationToken);
        return await MountCoreAsync(shareName, scope.Context).ConfigureAwait(false);
    }

    /// <summary>Closes the connection and all its trees and handles.</summary>
    public ValueTask DisposeAsync() => _dfs?.DisposeAsync() ?? _connection.DisposeAsync();

    internal static async Task<SmbTree> ConnectTreeAsync(ClientConnection connection, string path, string host,
        OperationCancellation cancellation, string? dfsPath = null)
    {
        var packet = ClientRequestWire.EncodeTreeConnect(0, path);
        var response = await connection.ExchangeAsync(CmdTreeConnect, packet, cancellation).ConfigureAwait(false);
        var tree = ClientResponseWire.DecodeTreeConnect(response.Accept(CmdTreeConnect).Span);
        return new SmbTree(connection, path, response.Header.TreeId, tree.ShareFlags, tree.Capabilities, host, dfsPath);
    }

    internal Task<DfsReferral> QueryRootAsync(string treePath, CancellationToken token) =>
        _dfs!.GetRootReferralAsync(treePath[1..], token);

    internal async Task<SmbShare> MountReferredRootAsync(string treePath, CancellationToken token)
    {
        var referral = await QueryRootAsync(treePath, token).ConfigureAwait(false);
        return await MountDfsRootAsync(referral, treePath, treePath[1..], token).ConfigureAwait(false);
    }

    private async Task<SmbShare> MountCoreAsync(string shareName, OperationCancellation cancellation)
    {
        var path = SmbPath.Normalize(shareName);
        if (!path.Contains('\\'))
            path = $@"\\{_serverName}\{path}";
        SmbPath.ValidateMount(path);

        var host = _dfs?.Host ?? _serverName;
        var dfsPath = path.StartsWith($@"\\{_serverName}\", StringComparison.OrdinalIgnoreCase)
            ? $@"\\{host}\{SmbPath.Base(path)}"
            : path;
        var isIpc = string.Equals(SmbPath.Base(path), "IPC$", StringComparison.OrdinalIgnoreCase);
        var canQueryRoot = _dfs is not null && !isIpc && (_connection.Parameters.Capabilities & CapDFS) != 0;
        var queriedRoot = false;
        if (canQueryRoot && !dfsPath.StartsWith($@"\\{host}\", StringComparison.OrdinalIgnoreCase))
        {
            queriedRoot = true;
            DfsReferral? referral = null;
            try
            {
                referral = await _dfs!.GetRootReferralAsync(dfsPath[1..], cancellation).ConfigureAwait(false);
            }
            catch (Exception error) when (SmbDfsSession.IsMissingReferral(error)) { }
            if (referral is not null)
                return await MountDfsRootAsync(referral, path, dfsPath[1..], cancellation).ConfigureAwait(false);
        }

        try
        {
            var tree = await ConnectTreeAsync(_connection, path, host, cancellation, dfsPath).ConfigureAwait(false);
            var dfsMount = _dfs is not null && tree.IsDfs && !isIpc
                ? new SmbDfsMount(_dfs, tree, path, dfsPath[1..], "")
                : null;
            return new SmbShare(tree, default, dfsMount);
        }
        catch (Exception error) when (canQueryRoot && !queriedRoot && SmbDfsSession.CanQueryRoot(error))
        {
            DfsReferral? referral = null;
            try
            {
                referral = await _dfs!.GetRootReferralAsync(dfsPath[1..], cancellation).ConfigureAwait(false);
            }
            catch (Exception referralError) when (error is not SmbResponseException { Status: PathNotCovered } &&
                SmbDfsSession.IsMissingReferral(referralError)) { }
            if (referral is null)
                throw;
            return await MountDfsRootAsync(referral, path, dfsPath[1..], cancellation).ConfigureAwait(false);
        }
    }

    private async Task<SmbShare> MountDfsRootAsync(DfsReferral referral, string path, string dfsPath,
        OperationCancellation cancellation)
    {
        var (tree, relativePath) = await _dfs!.MountRootAsync(referral, dfsPath, cancellation).ConfigureAwait(false);
        return new SmbShare(tree, default, new SmbDfsMount(_dfs, tree, path, dfsPath, relativePath));
    }
}

internal sealed class SmbTree
{
    internal volatile State DisconnectState;

    internal ClientConnection Connection { get; }
    internal string Path { get; }
    internal uint Id { get; }
    internal uint Flags { get; }
    internal string Host { get; }
    internal string DfsPath { get; }
    internal bool IsDfs { get; }
    internal SemaphoreSlim DisconnectGate { get; }

    public SmbTree(ClientConnection connection, string path, uint id, uint flags, uint capabilities, string host,
        string? dfsPath)
    {
        Connection = connection;
        Path = path;
        Id = id;
        Flags = flags;
        Host = host;
        DfsPath = (dfsPath ?? path)[1..];
        IsDfs = (capabilities & (uint)ClientWireConstants.SMB2_SHARE_CAP_DFS) != 0 ||
            (flags & (uint)(ClientWireConstants.SMB2_SHAREFLAG_DFS | ClientWireConstants.SMB2_SHAREFLAG_DFS_ROOT)) != 0;
        DisconnectGate = new SemaphoreSlim(1);
    }

    internal enum State { Mounted, Unmounted, Disposed }
}
