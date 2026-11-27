using Smb.Cryptography;
using static Smb.Wire.WireConstants;

namespace Smb.Client;

public sealed partial class SmbSession : IAsyncDisposable
{
    private readonly ClientConnection _connection;
    private readonly string _serverName;
    private readonly OperationCancellation _context;

    public SmbDialect Dialect => _connection.Parameters.Dialect;
    public bool RequiresSigning => _connection.Parameters.RequireSigning;
    public bool IsGuest => _connection.IsGuest;
    public bool IsEncrypted => _connection.EncryptData;
    public SmbCipherAlgorithm? Cipher => _connection.Parameters.Cipher;

    internal SmbSession(ClientConnection connection, string serverName, OperationCancellation context)
    {
        _connection = connection;
        _serverName = serverName;
        _context = context;
    }

    /// <summary>Returns a view that supplies the given cancellation token to operations on this session.</summary>
    public SmbSession WithContext(CancellationToken token) => new SmbSession(_connection, _serverName, token);

    /// <summary>Returns a view that uses the given deadline context for session operations.</summary>
    public SmbSession WithDeadline(SmbDeadline deadline)
    {
        ArgumentNullException.ThrowIfNull(deadline);
        return new SmbSession(_connection, _serverName, deadline.Context);
    }

    public async Task LogoffAsync(CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(_context, cancellationToken);
        var response = await _connection.ExchangeAsync(CmdLogoff, ClientRequestWire.EncodeEmpty(CmdLogoff), scope.Context)
            .ConfigureAwait(false);
        response.Accept(CmdLogoff);
        try
        {
            await _connection.DisposeAsync().ConfigureAwait(false);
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
    public ValueTask DisposeAsync() => _connection.DisposeAsync();

    private async Task<SmbShare> MountCoreAsync(string shareName, OperationCancellation cancellation)
    {
        var path = SmbPath.Normalize(shareName);
        if (!path.Contains('\\'))
            path = $@"\\{_serverName}\{path}";
        SmbPath.ValidateMount(path);

        var packet = ClientRequestWire.EncodeTreeConnect(0, path);
        var response = await _connection.ExchangeAsync(CmdTreeConnect, packet, cancellation)
            .ConfigureAwait(false);
        var treeResponse = ClientResponseWire.DecodeTreeConnect(response.Accept(CmdTreeConnect).Span);
        var tree = new SmbTree(_connection, path, response.Header.TreeId, treeResponse.ShareFlags);
        return new SmbShare(tree, default);
    }
}

internal sealed class SmbTree
{
    internal volatile State DisconnectState;

    internal ClientConnection Connection { get; }
    internal string Path { get; }
    internal uint Id { get; }
    internal uint Flags { get; }
    internal SemaphoreSlim DisconnectGate { get; }

    public SmbTree(ClientConnection connection, string path, uint id, uint flags)
    {
        Connection = connection;
        Path = path;
        Id = id;
        Flags = flags;
        DisconnectGate = new SemaphoreSlim(1);
    }

    internal enum State { Mounted, Unmounted, Disposed }
}
