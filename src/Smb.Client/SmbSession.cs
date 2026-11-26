using Smb.Cryptography;
using static Smb.Wire.WireConstants;

namespace Smb.Client;

public sealed partial class SmbSession : IAsyncDisposable
{
    private readonly ClientConnection connection;
    private readonly string serverName;
    private readonly OperationCancellation context;

    internal SmbSession(ClientConnection connection, string serverName, OperationCancellation context)
    {
        this.connection = connection;
        this.serverName = serverName;
        this.context = context;
    }

    public SmbDialect Dialect => connection.Parameters.Dialect;
    public bool RequiresSigning => connection.Parameters.RequireSigning;
    public bool IsGuest => connection.IsGuest;
    public bool IsEncrypted => connection.EncryptData;
    public SmbCipherAlgorithm? Cipher => connection.Parameters.Cipher;

    /// <summary>Returns a view that supplies the given cancellation token to operations on this session.</summary>
    public SmbSession WithContext(CancellationToken token) => new(connection, serverName, token);

    /// <summary>Returns a view that uses the given deadline context for session operations.</summary>
    public SmbSession WithDeadline(SmbDeadline deadline)
    {
        ArgumentNullException.ThrowIfNull(deadline);
        return new(connection, serverName, deadline.Context);
    }

    public async Task LogoffAsync(CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(context, cancellationToken);
        ClientResponse response = await connection.ExchangeAsync(CmdLogoff, ClientRequestWire.EncodeEmpty(CmdLogoff), scope.Context)
            .ConfigureAwait(false);
        response.Accept(CmdLogoff);
        try
        {
            await connection.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception error) when (error is IOException or System.Net.Sockets.SocketException or ObjectDisposedException)
        {
            // The reference returns the peer's successful LOGOFF result even if closing the transport fails.
        }
    }

    /// <summary>Connects to a share by name or by UNC path.</summary>
    public async Task<SmbShare> MountAsync(string shareName, CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(context, cancellationToken);
        return await MountCoreAsync(shareName, scope.Context).ConfigureAwait(false);
    }

    private async Task<SmbShare> MountCoreAsync(string shareName, OperationCancellation cancellation)
    {
        string path = SmbPath.Normalize(shareName);
        if (!path.Contains('\\'))
            path = $@"\\{serverName}\{path}";
        SmbPath.ValidateMount(path);

        byte[] packet = ClientRequestWire.EncodeTreeConnect(0, path);
        ClientResponse response = await connection.ExchangeAsync(CmdTreeConnect, packet, cancellation)
            .ConfigureAwait(false);
        ClientTreeConnectResponse treeResponse = ClientResponseWire.DecodeTreeConnect(response.Accept(CmdTreeConnect).Span);
        var tree = new SmbTree(connection, path, response.Header.TreeId, treeResponse.ShareFlags);
        return new SmbShare(tree, default);
    }

    /// <summary>Closes the connection and all its trees and handles.</summary>
    public ValueTask DisposeAsync() => connection.DisposeAsync();
}

internal sealed class SmbTree(ClientConnection connection, string path, uint id, uint flags)
{
    internal enum State { Mounted, Unmounted, Disposed }

    internal ClientConnection Connection { get; } = connection;
    internal string Path { get; } = path;
    internal uint Id { get; } = id;
    internal uint Flags { get; } = flags;
    internal SemaphoreSlim DisconnectGate { get; } = new(1);
    internal volatile State DisconnectState;
}
