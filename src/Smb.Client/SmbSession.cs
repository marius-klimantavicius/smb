using Smb.Cryptography;
using static Smb.Wire.WireConstants;

namespace Smb.Client;

public sealed partial class SmbSession : IAsyncDisposable
{
    private readonly ClientConnection connection;
    private readonly string serverName;
    private readonly CancellationToken cancellationToken;

    internal SmbSession(ClientConnection connection, string serverName, CancellationToken cancellationToken)
    {
        this.connection = connection;
        this.serverName = serverName;
        this.cancellationToken = cancellationToken;
    }

    public SmbDialect Dialect => connection.Parameters.Dialect;
    public bool RequiresSigning => connection.Parameters.RequireSigning;
    public bool IsGuest => connection.IsGuest;
    public bool IsEncrypted => connection.EncryptData;
    public SmbCipherAlgorithm? Cipher => connection.Parameters.Cipher;

    /// <summary>Returns a view that supplies the given cancellation token to operations on this session.</summary>
    public SmbSession WithContext(CancellationToken token) => new(connection, serverName, token);

    public async Task LogoffAsync(CancellationToken cancellationToken = default)
    {
        using var scope = new CancellationScope(this.cancellationToken, cancellationToken);
        ClientResponse response = await connection.ExchangeAsync(CmdLogoff, ClientRequestWire.EncodeEmpty(CmdLogoff), scope.Token)
            .ConfigureAwait(false);
        response.Accept(CmdLogoff);
        await connection.DisposeAsync().ConfigureAwait(false);
    }

    /// <summary>Connects to a share by name or by UNC path.</summary>
    public async Task<SmbShare> MountAsync(string shareName, CancellationToken cancellationToken = default)
    {
        string path = SmbPath.Normalize(shareName);
        if (!path.Contains('\\'))
            path = $@"\\{serverName}\{path}";
        SmbPath.ValidateMount(path);

        using var scope = new CancellationScope(this.cancellationToken, cancellationToken);
        byte[] packet = ClientRequestWire.EncodeTreeConnect(0, path);
        ClientResponse response = await connection.ExchangeAsync(CmdTreeConnect, packet, scope.Token)
            .ConfigureAwait(false);
        ClientTreeConnectResponse treeResponse = ClientResponseWire.DecodeTreeConnect(response.Accept(CmdTreeConnect).Span);
        var tree = new SmbTree(connection, path, response.Header.TreeId, treeResponse.ShareFlags);
        return new SmbShare(tree, default);
    }

    /// <summary>Closes the connection and all its trees and handles.</summary>
    public ValueTask DisposeAsync() => connection.DisposeAsync();
}

internal readonly struct CancellationScope : IDisposable
{
    private readonly CancellationTokenSource? source;

    internal CancellationScope(CancellationToken context, CancellationToken request)
    {
        if (!context.CanBeCanceled || request == context)
            Token = request;
        else if (!request.CanBeCanceled)
            Token = context;
        else
        {
            source = CancellationTokenSource.CreateLinkedTokenSource(context, request);
            Token = source.Token;
        }
    }

    internal CancellationToken Token { get; }
    public void Dispose() => source?.Dispose();
}

internal sealed class SmbTree(ClientConnection connection, string path, uint id, uint flags)
{
    internal ClientConnection Connection { get; } = connection;
    internal string Path { get; } = path;
    internal uint Id { get; } = id;
    internal uint Flags { get; } = flags;
    internal SemaphoreSlim DisconnectGate { get; } = new(1);
    internal volatile bool Disconnected;
}
