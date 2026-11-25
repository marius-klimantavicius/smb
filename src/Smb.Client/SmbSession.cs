using Smb.Cryptography;
using static Smb.Client.ClientWire;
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
        ClientResponse response = await connection.ExchangeAsync(CmdLogoff, Request(4, 4), scope.Token)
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
        byte[] encodedName = Utf16(path);
        byte[] packet = Request(9, 8 + encodedName.Length);
        Put16(packet.Body()[4..], HeaderSize + 8);
        Put16(packet.Body()[6..], checked((ushort)encodedName.Length));
        encodedName.CopyTo(packet.Body()[8..]);
        ClientResponse response = await connection.ExchangeAsync(CmdTreeConnect, packet, scope.Token)
            .ConfigureAwait(false);
        ReadOnlyMemory<byte> body = response.Accept(CmdTreeConnect);
        Check(body.Span, 16, 16, "tree connect response");
        var tree = new SmbTree(connection, path, response.Header.TreeId, U32(body.Span[4..]));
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
