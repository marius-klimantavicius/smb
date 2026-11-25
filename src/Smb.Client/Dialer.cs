using System.Net.Sockets;
using Smb.Authentication;
using Smb.Transport;

namespace Smb.Client;

/// <summary>Negotiates and authenticates one SMB session on a Direct-TCP connection.</summary>
public sealed class Dialer
{
    public ushort MaxCreditBalance { get; init; }
    public Negotiator Negotiator { get; init; } = new();
    public IAuthenticationInitiator? Initiator { get; init; }

    public async Task<SmbSession> ConnectAsync(string host, int port = 445, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(host);
        Validate();
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            try
            {
                await socket.ConnectAsync(host, port, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException exception)
            {
                throw new SmbContextException(exception);
            }
            catch (SocketException exception)
            {
                throw new SmbTransportException(exception);
            }

            return await DialAsync(socket, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    /// <summary>Authenticates on an established TCP socket. The session owns the socket.</summary>
    public Task<SmbSession> DialAsync(Socket socket, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(socket);
        Validate();
        string server = socket.RemoteEndPoint?.ToString()
            ?? throw new ArgumentException("The socket must already be connected.", nameof(socket));
        return DialAsync(new DirectTcpConnection(socket, DirectTcpRole.Client), server, cancellationToken);
    }

    /// <summary>Authenticates on a duplex stream carrying Direct-TCP framing.</summary>
    public Task<SmbSession> DialAsync(Stream stream, string serverName, bool leaveOpen = false,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentException.ThrowIfNullOrEmpty(serverName);
        Validate();
        return DialAsync(new DirectTcpConnection(stream, DirectTcpRole.Client, leaveOpen), serverName, cancellationToken);
    }

    private void Validate()
    {
        if (Initiator is null)
            throw new SmbInternalException("Initiator is empty");
    }

    private async Task<SmbSession> DialAsync(DirectTcpConnection transport, string serverName, CancellationToken token)
    {
        var connection = new ClientConnection(transport, MaxCreditBalance == 0 ? (ushort)128 : MaxCreditBalance);
        try
        {
            using NtlmInitiator? ntlm = (Initiator as NtlmInitiator)?.Clone();
            IAuthenticationInitiator initiator = ntlm is null ? Initiator! : ntlm;
            await connection.EstablishAsync(Negotiator, initiator, token).ConfigureAwait(false);
            return new SmbSession(connection, serverName, default);
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }
}
