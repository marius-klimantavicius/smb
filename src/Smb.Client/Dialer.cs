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

    public Task<SmbSession> ConnectAsync(string host, int port = 445, CancellationToken cancellationToken = default) =>
        ConnectCoreAsync(host, port, cancellationToken);

    /// <summary>Opens a TCP socket and authenticates using the given deadline context.</summary>
    public Task<SmbSession> ConnectWithDeadlineAsync(string host, SmbDeadline deadline, int port = 445) =>
        ConnectCoreAsync(host, port, GetDeadlineContext(deadline));

    private async Task<SmbSession> ConnectCoreAsync(string host, int port, OperationCancellation cancellation)
    {
        ArgumentException.ThrowIfNullOrEmpty(host);
        Validate();
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            try
            {
                await socket.ConnectAsync(host, port, cancellation.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException exception)
            {
                throw cancellation.CreateException(exception);
            }
            catch (SocketException exception)
            {
                throw new SmbTransportException(exception);
            }

            return await DialSocketAsync(socket, cancellation).ConfigureAwait(false);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    /// <summary>Authenticates on an established TCP socket. The session owns the socket.</summary>
    public Task<SmbSession> DialAsync(Socket socket, CancellationToken cancellationToken = default) =>
        DialSocketAsync(socket, cancellationToken);

    /// <summary>Authenticates on an established TCP socket using the given deadline context.</summary>
    public Task<SmbSession> DialWithDeadlineAsync(Socket socket, SmbDeadline deadline) =>
        DialSocketAsync(socket, GetDeadlineContext(deadline));

    private Task<SmbSession> DialSocketAsync(Socket socket, OperationCancellation cancellation)
    {
        ArgumentNullException.ThrowIfNull(socket);
        Validate();
        string server = socket.RemoteEndPoint?.ToString()
            ?? throw new ArgumentException("The socket must already be connected.", nameof(socket));
        return DialCoreAsync(new DirectTcpConnection(socket, DirectTcpRole.Client), server, cancellation);
    }

    /// <summary>Authenticates on a duplex stream carrying Direct-TCP framing.</summary>
    public Task<SmbSession> DialAsync(Stream stream, string serverName, bool leaveOpen = false,
        CancellationToken cancellationToken = default) => DialStreamAsync(stream, serverName, leaveOpen, cancellationToken);

    /// <summary>Authenticates on a duplex Direct-TCP stream using the given deadline context.</summary>
    public Task<SmbSession> DialWithDeadlineAsync(Stream stream, string serverName, SmbDeadline deadline,
        bool leaveOpen = false) => DialStreamAsync(stream, serverName, leaveOpen, GetDeadlineContext(deadline));

    private Task<SmbSession> DialStreamAsync(Stream stream, string serverName, bool leaveOpen,
        OperationCancellation cancellation)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentException.ThrowIfNullOrEmpty(serverName);
        Validate();
        return DialCoreAsync(new DirectTcpConnection(stream, DirectTcpRole.Client, leaveOpen), serverName, cancellation);
    }

    private static OperationCancellation GetDeadlineContext(SmbDeadline deadline)
    {
        ArgumentNullException.ThrowIfNull(deadline);
        return deadline.Context;
    }

    private void Validate()
    {
        if (Initiator is null)
            throw new SmbInternalException("Initiator is empty");
    }

    private async Task<SmbSession> DialCoreAsync(DirectTcpConnection transport, string serverName,
        OperationCancellation cancellation)
    {
        var connection = new ClientConnection(transport, MaxCreditBalance == 0 ? (ushort)128 : MaxCreditBalance);
        try
        {
            using NtlmInitiator? ntlm = (Initiator as NtlmInitiator)?.Clone();
            IAuthenticationInitiator initiator = ntlm is null ? Initiator! : ntlm;
            await connection.EstablishAsync(Negotiator, initiator, cancellation).ConfigureAwait(false);
            return new SmbSession(connection, serverName, default);
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }
}
