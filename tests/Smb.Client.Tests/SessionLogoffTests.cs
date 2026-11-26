using System.Net.Sockets;
using Smb.Client;
using Smb.Transport;
using static Smb.Wire.WireConstants;

internal static partial class ResponseBufferTests
{
    private static async Task TestSessionLogoffRetryAsync(CancellationToken token)
    {
        await using Peer peer = await Peer.CreateAsync(token);
        await using SmbSession session = await peer.EstablishSessionAsync(token);
        SmbShare share = await peer.CompleteMountAsync(session.MountAsync("fixture", token), token);
        Task<SmbFile> opening = share.OpenAsync("remote.bin", token);
        await peer.RespondCreateAsync(token, expectedPath: "remote.bin");
        SmbFile file = await opening;
        byte[] buffer = new byte[1];

        SmbSession canceled = session.WithContext(new CancellationToken(canceled: true));
        await ExpectContextAsync(canceled.LogoffAsync(), timeout: false);
        var firstRead = file.ReadAsync(buffer.AsMemory(), token);
        Message readRequest = await peer.ReceiveReadAsync(0, 1, token);
        Task first = session.LogoffAsync(token);
        Message denied = await peer.ReceiveAsync(CmdLogoff, token);
        await peer.RespondErrorAsync(denied, StatusAccessDenied, token);
        try
        {
            await first;
            throw new InvalidOperationException("Expected access denied on the first LOGOFF.");
        }
        catch (UnauthorizedAccessException error) when (error.InnerException is SmbResponseException { Status: StatusAccessDenied }) { }

        await peer.RespondReadAsync(readRequest, [41], token);
        if (await firstRead != 1 || buffer[0] != 41)
            throw new InvalidOperationException("A rejected LOGOFF interrupted the outstanding read.");

        using var stop = new CancellationTokenSource();
        Task pending = session.WithContext(stop.Token).LogoffAsync(token);
        Message abandoned = await peer.ReceiveAsync(CmdLogoff, token);
        stop.Cancel();
        await ExpectContextAsync(pending, timeout: false);
        var secondRead = file.ReadAsync(buffer.AsMemory(), token);
        Message secondRequest = await peer.ReceiveReadAsync(1, 1, token);
        await peer.RespondErrorAsync(abandoned, StatusAccessDenied, token);
        await peer.RespondReadAsync(secondRequest, [42], token);
        if (await secondRead != 1 || buffer[0] != 42 || file.Position != 2)
            throw new InvalidOperationException("The open file lost its position across a canceled LOGOFF.");
        Task close = file.CloseAsync(token);
        await peer.RespondCloseAsync(token);
        await close;

        Task retry = session.LogoffAsync(token);
        Message accepted = await peer.ReceiveAsync(CmdLogoff, token);
        if (denied.Header.SessionId == 0 || abandoned.Header.SessionId != denied.Header.SessionId ||
            accepted.Header.SessionId != denied.Header.SessionId || abandoned.Header.MessageId != denied.Header.MessageId + 1 ||
            secondRequest.Header.MessageId != abandoned.Header.MessageId + 1 ||
            accepted.Header.MessageId != secondRequest.Header.MessageId + 2 ||
            secondRequest.Header.TreeId != readRequest.Header.TreeId || secondRequest.Header.SessionId != denied.Header.SessionId)
            throw new InvalidOperationException("LOGOFF retry changed session or skipped a message ID.");
        await peer.RespondAsync(accepted, ClientResponseWire.EncodeEmpty(CmdLogoff), token);
        await retry;
        await ExpectContextAsync(canceled.LogoffAsync(), timeout: false);
        try
        {
            await session.LogoffAsync(token);
            throw new InvalidOperationException("Expected the logged-off transport to be closed.");
        }
        catch (SmbTransportException error) when (error.InnerException is ObjectDisposedException) { }
        try
        {
            await peer.ReceiveAsync(CmdLogoff, token);
            throw new InvalidOperationException("Unexpected request after successful LOGOFF.");
        }
        catch (EndOfStreamException) { }
    }

    private static async Task TestLogoffCloseErrorAsync(CancellationToken token)
    {
        var (socket, server) = await Peer.OpenPairAsync(token);
        await using var transport = server;
        var stream = new FailingCloseStream(socket);
        var client = new ClientConnection(new DirectTcpConnection(stream, DirectTcpRole.Client), 1);
        var peer = new Peer(client, server);
        SmbSession session = await peer.EstablishSessionAsync(token);
        Task logoff = session.LogoffAsync(token);
        Message request = await peer.ReceiveAsync(CmdLogoff, token);
        await peer.RespondAsync(request, ClientResponseWire.EncodeEmpty(CmdLogoff), token);
        await logoff;
        try
        {
            await session.DisposeAsync();
            throw new InvalidOperationException("Expected explicit disposal to report the close error.");
        }
        catch (IOException error) when (ReferenceEquals(error, stream.CloseError)) { }
    }

    private sealed class FailingCloseStream(Socket socket) : NetworkStream(socket, ownsSocket: true)
    {
        internal IOException CloseError { get; } = new("Fixture transport close error");

        public override async ValueTask DisposeAsync()
        {
            await base.DisposeAsync();
            throw CloseError;
        }
    }
}
