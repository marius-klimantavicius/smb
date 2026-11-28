using System.Net.Sockets;
using Smb.Client;
using Smb.Transport;
using static Smb.Wire.WireConstants;

public sealed partial class ResponseBufferTests
{
    private static async Task TestSessionLogoffRetryAsync(CancellationToken token)
    {
        await using var peer = await Peer.CreateAsync(token);
        await using var session = await peer.EstablishSessionAsync(token);
        var share = await peer.CompleteMountAsync(session.MountAsync("fixture", token), token);
        var opening = share.OpenAsync("remote.bin", token);
        await peer.RespondCreateAsync(token, expectedPath: "remote.bin");

        var file = await opening;
        var buffer = new byte[1];

        var canceled = session.WithContext(new CancellationToken(canceled: true));
        await ExpectContextAsync(canceled.LogoffAsync(), timeout: false);

        var firstRead = file.ReadAsync(buffer.AsMemory(), token);
        var readRequest = await peer.ReceiveReadAsync(0, 1, token);
        var first = session.LogoffAsync(token);
        var denied = await peer.ReceiveAsync(CmdLogoff, token);
        await peer.RespondErrorAsync(denied, StatusAccessDenied, token);

        try
        {
            await first;
            throw new InvalidOperationException("Expected access denied on the first LOGOFF.");
        }
        catch (UnauthorizedAccessException error) when (error.InnerException is SmbResponseException { Status: StatusAccessDenied })
        {
        }

        await peer.RespondReadAsync(readRequest, [41], token);
        if (await firstRead != 1 || buffer[0] != 41)
            throw new InvalidOperationException("A rejected LOGOFF interrupted the outstanding read.");

        using var stop = new CancellationTokenSource();
        var pending = session.WithContext(stop.Token).LogoffAsync(token);
        var abandoned = await peer.ReceiveAsync(CmdLogoff, token);
        stop.Cancel();
        await ExpectContextAsync(pending, timeout: false);

        var secondRead = file.ReadAsync(buffer.AsMemory(), token);
        var secondRequest = await peer.ReceiveReadAsync(1, 1, token);
        await peer.RespondErrorAsync(abandoned, StatusAccessDenied, token);
        await peer.RespondReadAsync(secondRequest, [42], token);
        if (await secondRead != 1 || buffer[0] != 42 || file.Position != 2)
            throw new InvalidOperationException("The open file lost its position across a canceled LOGOFF.");

        var close = file.CloseAsync(token);
        await peer.RespondCloseAsync(token);
        await close;

        var retry = session.LogoffAsync(token);
        var accepted = await peer.ReceiveAsync(CmdLogoff, token);
        if (denied.Header.SessionId == 0 || abandoned.Header.SessionId != denied.Header.SessionId || accepted.Header.SessionId != denied.Header.SessionId || abandoned.Header.MessageId != denied.Header.MessageId + 1 ||
            secondRequest.Header.MessageId != abandoned.Header.MessageId + 1 ||
            accepted.Header.MessageId != secondRequest.Header.MessageId + 2 ||
            secondRequest.Header.TreeId != readRequest.Header.TreeId || secondRequest.Header.SessionId != denied.Header.SessionId)
        {
            throw new InvalidOperationException("LOGOFF retry changed session or skipped a message ID.");
        }

        await peer.RespondAsync(accepted, ClientResponseWire.EncodeEmpty(CmdLogoff), token);
        await retry;
        await ExpectContextAsync(canceled.LogoffAsync(), timeout: false);

        try
        {
            await session.LogoffAsync(token);
            throw new InvalidOperationException("Expected the logged-off transport to be closed.");
        }
        catch (SmbTransportException error) when (error.InnerException is ObjectDisposedException)
        {
        }

        try
        {
            await peer.ReceiveAsync(CmdLogoff, token);
            throw new InvalidOperationException("Unexpected request after successful LOGOFF.");
        }
        catch (EndOfStreamException)
        {
        }
    }

    private static async Task TestLogoffCloseErrorAsync(CancellationToken token)
    {
        var (socket, server) = await Peer.OpenPairAsync(token);
        await using var transport = server;
        var stream = new FailingCloseStream(socket);
        var client = new ClientConnection(new DirectTcpConnection(stream, DirectTcpRole.Client), 1);
        var peer = new Peer(client, server);
        var session = await peer.EstablishSessionAsync(token);
        var logoff = session.LogoffAsync(token);
        var request = await peer.ReceiveAsync(CmdLogoff, token);
        await peer.RespondAsync(request, ClientResponseWire.EncodeEmpty(CmdLogoff), token);
        await logoff;

        try
        {
            await session.DisposeAsync();
            throw new InvalidOperationException("Expected explicit disposal to report the close error.");
        }
        catch (IOException error) when (ReferenceEquals(error, stream.CloseError))
        {
        }
    }

    private sealed class FailingCloseStream : NetworkStream
    {
        internal IOException CloseError { get; } = new IOException("Fixture transport close error");

        public FailingCloseStream(Socket socket) : base(socket, ownsSocket: true) { }

        public override async ValueTask DisposeAsync()
        {
            await base.DisposeAsync();
            throw CloseError;
        }
    }
}
