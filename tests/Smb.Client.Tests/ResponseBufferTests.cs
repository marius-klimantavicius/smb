using System.Buffers;
using System.Net;
using System.Net.Sockets;
using Smb.Client;
using Smb.Transport;
using Smb.Wire;
using static Smb.Client.ClientWire;
using static Smb.Wire.WireConstants;

internal static class ResponseBufferTests
{
    internal static async Task RunAsync()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        CancellationToken token = timeout.Token;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
        await socket.ConnectAsync(listener.LocalEndpoint, token);
        using Socket peer = await listener.AcceptSocketAsync(token);
        await using var server = new DirectTcpConnection(peer, DirectTcpRole.Server);
        await using var client = new ClientConnection(new DirectTcpConnection(socket, DirectTcpRole.Client), 1);

        byte[] canceledBuffer = [1, 1, 1];
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
        Task<ClientResponse> canceled = ReadAsync(client, canceledBuffer, cancellation.Token);
        Header delayed = await ReceiveAsync(server, token);
        cancellation.Cancel();
        try
        {
            await canceled;
            throw new InvalidOperationException("Expected the first read to be canceled.");
        }
        catch (SmbContextException)
        {
        }

        byte[] actual = new byte[3];
        Task<ClientResponse> next = ReadAsync(client, actual, token);
        await RespondAsync(server, delayed, new byte[] { 5, 6, 7 }, token);
        Header live = await ReceiveAsync(server, token);
        await RespondAsync(server, live, new byte[] { 8, 9, 10 }, token);
        ClientResponse received = await next;
        if (received.ReadLength != 3 || !received.Packet.IsEmpty ||
            !actual.AsSpan().SequenceEqual(new byte[] { 8, 9, 10 }) ||
            !canceledBuffer.AsSpan().SequenceEqual(new byte[] { 1, 1, 1 }))
            throw new InvalidOperationException("The read response did not preserve caller buffer ownership.");
    }

    private static Task<ClientResponse> ReadAsync(ClientConnection connection, Memory<byte> buffer,
        CancellationToken token)
    {
        byte[] packet = Request(49, 49);
        Put32(packet.Body()[4..], (uint)buffer.Length);
        return connection.ExchangeAsync(CmdRead, packet, token, readBuffer: buffer).AsTask();
    }

    private static async Task<Header> ReceiveAsync(DirectTcpConnection connection, CancellationToken token)
    {
        using DirectTcpFrame frame = await connection.ReadMessageAsync(token)
            ?? throw new EndOfStreamException();
        var header = new Header();
        header.Parse(frame.Payload.ToArray());
        return header;
    }

    private static async Task RespondAsync(DirectTcpConnection connection, Header request, byte[] data,
        CancellationToken token)
    {
        var packet = new ArrayBufferWriter<byte>();
        Header response = Header.Create(CmdRead);
        response.Flags = FlagServerToRedir;
        response.MessageId = request.MessageId;
        response.Credit = request.Credit;
        response.Append(packet);
        WireResponses.ReadResponseAppend(packet, data);
        await connection.WriteMessageAsync(packet.WrittenMemory, token);
    }
}
