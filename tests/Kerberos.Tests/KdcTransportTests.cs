using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Smb.Kerberos;

internal static class KdcTransportTests
{
    internal static async Task RunAsync()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var configuration = new KerberosConfiguration
        {
            Defaults = new() { UdpPreferenceLimit = 1 },
            Realms = [new("FIXTURE") { Kdcs = [$"127.0.0.1:{port}"] }]
        };
        var transport = new KdcTransport(configuration);
        byte[] request = "fixture request"u8.ToArray();
        byte[] response = new byte[257 * 1024];
        new Random(72).NextBytes(response);
        response[0] = 0x32;

        Task fixture = ReplyAsync(listener, request, response, deadline.Token);
        byte[] result = await transport.ExchangeAsync("FIXTURE", request, deadline.Token);
        if (!result.AsSpan().SequenceEqual(response))
            throw new InvalidOperationException("The segmented KDC response was altered.");
        await fixture;

        fixture = ReplyAsync(listener, request, response, deadline.Token, truncate: true);
        try
        {
            await transport.ExchangeAsync("FIXTURE", request, deadline.Token);
            throw new InvalidOperationException("A truncated KDC response was accepted.");
        }
        catch (KerberosException exception) when (exception.InnerException is EndOfStreamException)
        {
        }
        await fixture;
    }

    private static async Task ReplyAsync(TcpListener listener, byte[] expectedRequest, byte[] response, CancellationToken token, bool truncate = false)
    {
        using TcpClient client = await listener.AcceptTcpClientAsync(token);
        client.NoDelay = true;
        NetworkStream stream = client.GetStream();
        byte[] prefix = new byte[4];
        await stream.ReadExactlyAsync(prefix, token);
        byte[] request = new byte[BinaryPrimitives.ReadInt32BigEndian(prefix)];
        await stream.ReadExactlyAsync(request, token);
        if (!request.AsSpan().SequenceEqual(expectedRequest))
            throw new InvalidOperationException("The request length prefix was malformed.");

        BinaryPrimitives.WriteInt32BigEndian(prefix, response.Length);
        for (int index = 0; index < prefix.Length; index++)
        {
            await stream.WriteAsync(prefix.AsMemory(index, 1), token);
            await Task.Delay(8, token);
        }
        await stream.WriteAsync(response.AsMemory(0, 15), token);
        if (truncate)
            return;
        await Task.Delay(15, token);
        await stream.WriteAsync(response.AsMemory(15), token);
    }
}
