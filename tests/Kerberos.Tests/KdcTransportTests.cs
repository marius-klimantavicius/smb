using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Net;
using System.Net.Sockets;
using Smb.Kerberos;

public static class KdcTransportTests
{
    [Fact]
    public static async Task ExchangesMessagesOverTcpAndUdpAsync()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var configuration = new KerberosConfiguration
        {
            Defaults = new KerberosLibraryDefaults { UdpPreferenceLimit = 1 },
            Realms = [new KerberosRealmConfiguration("FIXTURE") { Kdcs = [$"127.0.0.1:{port}"] }],
        };
        var transport = new KdcTransport(configuration);
        var request = "fixture request"u8.ToArray();
        var response = new byte[257 * 1024];
        new Random(72).NextBytes(response);
        response[0] = 0x32;

        var fixture = ReplyAsync(listener, request, response, deadline.Token);
        var result = await transport.ExchangeAsync("FIXTURE", request, deadline.Token);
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

        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, port));
        var udpTransport = new KdcTransport(configuration with { Defaults = new KerberosLibraryDefaults { UdpPreferenceLimit = 1465 } });
        var datagram = response[..4096];
        fixture = ReplyUdpAsync(udp, request, datagram, deadline.Token);
        result = await udpTransport.ExchangeAsync("FIXTURE", request, deadline.Token);
        if (!result.AsSpan().SequenceEqual(datagram))
            throw new InvalidOperationException("The 4096-byte KDC datagram was altered.");
        await fixture;

        if (OperatingSystem.IsLinux())
        {
            var oversized = new KerberosErrorMessage(KerberosErrorCode.Generic, DateTimeOffset.UtcNow, 0, "FIXTURE",
                new PrincipalName(PrincipalNameType.ServiceInstance, "krbtgt/FIXTURE")) { Data = new byte[4096] }.Encode();
            fixture = ReplyUdpAsync(udp, request, oversized, deadline.Token);
            result = await udpTransport.ExchangeAsync("FIXTURE", request, deadline.Token);
            if (!result.AsSpan().SequenceEqual(oversized.AsSpan(0, 4096)))
                throw new InvalidOperationException("The oversized KDC datagram did not match the pinned 4096-byte UDP result.");
            try
            {
                KdcReply.Decode(result);
                throw new InvalidOperationException("The truncated KDC packet decoded successfully.");
            }
            catch (AsnContentException)
            {
            }
            await fixture;
        }
    }

    private static async Task ReplyUdpAsync(UdpClient listener, byte[] expectedRequest, byte[] response, CancellationToken token)
    {
        var request = await listener.ReceiveAsync(token);
        if (!request.Buffer.AsSpan().SequenceEqual(expectedRequest))
            throw new InvalidOperationException("The UDP request was altered.");
        await listener.SendAsync(response, request.RemoteEndPoint, token);
    }

    private static async Task ReplyAsync(TcpListener listener, byte[] expectedRequest, byte[] response, CancellationToken token, bool truncate = false)
    {
        using var client = await listener.AcceptTcpClientAsync(token);
        client.NoDelay = true;
        var stream = client.GetStream();
        var prefix = new byte[4];
        await stream.ReadExactlyAsync(prefix, token);
        var request = new byte[BinaryPrimitives.ReadInt32BigEndian(prefix)];
        await stream.ReadExactlyAsync(request, token);
        if (!request.AsSpan().SequenceEqual(expectedRequest))
            throw new InvalidOperationException("The request length prefix was malformed.");

        BinaryPrimitives.WriteInt32BigEndian(prefix, response.Length);
        for (var index = 0; index < prefix.Length; index++)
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
