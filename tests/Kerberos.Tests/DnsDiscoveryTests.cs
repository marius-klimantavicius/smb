using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Smb.Kerberos;

internal static class DnsDiscoveryTests
{
    internal static async Task RunAsync()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var endpoint = (IPEndPoint)udp.Client.LocalEndPoint!;
        using var listener = new TcpListener(endpoint);
        listener.Start();
        KerberosConfiguration config = new()
        {
            Defaults = new() { DefaultRealm = "SMB.TEST", DnsLookupKdc = true },
            DnsResolvers = [new(endpoint.Address.ToString(), endpoint.Port)]
        };

        Task responder = RespondAsync(udp, listener, deadline.Token);
        IReadOnlyList<KerberosEndpoint> kdc = await config.GetKdcEndpointsAsync(null, tcp: true, deadline.Token);
        if (!kdc.SequenceEqual(new[] { new KerberosEndpoint("first.smb.test", 88), new KerberosEndpoint("second.smb.test", 1088) }))
            throw new InvalidOperationException("Kerberos DNS discovery returned unexpected SRV order.");
        IReadOnlyList<KerberosEndpoint> password = await config.GetPasswordEndpointsAsync("SMB.TEST", tcp: false, deadline.Token);
        if (!password.SequenceEqual(new[] { new KerberosEndpoint("admin.smb.test", 464) }))
            throw new InvalidOperationException("Kerberos password discovery did not fall back to kerberos-adm.");
        await responder;
    }

    private static async Task RespondAsync(UdpClient udp, TcpListener listener, CancellationToken cancellationToken)
    {
        byte[][] expected = [WireName("_kerberos._tcp.SMB.TEST"), WireName("_kpasswd._udp.SMB.TEST"), WireName("_kerberos-adm._udp.SMB.TEST")];
        for (int queryIndex = 0; queryIndex < expected.Length; queryIndex++)
        {
            UdpReceiveResult query = await udp.ReceiveAsync(cancellationToken);
            if (!query.Buffer.AsSpan(12).StartsWith(expected[queryIndex]))
                throw new InvalidOperationException("Unexpected Kerberos query name.");

            byte[][] answers = queryIndex switch
            {
                0 => [Answer("second.smb.test", 1088, 11), Answer("first.smb.test", 88, 10)],
                1 => [],
                _ => [Answer("admin.smb.test", 464, 0)]
            };
            byte[] reply = [.. query.Buffer, .. answers.SelectMany(answer => answer)];
            reply[2] = 0x81;
            reply[3] = 0x80;
            BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(6), (ushort)answers.Length);
            if (queryIndex == 0)
            {
                byte[] truncated = query.Buffer.ToArray();
                truncated[2] = 0x83;
                truncated[3] = 0x80;
                await udp.SendAsync(truncated, query.RemoteEndPoint, cancellationToken);
                using TcpClient tcp = await listener.AcceptTcpClientAsync(cancellationToken);
                tcp.NoDelay = true;
                NetworkStream stream = tcp.GetStream();
                byte[] prefix = new byte[2];
                await stream.ReadExactlyAsync(prefix, cancellationToken);
                byte[] tcpQuery = new byte[BinaryPrimitives.ReadUInt16BigEndian(prefix)];
                await stream.ReadExactlyAsync(tcpQuery, cancellationToken);
                if (!tcpQuery.AsSpan().SequenceEqual(query.Buffer))
                    throw new InvalidOperationException("Unexpected TCP fallback query.");
                BinaryPrimitives.WriteUInt16BigEndian(prefix, (ushort)reply.Length);
                await stream.WriteAsync(prefix.AsMemory(0, 1), cancellationToken);
                await Task.Delay(15, cancellationToken);
                await stream.WriteAsync(prefix.AsMemory(1), cancellationToken);
                await stream.WriteAsync(reply, cancellationToken);
                continue;
            }
            await udp.SendAsync(reply, query.RemoteEndPoint, cancellationToken);
        }
    }

    internal static byte[] Answer(string target, ushort port, ushort priority)
    {
        byte[] wire = WireName(target);
        byte[] header = new byte[18];
        header[0] = 0xC0;
        header[1] = 0x0C;
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(2), 33);
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(4), 1);
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(10), (ushort)(6 + wire.Length));
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(12), priority);
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(16), port);
        return [.. header, .. wire];
    }

    internal static byte[] WireName(string hostname)
    {
        using MemoryStream result = new();
        foreach (string label in hostname.Split('.'))
        {
            result.WriteByte((byte)label.Length);
            result.Write(Encoding.ASCII.GetBytes(label));
        }
        result.WriteByte(0);
        return result.ToArray();
    }
}
