using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Smb.Kerberos;

internal static class DnsServiceDiscovery
{
    private sealed record ServiceRecord(int Priority, int Weight, KerberosEndpoint Target);

    internal static async ValueTask<IReadOnlyList<KerberosEndpoint>> LookupAsync(string service, bool tcp,
        string realm, CancellationToken cancellationToken)
    {
        string protocol = tcp ? "tcp" : "udp";
        byte[] request = BuildQuery($"_{service}._{protocol}.{realm.TrimEnd('.')}");
        var resolvers = NetworkInterface.GetAllNetworkInterfaces()
            .Where(static network => network.OperationalStatus == OperationalStatus.Up)
            .SelectMany(static network => network.GetIPProperties().DnsAddresses)
            .Where(static address => !address.Equals(IPAddress.Any) && !address.Equals(IPAddress.IPv6Any))
            .Distinct();
        Exception? lastError = null;
        foreach (IPAddress address in resolvers)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(3));
            try
            {
                using var udp = new UdpClient(address.AddressFamily);
                udp.Connect(address, 53);
                await udp.SendAsync(request, timeout.Token).ConfigureAwait(false);
                byte[] response = (await udp.ReceiveAsync(timeout.Token).ConfigureAwait(false)).Buffer;
                if (response.Length >= 4 && (response[2] & 2) != 0)
                    response = await QueryTcpAsync(address, request, timeout.Token).ConfigureAwait(false);
                return Order(ParseResponse(response, request));
            }
            catch (Exception ex) when (ex is SocketException or IOException or FormatException ||
                ex is OperationCanceledException && !cancellationToken.IsCancellationRequested)
            {
                lastError = ex;
            }
        }

        throw new KerberosException(KerberosErrorCode.Generic, $"DNS SRV lookup failed for {service} in realm {realm}.", lastError);
    }

    private static async Task<byte[]> QueryTcpAsync(IPAddress address, byte[] query, CancellationToken cancellationToken)
    {
        using var client = new TcpClient(address.AddressFamily);
        await client.ConnectAsync(address, 53, cancellationToken).ConfigureAwait(false);
        NetworkStream stream = client.GetStream();
        byte[] length = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(length, checked((ushort)query.Length));
        await stream.WriteAsync(length, cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(query, cancellationToken).ConfigureAwait(false);
        await stream.ReadExactlyAsync(length, cancellationToken).ConfigureAwait(false);
        byte[] response = new byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
        await stream.ReadExactlyAsync(response, cancellationToken).ConfigureAwait(false);
        return response;
    }

    private static byte[] BuildQuery(string name)
    {
        using MemoryStream buffer = new();
        Span<byte> header = stackalloc byte[12];
        header.Clear();
        RandomNumberGenerator.Fill(header[..2]);
        header[2] = 1;
        header[5] = 1;
        buffer.Write(header);
        foreach (string label in name.Split('.'))
        {
            byte[] bytes = Encoding.ASCII.GetBytes(label);
            if (bytes.Length is < 1 or > 63)
                throw new FormatException("Invalid DNS service label.");
            buffer.WriteByte((byte)bytes.Length);
            buffer.Write(bytes);
        }
        buffer.Write(new byte[] { 0, 0, 33, 0, 1 });
        if (buffer.Length > 512)
            throw new FormatException("DNS service query is too long.");
        return buffer.ToArray();
    }

    private static List<ServiceRecord> ParseResponse(ReadOnlySpan<byte> message, ReadOnlySpan<byte> request)
    {
        if (message.Length < 12 || !message[..2].SequenceEqual(request[..2]) || (message[2] & 0x80) == 0)
            throw new FormatException("Invalid DNS service reply.");
        int code = message[3] & 0x0F;
        if (code == 3)
            return [];
        if (code != 0)
            throw new FormatException($"DNS service lookup returned error {code}.");
        int questions = BinaryPrimitives.ReadUInt16BigEndian(message[4..]);
        int answers = BinaryPrimitives.ReadUInt16BigEndian(message[6..]);
        int position = 12;
        for (int i = 0; i < questions; i++)
        {
            ReadName(message, ref position);
            Read(message, ref position, 4);
        }
        List<ServiceRecord> result = [];
        for (int i = 0; i < answers; i++)
        {
            ReadName(message, ref position);
            ReadOnlySpan<byte> record = Read(message, ref position, 10);
            int length = BinaryPrimitives.ReadUInt16BigEndian(record[8..]);
            int start = position;
            ReadOnlySpan<byte> data = Read(message, ref position, length);
            int type = BinaryPrimitives.ReadUInt16BigEndian(record);
            int @class = BinaryPrimitives.ReadUInt16BigEndian(record[2..]);
            if (type != 33 || @class != 1 || data.Length < 7)
                continue;
            int priority = BinaryPrimitives.ReadUInt16BigEndian(data);
            int weight = BinaryPrimitives.ReadUInt16BigEndian(data[2..]);
            int port = BinaryPrimitives.ReadUInt16BigEndian(data[4..]);
            int targetOffset = start + 6;
            string target = ReadName(message, ref targetOffset);
            if (targetOffset > position)
                throw new FormatException("Truncated DNS service target.");
            if (target.Length > 0)
                result.Add(new(priority, weight, new(target, port)));
        }
        return result;
    }

    private static string ReadName(ReadOnlySpan<byte> message, ref int position)
    {
        StringBuilder result = new();
        int cursor = position;
        bool jumped = false;
        int steps = 0;
        while (steps++ < message.Length)
        {
            int label = Read(message, ref cursor, 1)[0];
            if (label == 0)
            {
                if (!jumped)
                    position = cursor;
                return result.ToString();
            }
            if ((label & 0xC0) == 0xC0)
            {
                int next = ((label & 0x3F) << 8) | Read(message, ref cursor, 1)[0];
                if (!jumped)
                    position = cursor;
                jumped = true;
                cursor = next;
                continue;
            }
            if (label > 63 || result.Length + label > 253)
                throw new FormatException("Invalid compressed DNS service name.");
            if (result.Length > 0)
                result.Append('.');
            result.Append(Encoding.ASCII.GetString(Read(message, ref cursor, label)));
        }
        throw new FormatException("Cyclic compressed DNS service name.");
    }

    private static ReadOnlySpan<byte> Read(ReadOnlySpan<byte> input, ref int position, int size)
    {
        if (position > input.Length || size > input.Length - position)
            throw new FormatException("Truncated DNS service reply.");
        ReadOnlySpan<byte> value = input.Slice(position, size);
        position += size;
        return value;
    }

    private static IReadOnlyList<KerberosEndpoint> Order(List<ServiceRecord> records)
    {
        var result = new List<KerberosEndpoint>(records.Count);
        foreach (var group in records.GroupBy(record => record.Priority).OrderBy(group => group.Key))
        {
            List<ServiceRecord> remaining = group.OrderBy(record => record.Weight).ToList();
            while (remaining.Count > 0)
            {
                int total = remaining.Sum(record => record.Weight);
                int index;
                if (total == 0)
                    index = Random.Shared.Next(remaining.Count);
                else
                {
                    int draw = Random.Shared.Next(total + 1);
                    index = 0;
                    while (draw > remaining[index].Weight)
                        draw -= remaining[index++].Weight;
                }
                result.Add(remaining[index].Target);
                remaining.RemoveAt(index);
            }
        }
        return result.AsReadOnly();
    }
}
