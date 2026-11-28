using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Smb.Shared;

internal static class DnsSrvLookup
{
    internal static async ValueTask<(LookupStatus Status, IReadOnlyList<(string Host, int Port)> Records)> QueryAsync(
        string name, IReadOnlyList<(string Host, int Port)> configuredResolvers, CancellationToken cancellationToken,
        bool includeRootTarget = false)
    {
        var request = BuildQuery(name);
        var resolvers = configuredResolvers.Count == 0 ? SystemResolvers() : configuredResolvers;
        Exception? lastError = null;
        foreach (var resolver in resolvers)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(3));
            try
            {
                if (!IPAddress.TryParse(resolver.Host, out var address))
                    throw new FormatException("A DNS resolver address must be an IP address.");
                using var udp = new UdpClient(address.AddressFamily);
                udp.Connect(address, resolver.Port);
                await udp.SendAsync(request, timeout.Token).ConfigureAwait(false);
                var response = (await udp.ReceiveAsync(timeout.Token).ConfigureAwait(false)).Buffer;
                if (response.Length >= 4 && (response[2] & 2) != 0)
                    response = await QueryTcpAsync(address, resolver.Port, request, timeout.Token).ConfigureAwait(false);
                var (status, records) = ParseResponse(response, request, includeRootTarget);
                return (status, Order(records));
            }
            catch (Exception ex) when (ex is SocketException or IOException or FormatException ||
                ex is OperationCanceledException && !cancellationToken.IsCancellationRequested)
            {
                lastError = ex;
            }
        }

        throw new IOException($"DNS SRV lookup failed for {name}.", lastError);
    }

    private static IEnumerable<(string Host, int Port)> SystemResolvers()
    {
        var addresses = NetworkInterface.GetAllNetworkInterfaces()
            .Where(static network => network.OperationalStatus == OperationalStatus.Up)
            .SelectMany(static network => network.GetIPProperties().DnsAddresses);
        if (OperatingSystem.IsLinux() && File.Exists("/etc/resolv.conf"))
            addresses = addresses.Concat(ReadResolverConfiguration());
        return addresses.Where(static address => !address.Equals(IPAddress.Any) && !address.Equals(IPAddress.IPv6Any))
            .Distinct().Select(static address => (address.ToString(), 53));
    }

    private static IEnumerable<IPAddress> ReadResolverConfiguration()
    {
        foreach (var line in File.ReadLines("/etc/resolv.conf"))
        {
            var fields = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length >= 2 && fields[0] == "nameserver" && IPAddress.TryParse(fields[1], out var address))
                yield return address;
        }
    }

    private static async Task<byte[]> QueryTcpAsync(IPAddress address, int port, byte[] query, CancellationToken cancellationToken)
    {
        using var client = new TcpClient(address.AddressFamily);
        await client.ConnectAsync(address, port, cancellationToken).ConfigureAwait(false);
        var stream = client.GetStream();
        var frame = new byte[2 + query.Length];
        BinaryPrimitives.WriteUInt16BigEndian(frame, checked((ushort)query.Length));
        query.CopyTo(frame, 2);
        await stream.WriteAsync(frame, cancellationToken).ConfigureAwait(false);
        await stream.ReadExactlyAsync(frame.AsMemory(0, 2), cancellationToken).ConfigureAwait(false);
        var response = new byte[BinaryPrimitives.ReadUInt16BigEndian(frame)];
        await stream.ReadExactlyAsync(response, cancellationToken).ConfigureAwait(false);
        return response;
    }

    private static byte[] BuildQuery(string name)
    {
        using MemoryStream buffer = new MemoryStream();
        Span<byte> header = stackalloc byte[12];
        header.Clear();
        RandomNumberGenerator.Fill(header[..2]);
        header[2] = 1;
        header[5] = 1;
        buffer.Write(header);
        foreach (var label in name.Split('.'))
        {
            var bytes = Encoding.ASCII.GetBytes(label);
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

    private static (LookupStatus Status, List<ServiceRecord> Records) ParseResponse(ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> request, bool includeRootTarget)
    {
        if (message.Length < 12 || !message[..2].SequenceEqual(request[..2]) || (message[2] & 0x80) == 0)
            throw new FormatException("Invalid DNS service reply.");
        var code = message[3] & 0x0F;
        if (code == 3)
            return (LookupStatus.NameError, []);
        if (code != 0)
            throw new FormatException($"DNS service lookup returned error {code}.");
        int questions = BinaryPrimitives.ReadUInt16BigEndian(message[4..]);
        int answers = BinaryPrimitives.ReadUInt16BigEndian(message[6..]);
        var position = 12;
        if (questions != 1)
            throw new FormatException("Unexpected DNS service reply question count.");
        var answerName = ReadName(message, ref position);
        var requestedPosition = 12;
        var requestedName = ReadName(request, ref requestedPosition);
        if (!string.Equals(answerName, requestedName, StringComparison.OrdinalIgnoreCase) ||
            !Read(message, ref position, 4).SequenceEqual(request[requestedPosition..]))
            throw new FormatException("DNS service reply question does not match the request.");
        List<ServiceRecord> result = [];
        var aliases = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < answers; i++)
        {
            var owner = ReadName(message, ref position);
            var record = Read(message, ref position, 10);
            int length = BinaryPrimitives.ReadUInt16BigEndian(record[8..]);
            var start = position;
            var data = Read(message, ref position, length);
            int type = BinaryPrimitives.ReadUInt16BigEndian(record);
            int @class = BinaryPrimitives.ReadUInt16BigEndian(record[2..]);
            if (@class == 1 && type == 5)
            {
                var aliasPosition = start;
                aliases[owner] = ReadName(message, ref aliasPosition);
                if (aliasPosition != position)
                    throw new FormatException("Invalid DNS alias record.");
            }
            if (type != 33 || @class != 1 || data.Length < 7)
                continue;
            int priority = BinaryPrimitives.ReadUInt16BigEndian(data);
            int weight = BinaryPrimitives.ReadUInt16BigEndian(data[2..]);
            int port = BinaryPrimitives.ReadUInt16BigEndian(data[4..]);
            var targetOffset = start + 6;
            var target = ReadName(message, ref targetOffset);
            if (targetOffset > position)
                throw new FormatException("Truncated DNS service target.");
            if (target.Length > 0 || includeRootTarget)
                result.Add(new ServiceRecord(owner, priority, weight, (target, port)));
        }
        var canonicalName = requestedName;
        for (var hops = 0; aliases.TryGetValue(canonicalName, out var next); hops++)
        {
            if (hops >= aliases.Count)
                throw new FormatException("Cyclic DNS alias.");
            canonicalName = next;
        }
        result.RemoveAll(record => !string.Equals(record.Owner, canonicalName, StringComparison.OrdinalIgnoreCase));
        return (result.Count > 0 ? LookupStatus.Success : LookupStatus.NoRecords, result);
    }

    private static string ReadName(ReadOnlySpan<byte> message, ref int position)
    {
        StringBuilder result = new StringBuilder();
        var cursor = position;
        var jumped = false;
        var steps = 0;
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
                var next = ((label & 0x3F) << 8) | Read(message, ref cursor, 1)[0];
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
        var value = input.Slice(position, size);
        position += size;
        return value;
    }

    private static IReadOnlyList<(string Host, int Port)> Order(List<ServiceRecord> records)
    {
        var result = new List<(string Host, int Port)>(records.Count);
        foreach (var group in records.GroupBy(record => record.Priority).OrderBy(group => group.Key))
        {
            var remaining = group.ToList();
            while (remaining.Count > 0)
            {
                var total = remaining.Sum(record => record.Weight);
                int index;
                if (total == 0)
                    index = Random.Shared.Next(remaining.Count);
                else
                {
                    // The Go implementation accepts a uniformly sampled record with probability
                    // min(total, weight + 1) / total. Draw the equivalent categorical distribution.
                    var effectiveTotal = remaining.Sum(record => Math.Min(total, record.Weight + 1));
                    var draw = Random.Shared.Next(effectiveTotal);
                    index = 0;
                    while (draw >= Math.Min(total, remaining[index].Weight + 1))
                        draw -= Math.Min(total, remaining[index++].Weight + 1);
                }
                result.Add(remaining[index].Target);
                remaining.RemoveAt(index);
            }
        }
        return result.AsReadOnly();
    }

    internal enum LookupStatus { Success, NoRecords, NameError }

    private sealed record ServiceRecord
    {
        public string Owner { get; }
        public int Priority { get; init; }
        public int Weight { get; init; }
        public (string Host, int Port) Target { get; init; }

        public ServiceRecord(string owner, int priority, int weight, (string Host, int Port) target)
        {
            Owner = owner;
            Priority = priority;
            Weight = weight;
            Target = target;
        }
    }
}
