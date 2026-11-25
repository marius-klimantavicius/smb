using System.Formats.Asn1;
using System.Net;
using System.Text.Json;
using Smb.Kerberos;

internal static class HostAddressTests
{
    public static void Run()
    {
        var expected = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (string line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "host-addresses.txt")))
        {
            string[] fields = line.Split('\t', 3);
            if (fields[0] == "parse")
                Check(fields[2], fields[1], Parse(JsonSerializer.Deserialize<string>(fields[2])!));
            else
                expected.Add(fields[0], fields[1]);
        }

        IPAddress?[] ips = [IPAddress.Parse("::ffff:192.0.2.1"), IPAddress.IPv6Loopback, null, IPAddress.Parse("192.0.2.1")];
        Check("from-ips", expected["from-ips"], string.Join(',', HostAddress.FromIpAddresses(ips).Select(Describe)));

        HostAddress a = HostAddress.FromIpAddress(IPAddress.Parse("192.0.2.1"));
        HostAddress b = HostAddress.FromIpAddress(IPAddress.Parse("192.0.2.2"));
        HostAddress copyOfA = HostAddress.FromIpAddress(IPAddress.Parse("192.0.2.1"));
        var otherType = new HostAddress(KerberosIana.AddressType.IPv6, copyOfA.Address);
        HostAddress[] first = [a, b];
        HostAddress[] duplicates = [copyOfA, copyOfA];

        CheckBoolean("matches-bytes", a.Matches(copyOfA));
        CheckBoolean("matches-type", a.Matches(otherType));
        CheckBoolean("contains-equal", HostAddress.Contains(first, copyOfA));
        CheckBoolean("contains-different-type", HostAddress.Contains(first, otherType));
        CheckBoolean("contains-empty", HostAddress.Contains([], a));
        CheckBoolean("equal-reordered", HostAddress.ListsMatch(first, [b, copyOfA]));
        CheckBoolean("equal-duplicate-second", HostAddress.ListsMatch(first, duplicates));
        CheckBoolean("equal-duplicate-first", HostAddress.ListsMatch(duplicates, first));
        CheckBoolean("equal-different-count", HostAddress.ListsMatch(first, [copyOfA]));
        CheckBoolean("equal-empty", HostAddress.ListsMatch([], []));

        CheckCodecs(expected, a, b);

        foreach (HostAddress address in HostAddress.GetLocalAddresses())
            Check("local address round trip", Describe(address), Describe(HostAddress.FromIpAddress(address.ToIpAddress())));

        void CheckBoolean(string name, bool actual) => Check(name, expected[name], actual ? "true" : "false");
    }

    private static void CheckCodecs(IReadOnlyDictionary<string, string> expected, HostAddress a, HostAddress b)
    {
        HostAddress v6 = HostAddress.FromIpAddress(IPAddress.Parse("2001:db8::1"));
        HostAddress loopback = HostAddress.FromIpAddress(IPAddress.IPv6Loopback);
        var binary = new HostAddress(7, [4, 2, 0, 255]);
        var text = new HostAddress(7, [4, 3, (byte)'a', (byte)'b', (byte)'c']);
        HostAddress[] mixed = [loopback, a, v6, b, a, binary, text];

        CheckSequence("sequence-nil", null);
        CheckSequence("sequence-empty", []);
        CheckSequence("sequence-ipv4", [a]);
        CheckSequence("sequence-ipv6", [v6]);
        CheckSequence("sequence-mixed", mixed);

        Check("legacy-binary", expected["legacy-binary"], Convert.ToHexStringLower(binary.GetAddressBytes()));
        Check("legacy-text", expected["legacy-text"], Convert.ToHexStringLower(text.GetAddressBytes()));
        Check("legacy-binary text view", "\0\ufffd", binary.GetAddress());
        Check("legacy-text view", "abc", text.GetAddress());
        var trailing = new HostAddress(7, [.. binary.Address, 5, 0]);
        Check("legacy trailing data", expected["legacy-binary"], Convert.ToHexStringLower(trailing.GetAddressBytes()));

        var time = new DateTimeOffset(2025, 1, 2, 3, 4, 5, TimeSpan.Zero);
        var request = new KdcRequestBody("EXAMPLE.TEST", time, 1, [EncryptionType.Aes128CtsHmacSha1]) { Addresses = mixed };
        var reply = new KdcReplyPart(new EncryptionKey(EncryptionType.Aes128CtsHmacSha1, new byte[16]), 1,
            default, time, time, request.Realm, new PrincipalName(PrincipalNameType.ServiceInstance, ["krbtgt", request.Realm]))
        {
            Addresses = mixed
        };
        Check("request addresses", DescribeSequence(mixed), DescribeSequence(KdcRequestBody.Decode(request.Encode()).Addresses));
        Check("reply addresses", DescribeSequence(mixed), DescribeSequence(KdcReplyPart.Decode(reply.Encode()).Addresses));

        byte[] mixedDer = Convert.FromHexString(expected["sequence-mixed"]);
        ShouldReject("truncated sequence", () => HostAddress.DecodeSequence(mixedDer.AsMemory(0, mixedDer.Length - 1)));
        ShouldReject("trailing sequence data", () => HostAddress.DecodeSequence(new byte[] { 0x30, 0, 5, 0 }));
        ShouldReject("oversized sequence length", () => HostAddress.DecodeSequence(Convert.FromHexString("30847fffffff")));
        ShouldReject("truncated legacy address", () => new HostAddress(7, [4, 2, 0]).GetAddressBytes());

        void CheckSequence(string name, IReadOnlyList<HostAddress>? addresses)
        {
            string der = expected[name];
            Check(name + " encode", der, Convert.ToHexStringLower(HostAddress.EncodeSequence(addresses)));
            IReadOnlyList<HostAddress> decoded = HostAddress.DecodeSequence(Convert.FromHexString(der));
            Check(name + " decode", DescribeSequence(addresses ?? []), DescribeSequence(decoded));
            Check(name + " re-encode", der, Convert.ToHexStringLower(HostAddress.EncodeSequence(decoded)));
        }
    }

    private static string DescribeSequence(IEnumerable<HostAddress> addresses) => string.Join(',', addresses.Select(Describe));

    private static void ShouldReject(string name, Action decode)
    {
        try
        {
            decode();
        }
        catch (AsnContentException)
        {
            return;
        }
        throw new InvalidOperationException($"Host address check '{name}' expected invalid ASN.1 to be rejected.");
    }

    private static string Parse(string endpoint)
    {
        try
        {
            return Describe(HostAddress.Parse(endpoint));
        }
        catch (FormatException)
        {
            return "invalid";
        }
    }

    private static string Describe(HostAddress address) => $"{address.Type}:{Convert.ToHexStringLower(address.Address)}";

    private static void Check(string name, string expected, string actual)
    {
        if (!string.Equals(expected, actual, StringComparison.Ordinal))
            throw new InvalidOperationException($"Host address check '{name}' expected '{expected}', received '{actual}'.");
    }
}
