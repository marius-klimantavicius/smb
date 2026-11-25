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

        foreach (HostAddress address in HostAddress.GetLocalAddresses())
            Check("local address round trip", Describe(address), Describe(HostAddress.FromIpAddress(address.ToIpAddress())));

        void CheckBoolean(string name, bool actual) => Check(name, expected[name], actual ? "true" : "false");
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
