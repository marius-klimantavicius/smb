using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace Smb.Server;

internal static class TcpListenAddress
{
    public static async ValueTask<IPEndPoint> ResolveAsync(string address, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var (host, service) = Split(address);
        int port = await ResolvePortAsync(service, cancellationToken).ConfigureAwait(false);
        if (host.Length == 0)
            return new IPEndPoint(Wildcard, port);

        int scopeSeparator = host.IndexOf('%');
        string literal = scopeSeparator < 0 ? host : host[..scopeSeparator];
        if (IPAddress.TryParse(literal, out var ip))
        {
            if (scopeSeparator >= 0 && (ip.AddressFamily != AddressFamily.InterNetworkV6 || scopeSeparator == host.Length - 1))
                throw InvalidAddress(address);

            // Windows Go rejects legacy IPv4 spellings that IPAddress.TryParse normalizes.
            if (OperatingSystem.IsWindows() && ip.AddressFamily == AddressFamily.InterNetwork &&
                !string.Equals(literal, ip.ToString(), StringComparison.Ordinal))
                throw InvalidAddress(address);

            if (ip.IsIPv4MappedToIPv6)
                ip = ip.MapToIPv4();
            if (IsWildcard(ip))
            {
                // IPAddress also accepts legacy IPv4 numbers such as "0" and "0x0".
                if (!literal.Contains(':') && literal != "0.0.0.0")
                    throw InvalidAddress(address);
                ip = Wildcard;
            }
            else if (scopeSeparator >= 0 && ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                ip.ScopeId = GetScopeId(host[(scopeSeparator + 1)..]);
            }

            return new IPEndPoint(ip, port);
        }

        if (host.Contains(':') || scopeSeparator >= 0)
            throw InvalidAddress(address);

        var addresses = await Dns.GetHostAddressesAsync(host, cancellationToken)
            .WaitAsync(cancellationToken).ConfigureAwait(false);
        ip = addresses.FirstOrDefault(ip => ip.AddressFamily == AddressFamily.InterNetwork || ip.IsIPv4MappedToIPv6)
            ?? addresses.FirstOrDefault();
        if (ip?.IsIPv4MappedToIPv6 == true)
            ip = ip.MapToIPv4();
        if (ip is null || IsWildcard(ip))
            throw new SocketException((int)SocketError.HostNotFound);
        return new IPEndPoint(ip, port);
    }

    private static IPAddress Wildcard => Socket.OSSupportsIPv6 ? IPAddress.IPv6Any : IPAddress.Any;

    private static bool IsWildcard(IPAddress ip) =>
        ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)
        || (ip.AddressFamily == AddressFamily.InterNetworkV6 && ip.ScopeId != 0
            && ip.GetAddressBytes().AsSpan().IndexOfAnyExcept((byte)0) < 0);

    private static (string Host, string Port) Split(string address)
    {
        if (address.Length == 0)
            return (string.Empty, string.Empty);

        int separator = address.LastIndexOf(':');
        if (separator < 0 || address.Contains('\0'))
            throw InvalidAddress(address);

        string host = address[..separator];
        string port = address[(separator + 1)..];
        if (host.StartsWith('[') && host.EndsWith(']'))
            host = host[1..^1];
        else if (host.Contains(':'))
            throw InvalidAddress(address);
        if (host.Contains('[') || host.Contains(']') || port.Contains('[') || port.Contains(']'))
            throw InvalidAddress(address);

        return (host, port);
    }

    private static long GetScopeId(string zone)
    {
        if (uint.TryParse(zone, NumberStyles.None, CultureInfo.InvariantCulture, out uint index))
            return index;

        var properties = NetworkInterface.GetAllNetworkInterfaces()
            .FirstOrDefault(network => network.Name == zone || network.Id == zone)?.GetIPProperties();
        return properties?.GetIPv6Properties()?.Index ?? properties?.GetIPv4Properties()?.Index ?? 0;
    }

    private static async ValueTask<int> ResolvePortAsync(string service, CancellationToken cancellationToken)
    {
        var number = service.AsSpan();
        // The default Go resolver on Linux accepts leading ASCII whitespace before a number.
        if (OperatingSystem.IsLinux())
            number = number.TrimStart(" \t\n\v\f\r");
        var digits = number;
        if (!digits.IsEmpty && digits[0] is '+' or '-')
            digits = digits[1..];
        if (digits.IndexOfAnyExceptInRange('0', '9') < 0)
        {
            // Go also treats an empty port and a bare sign as zero, without whitespace.
            if (digits.IsEmpty)
            {
                if (number.Length == service.Length)
                    return 0;
            }
            else if (int.TryParse(number, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out int port)
                     && port is >= 0 and <= ushort.MaxValue)
                return port;
            throw new FormatException($"Invalid TCP listen port '{service}'.");
        }

        if (service.Any(char.IsWhiteSpace))
            throw new FormatException($"Invalid TCP listen port '{service}'.");

        // The BCL has no service-name resolver. Read the standard TCP service names and aliases.
        string servicesPath = OperatingSystem.IsWindows()
            ? Path.Combine(Environment.SystemDirectory, "drivers", "etc", "services")
            : "/etc/services";
        try
        {
            await foreach (string line in File.ReadLinesAsync(servicesPath, cancellationToken).ConfigureAwait(false))
            {
                int comment = line.IndexOf('#');
                string[] fields = (comment < 0 ? line : line[..comment])
                    .Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (fields.Length >= 2 && fields[1].EndsWith("/tcp", StringComparison.OrdinalIgnoreCase)
                    && ushort.TryParse(fields[1].AsSpan(0, fields[1].Length - 4), NumberStyles.None, CultureInfo.InvariantCulture, out ushort port)
                    && port > 0
                    && (fields[0].Equals(service, StringComparison.OrdinalIgnoreCase)
                        || fields.Skip(2).Contains(service, StringComparer.OrdinalIgnoreCase)))
                    return port;
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            // The built-in service names also work on systems without a readable services file.
        }

        return service.ToLowerInvariant() switch
        {
            "ftp" => 21,
            "ssh" => 22,
            "telnet" => 23,
            "smtp" => 25,
            "gopher" => 70,
            "http" => 80,
            "pop3" => 110,
            "imap2" => 143,
            "imap3" => 220,
            "https" => 443,
            "submissions" => 465,
            "ftps" => 990,
            "imaps" => 993,
            "pop3s" => 995,
            _ => throw new FormatException($"Unknown TCP service '{service}'.")
        };
    }

    private static FormatException InvalidAddress(string address) => new($"Invalid TCP listen address '{address}'.");
}
