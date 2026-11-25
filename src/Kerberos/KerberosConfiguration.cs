using System.Buffers.Binary;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Net;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Smb.Kerberos;

public sealed record KerberosLibraryDefaults
{
    public const string WeakEncryptionTypes = "des-cbc-crc des-cbc-md4 des-cbc-md5 des-cbc-raw des3-cbc-raw des-hmac-sha1 arcfour-hmac-exp rc4-hmac-exp arcfour-hmac-md5-exp des";

    private static readonly IReadOnlyList<string> DefaultTypes = Array.AsReadOnly(new[]
    {
        "aes256-cts-hmac-sha1-96", "aes128-cts-hmac-sha1-96", "des3-cbc-sha1", "arcfour-hmac-md5",
        "camellia256-cts-cmac", "camellia128-cts-cmac", "des-cbc-crc", "des-cbc-md5", "des-cbc-md4"
    });

    public bool AllowWeakCrypto { get; init; }
    public bool Canonicalize { get; init; }
    public int CredentialCacheType { get; init; } = 4;
    public TimeSpan ClockSkew { get; init; } = TimeSpan.FromMinutes(5);
    public string DefaultClientKeytabName { get; init; } = $"/usr/local/var/krb5/user/{GetUserId()}/client.keytab";
    public string DefaultKeytabName { get; init; } = "/etc/krb5.keytab";
    public string DefaultRealm { get; init; } = string.Empty;
    public IReadOnlyList<string> DefaultServiceTicketEncryptionTypes { get; init; } = DefaultTypes;
    public IReadOnlyList<string> DefaultInitialTicketEncryptionTypes { get; init; } = DefaultTypes;
    public IReadOnlyList<string> PermittedEncryptionTypes { get; init; } = DefaultTypes;
    public bool DnsCanonicalizeHostname { get; init; } = true;
    public bool DnsLookupKdc { get; init; }
    public bool DnsLookupRealm { get; init; }
    public IReadOnlyList<IPAddress> ExtraAddresses { get; init; } = [];
    public bool Forwardable { get; init; }
    public bool IgnoreAcceptorHostname { get; init; }
    public bool K5LoginAuthoritative { get; init; }
    public string K5LoginDirectory { get; init; } = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    public KerberosFlags KdcDefaultOptions { get; init; } = new(0x10);
    public int KdcTimeSync { get; init; } = 1;
    public bool NoAddresses { get; init; } = true;
    public IReadOnlyList<int> PreferredPreauthenticationTypes { get; init; } = [17, 16, 15, 14];
    public bool Proxiable { get; init; }
    public bool ReverseDns { get; init; } = true;
    public int RealmTryDomains { get; init; } = -1;
    public TimeSpan RenewLifetime { get; init; }
    public int SafeChecksumType { get; init; } = 8;
    public TimeSpan TicketLifetime { get; init; } = TimeSpan.FromDays(1);
    public int UdpPreferenceLimit { get; init; } = 1465;
    public bool VerifyApplicationRequestNoFail { get; init; }

    public IReadOnlyList<EncryptionType> GetInitialTicketTypes() => ResolveEncryptionTypes(DefaultInitialTicketEncryptionTypes);
    public IReadOnlyList<EncryptionType> GetServiceTicketTypes() => ResolveEncryptionTypes(DefaultServiceTicketEncryptionTypes);
    public IReadOnlyList<EncryptionType> GetPermittedTypes() => ResolveEncryptionTypes(PermittedEncryptionTypes);

    public static IReadOnlyList<EncryptionType> ResolveEncryptionTypes(IEnumerable<string> names)
    {
        var result = new List<EncryptionType>();
        foreach (string name in names)
        {
            int type = KerberosIana.EncryptionTypeId.GetSupportedType(name);
            if (type != 0)
                result.Add((EncryptionType)type);
        }
        return result.AsReadOnly();
    }

    private static string GetUserId()
    {
        if (OperatingSystem.IsWindows())
        {
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            return identity.User?.Value ?? "0";
        }
        if (OperatingSystem.IsLinux() && File.Exists("/proc/self/status"))
        {
            try
            {
                string? line = File.ReadLines("/proc/self/status").FirstOrDefault(value => value.StartsWith("Uid:", StringComparison.Ordinal));
                if (line is not null)
                    return line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)[1];
            }
            catch (IOException)
            {
            }
        }
        return "0";
    }
}

public sealed record KerberosRealmConfiguration(string Name)
{
    public IReadOnlyList<string> Kdcs { get; init; } = [];
    public IReadOnlyList<string> AdminServers { get; init; } = [];
    public IReadOnlyList<string> PasswordServers { get; init; } = [];
    public IReadOnlyList<string> MasterKdcs { get; init; } = [];
    public string DefaultDomain { get; init; } = string.Empty;
}

public enum KerberosConfigurationError { Invalid, UnsupportedDirective }

public sealed class KerberosConfigurationException(KerberosConfigurationError kind, string message, Exception? innerException = null)
    : FormatException(message, innerException)
{
    public KerberosConfigurationError Kind { get; } = kind;
}

public sealed record KerberosConfiguration
{
    private static readonly Regex DurationParts = new(@"\G(\d+(?:\.\d*)?|\.\d+)(ns|us|µs|μs|ms|s|m|h)",
        RegexOptions.CultureInvariant);
    internal static JsonSerializerOptions JsonOptions { get; } = new() { WriteIndented = true, Converters = { new IpAddressJsonConverter() } };

    public KerberosLibraryDefaults Defaults { get; init; } = new();
    public IReadOnlyList<KerberosRealmConfiguration> Realms { get; init; } = [];
    public IReadOnlyDictionary<string, string> DomainRealms { get; init; } =
        new ReadOnlyDictionary<string, string>(new Dictionary<string, string>(StringComparer.Ordinal));
    public IReadOnlyList<KerberosEndpoint> DnsResolvers { get; init; } = [];

    public string ToJson() => JsonSerializer.Serialize(this, JsonOptions);

    public static KerberosConfiguration Load(string path) => Load(path, out _);

    public static KerberosConfiguration Load(string path, out KerberosConfigurationException? warning)
    {
        using StreamReader reader = File.OpenText(path);
        return Parse(reader, out warning);
    }

    public static KerberosConfiguration Parse(string input) => Parse(input, out _);

    public static KerberosConfiguration Parse(string input, out KerberosConfigurationException? warning)
    {
        using StringReader reader = new(input);
        return Parse(reader, out warning);
    }

    public static KerberosConfiguration Parse(TextReader reader) => Parse(reader, out _);

    /// <summary>Parses Kerberos 5 settings and reports any skipped Kerberos 4 realm directives.</summary>
    public static KerberosConfiguration Parse(TextReader reader, out KerberosConfigurationException? warning)
    {
        ArgumentNullException.ThrowIfNull(reader);
        try { return ParseCore(reader, out warning); }
        catch (Exception exception) when (exception is FormatException or OverflowException)
        {
            throw new KerberosConfigurationException(KerberosConfigurationError.Invalid, exception.Message, exception);
        }
    }

    private static KerberosConfiguration ParseCore(TextReader reader, out KerberosConfigurationException? warning)
    {
        warning = null;
        var defaults = new KerberosLibraryDefaults();
        var domainRealms = new Dictionary<string, string>(StringComparer.Ordinal);
        var realms = new List<KerberosRealmConfiguration>();
        string? section = null;
        string? realmName = null;
        List<KeyValuePair<string, string>> realmValues = [];
        int ignoredBlocks = 0;
        while (reader.ReadLine() is string line)
        {
            int comment = line.AsSpan().IndexOfAny('#', ';');
            if (comment >= 0)
                line = line[..comment];
            line = line.Trim();
            if (line.Length == 0)
                continue;
            if (line[0] == '[' && line.IndexOf(']') is int close && close > 0)
            {
                if (realmName is not null)
                    throw new FormatException("Unclosed realm configuration block.");
                section = line[1..close];
                if (section == "realms")
                    realms.Clear();
                continue;
            }
            if (section == "realms")
            {
                if (line == "}")
                {
                    if (ignoredBlocks > 0)
                    {
                        ignoredBlocks--;
                        continue;
                    }
                    if (realmName is null)
                        throw new FormatException("Unpaired realm configuration bracket.");
                    realms.Add(ParseRealm(realmName, realmValues));
                    realmValues.Clear();
                    realmName = null;
                    continue;
                }

                (string key, string value) = SplitPair(line);
                if (realmName is not null && ignoredBlocks == 0 && key.StartsWith("v4_", StringComparison.OrdinalIgnoreCase))
                    warning ??= new(KerberosConfigurationError.UnsupportedDirective, "Kerberos 4 realm directives are unsupported.");
                if (value == "{")
                {
                    if (realmName is null)
                        realmName = key;
                    else
                        ignoredBlocks++;
                }
                else if (realmName is not null && ignoredBlocks == 0)
                    realmValues.Add(new(key.ToLowerInvariant(), value));
                continue;
            }

            if (section == "libdefaults")
            {
                (string key, string value) = SplitPair(line);
                defaults = SetDefault(defaults, key.ToLowerInvariant(), value);
            }
            else if (section == "domain_realm")
            {
                (string host, string realm) = SplitPair(line);
                domainRealms[host.ToLowerInvariant()] = realm;
            }
        }

        if (realmName is not null)
            throw new FormatException("Unclosed realm configuration block.");
        return new() { Defaults = defaults, Realms = realms.AsReadOnly(), DomainRealms = new ReadOnlyDictionary<string, string>(domainRealms) };
    }

    public string ResolveRealm(string hostname)
    {
        if (hostname.EndsWith('.'))
            hostname = hostname[..^1];
        if (DomainRealms.TryGetValue(hostname, out string? exact))
            return exact;
        for (int index = hostname.IndexOf('.'); index >= 0; index = hostname.IndexOf('.', index + 1))
            if (DomainRealms.TryGetValue(hostname[index..], out string? suffix))
                return suffix;
        return string.Empty;
    }

    public async ValueTask<IReadOnlyList<KerberosEndpoint>> GetKdcEndpointsAsync(string? realm, bool tcp, CancellationToken cancellationToken = default)
    {
        realm = string.IsNullOrEmpty(realm) ? Defaults.DefaultRealm : realm;
        IReadOnlyList<string> hosts = Realms.LastOrDefault(entry => entry.Name == realm)?.Kdcs ?? [];
        if (hosts.Count > 0)
            return Shuffle(hosts, 88);
        if (!Defaults.DnsLookupKdc)
            throw new KerberosException(KerberosErrorCode.Generic, $"No KDCs defined for realm {realm}.");
        var results = await DnsServiceDiscovery.LookupAsync("kerberos", tcp, realm, DnsResolvers, cancellationToken).ConfigureAwait(false);
        if (results.Count == 0)
            throw new KerberosException(KerberosErrorCode.Generic, $"No KDC SRV records were found for realm {realm}.");
        return results;
    }

    public async ValueTask<IReadOnlyList<KerberosEndpoint>> GetPasswordEndpointsAsync(string realm, bool tcp, CancellationToken cancellationToken = default)
    {
        if (Defaults.DnsLookupKdc)
        {
            var discovered = await DnsServiceDiscovery.LookupAsync("kpasswd", tcp, realm, DnsResolvers, cancellationToken).ConfigureAwait(false);
            if (discovered.Count == 0)
                discovered = await DnsServiceDiscovery.LookupAsync("kerberos-adm", tcp, realm, DnsResolvers, cancellationToken).ConfigureAwait(false);
            if (discovered.Count > 0)
                return discovered;
        }
        else
        {
            KerberosRealmConfiguration? configured = Realms.FirstOrDefault(entry => entry.Name == realm);
            if (configured is { PasswordServers.Count: > 0 })
                return Shuffle(configured.PasswordServers, 464);
            if (configured is { AdminServers.Count: > 0 })
            {
                KerberosEndpoint[] endpoints = configured.AdminServers.Select(host => KerberosEndpoint.Parse(host, 0))
                    .Where(host => host.Port != 0).Select(host => host with { Port = 464 }).ToArray();
                if (endpoints.Length > 0)
                {
                    Random.Shared.Shuffle(endpoints);
                    return endpoints;
                }
            }
        }

        throw new KerberosException(KerberosErrorCode.Generic, $"No password servers defined for realm {realm}.");
    }

    private static KerberosEndpoint AdminPasswordEndpoint(string host) => new(KerberosEndpoint.Parse(host, 464).Host, 464);

    private static KerberosEndpoint[] Shuffle(IReadOnlyList<string> hosts, int defaultPort)
    {
        var values = hosts.Select(host => KerberosEndpoint.Parse(host, defaultPort)).ToArray();
        Random.Shared.Shuffle(values);
        return values;
    }

    private static KerberosRealmConfiguration ParseRealm(string name, List<KeyValuePair<string, string>> settings)
    {
        Dictionary<string, List<string>> servers = new(StringComparer.Ordinal);
        HashSet<string> final = new(StringComparer.Ordinal);
        string domain = string.Empty;
        foreach (var (key, value) in settings)
        {
            if (key == "default_domain")
            {
                domain = value;
                continue;
            }
            if (key is not ("kdc" or "admin_server" or "kpasswd_server" or "master_kdc") || final.Contains(key))
                continue;
            if (!servers.TryGetValue(key, out List<string>? values))
                servers[key] = values = [];
            string host = value.TrimEnd('*').TrimEnd();
            if (value.EndsWith('*'))
                final.Add(key);
            if (key == "kdc" && !host.Contains(':'))
                host += ":88";
            values.Add(host);
        }

        IReadOnlyList<string> admin = Get("admin_server");
        IReadOnlyList<string> passwords = Get("kpasswd_server");
        if (passwords.Count == 0)
            passwords = admin.Select(host => AdminPasswordEndpoint(host).ToString()).ToArray();
        return new(name)
        {
            Kdcs = Get("kdc"), AdminServers = admin, PasswordServers = passwords,
            MasterKdcs = Get("master_kdc"), DefaultDomain = domain
        };

        IReadOnlyList<string> Get(string key) => servers.TryGetValue(key, out var values) ? values.AsReadOnly() : [];
    }

    private static KerberosLibraryDefaults SetDefault(KerberosLibraryDefaults defaults, string key, string value) => key switch
    {
        "allow_weak_crypto" => defaults with { AllowWeakCrypto = ParseBool(value) },
        "canonicalize" => defaults with { Canonicalize = ParseBool(value) },
        "ccache_type" => defaults with { CredentialCacheType = ParseInt(value, 0, 4) },
        "clockskew" => defaults with { ClockSkew = ParseDuration(value) },
        "default_client_keytab_name" => defaults with { DefaultClientKeytabName = value },
        "default_keytab_name" => defaults with { DefaultKeytabName = value },
        "default_realm" => defaults with { DefaultRealm = value },
        "default_tgs_enctypes" => defaults with { DefaultServiceTicketEncryptionTypes = SplitFields(value) },
        "default_tkt_enctypes" => defaults with { DefaultInitialTicketEncryptionTypes = SplitFields(value) },
        "dns_canonicalize_hostname" => defaults with { DnsCanonicalizeHostname = ParseBool(value) },
        "dns_lookup_kdc" => defaults with { DnsLookupKdc = ParseBool(value) },
        "dns_lookup_realm" => defaults with { DnsLookupRealm = ParseBool(value) },
        "extra_addresses" => defaults with { ExtraAddresses = [..defaults.ExtraAddresses, ..value.Split(',').Select(ToIpAddress).OfType<IPAddress>()] },
        "forwardable" => defaults with { Forwardable = ParseBool(value) },
        "ignore_acceptor_hostname" => defaults with { IgnoreAcceptorHostname = ParseBool(value) },
        "k5login_authoritative" => defaults with { K5LoginAuthoritative = ParseBool(value) },
        "k5login_directory" => defaults with { K5LoginDirectory = value },
        "kdc_default_options" => defaults with { KdcDefaultOptions = ParseOptions(value) },
        "kdc_timesync" => defaults with { KdcTimeSync = ParseInt(value, 0) },
        "noaddresses" => defaults with { NoAddresses = ParseBool(value) },
        "permitted_enctypes" => defaults with { PermittedEncryptionTypes = SplitFields(value) },
        "preferred_preauth_types" => defaults with { PreferredPreauthenticationTypes = value.Split(',').Select(part => ParseInt(part)).ToArray() },
        "proxiable" => defaults with { Proxiable = ParseBool(value) },
        "rdns" => defaults with { ReverseDns = ParseBool(value) },
        "realm_try_domains" => defaults with { RealmTryDomains = ParseInt(value, -1) },
        "renew_lifetime" => defaults with { RenewLifetime = ParseDuration(value) },
        "safe_checksum_type" => defaults with { SafeChecksumType = ParseInt(value, 0) },
        "ticket_lifetime" => defaults with { TicketLifetime = ParseDuration(value) },
        "udp_preference_limit" => defaults with { UdpPreferenceLimit = ParseInt(value, 0, 32700) },
        "verify_ap_req_nofail" => defaults with { VerifyApplicationRequestNoFail = ParseBool(value) },
        _ => defaults
    };

    public static TimeSpan ParseDuration(string value)
    {
        value = value.Trim().Replace(" ", string.Empty, StringComparison.Ordinal);
        if (uint.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out uint seconds))
            return TimeSpan.FromSeconds(seconds);
        if (value.Contains(':'))
        {
            string[] fields = value.Split(':');
            if (fields.Length is not (2 or 3))
                throw new FormatException($"Invalid Kerberos duration {value}.");
            TimeSpan duration = TimeSpan.FromHours(ParseInt(fields[0], short.MinValue, short.MaxValue))
                + TimeSpan.FromMinutes(ParseInt(fields[1], short.MinValue, short.MaxValue));
            return fields.Length == 2 ? duration : duration + TimeSpan.FromSeconds(ParseInt(fields[2], short.MinValue, short.MaxValue));
        }

        TimeSpan total = TimeSpan.Zero;
        int day = value.IndexOf('d');
        if (day >= 0)
        {
            total = TimeSpan.FromDays(uint.Parse(value.AsSpan(0, day), NumberStyles.None, CultureInfo.InvariantCulture));
            value = value[(day + 1)..];
            if (value.Length == 0)
                return total;
        }

        bool negate = value.StartsWith('-');
        if (negate || value.StartsWith('+'))
            value = value[1..];
        decimal ticks = 0;
        int end = 0;
        foreach (Match match in DurationParts.Matches(value))
        {
            decimal count = decimal.Parse(match.Groups[1].Value, CultureInfo.InvariantCulture);
            decimal multiplier = match.Groups[2].Value switch
            {
                "h" => TimeSpan.TicksPerHour, "m" => TimeSpan.TicksPerMinute, "s" => TimeSpan.TicksPerSecond,
                "ms" => TimeSpan.TicksPerMillisecond, "ns" => 0.01m, _ => TimeSpan.TicksPerMicrosecond
            };
            ticks += count * multiplier;
            end = match.Index + match.Length;
        }
        if (end != value.Length || end == 0)
            throw new FormatException($"Invalid Kerberos duration {value}.");
        return total + TimeSpan.FromTicks((long)(negate ? -ticks : ticks));
    }

    private static (string Key, string Value) SplitPair(string line)
    {
        int equals = line.IndexOf('=');
        if (equals < 0)
            throw new FormatException($"Invalid Kerberos configuration line {line}.");
        ReadOnlySpan<char> value = line.AsSpan(equals + 1);
        int next = value.IndexOf('=');
        if (next >= 0)
            value = value[..next];
        return (line[..equals].Trim(), value.Trim().ToString());
    }

    private static string[] SplitFields(string input) => input.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);

    private static bool ParseBool(string input) => input switch
    {
        "true" or "TRUE" or "True" or "1" or "t" or "T" => true,
        "false" or "FALSE" or "False" or "0" or "f" or "F" => false,
        _ when input.Equals("yes", StringComparison.OrdinalIgnoreCase) || input.Equals("y", StringComparison.OrdinalIgnoreCase) => true,
        _ when input.Equals("no", StringComparison.OrdinalIgnoreCase) || input.Equals("n", StringComparison.OrdinalIgnoreCase) => false,
        _ => throw new FormatException($"Invalid Kerberos boolean value {input}.")
    };

    private static int ParseInt(string input, int min = int.MinValue, int max = int.MaxValue)
    {
        if (!int.TryParse(input, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out int value) || value < min || value > max)
            throw new FormatException($"Invalid Kerberos number {input}.");
        return value;
    }

    private static IPAddress? ToIpAddress(string text) => IPAddress.TryParse(text, out IPAddress? address) ? address : null;

    private static KerberosFlags ParseOptions(string value)
    {
        byte[] input = Convert.FromHexString(value.Replace("0x", string.Empty, StringComparison.Ordinal));
        Span<byte> flags = stackalloc byte[4];
        flags.Clear();
        input.AsSpan(0, Math.Min(input.Length, 4)).CopyTo(flags);
        return new(BinaryPrimitives.ReadUInt32BigEndian(flags));
    }

    private sealed class IpAddressJsonConverter : JsonConverter<IPAddress>
    {
        public override IPAddress Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
            => IPAddress.Parse(reader.GetString() ?? string.Empty);

        public override void Write(Utf8JsonWriter writer, IPAddress value, JsonSerializerOptions options)
            => writer.WriteStringValue(value.ToString());
    }
}

public sealed record KerberosEndpoint(string Host, int Port)
{
    public static KerberosEndpoint Parse(string endpoint, int defaultPort)
    {
        if (endpoint.Length == 0)
            throw new FormatException("An endpoint must specify a hostname.");
        if (endpoint[0] == '[')
        {
            int end = endpoint.IndexOf(']');
            if (end < 0)
                throw new FormatException($"Invalid Kerberos endpoint {endpoint}.");
            if (end + 1 == endpoint.Length)
                return new(endpoint[1..end], defaultPort);
            if (endpoint[end + 1] == ':')
                return new(endpoint[1..end], ParsePort(endpoint[(end + 2)..]));
            throw new FormatException($"Invalid Kerberos endpoint {endpoint}.");
        }

        int colon = endpoint.IndexOf(':');
        if (colon < 0 || endpoint.IndexOf(':', colon + 1) >= 0)
            return new(endpoint, defaultPort);
        return new(endpoint[..colon], ParsePort(endpoint[(colon + 1)..]));
    }

    private static int ParsePort(string port)
        => ushort.TryParse(port, NumberStyles.None, CultureInfo.InvariantCulture, out ushort value) && value != 0
            ? value : throw new FormatException($"Invalid Kerberos endpoint port {port}.");

    public override string ToString() => Host.Contains(':') ? $"[{Host}]:{Port}" : $"{Host}:{Port}";
}
