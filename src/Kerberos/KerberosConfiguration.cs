using System.Collections.ObjectModel;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Security.Principal;
using System.Text;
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
    private static readonly (string Id, string Home) CurrentUser = GetCurrentUser();

    private static readonly HashSet<string> WeakEncryptionTypeNames = new HashSet<string>(WeakEncryptionTypes.Split(' '), StringComparer.Ordinal);

    private readonly bool _hasServiceTicketEncryptionTypeIds;
    private readonly bool _hasInitialTicketEncryptionTypeIds;
    private readonly bool _hasPermittedEncryptionTypeIds;

    private long? ClockSkewNanoseconds { get; init; }
    private long? RenewLifetimeNanoseconds { get; init; }
    private long? TicketLifetimeNanoseconds { get; init; }

    public bool AllowWeakCrypto { get; init; }
    public bool Canonicalize { get; init; }
    public int CredentialCacheType { get; init; } = 4;
    public TimeSpan ClockSkew
    {
        get;
        init
        {
            field = value;
            ClockSkewNanoseconds = null;
        }
    } = TimeSpan.FromMinutes(5);
    public string DefaultClientKeytabName { get; init; } = $"/usr/local/var/krb5/user/{CurrentUser.Id}/client.keytab";
    public string DefaultKeytabName { get; init; } = "/etc/krb5.keytab";
    public string DefaultRealm { get; init; } = string.Empty;
    public IReadOnlyList<string> DefaultServiceTicketEncryptionTypes { get; init; } = DefaultTypes;
    public IReadOnlyList<string> DefaultInitialTicketEncryptionTypes { get; init; } = DefaultTypes;
    public IReadOnlyList<string> PermittedEncryptionTypes { get; init; } = DefaultTypes;

    /// <summary>Gets the service ticket encryption type IDs in preference order.</summary>
    /// <remarks>By default the IDs follow the corresponding names. An explicit value, including null or an empty list, is independent of the names.</remarks>
    public IReadOnlyList<EncryptionType>? DefaultServiceTicketEncryptionTypeIds
    {
        get => _hasServiceTicketEncryptionTypeIds ? field : ResolveConfigurationEncryptionTypeIds(DefaultServiceTicketEncryptionTypes);
        init
        {
            field = SnapshotEncryptionTypeIds(value);
            _hasServiceTicketEncryptionTypeIds = true;
        }
    }

    /// <summary>Gets the initial ticket encryption type IDs in preference order.</summary>
    /// <remarks>By default the IDs follow the corresponding names. An explicit value, including null or an empty list, is independent of the names.</remarks>
    public IReadOnlyList<EncryptionType>? DefaultInitialTicketEncryptionTypeIds
    {
        get => _hasInitialTicketEncryptionTypeIds ? field : ResolveConfigurationEncryptionTypeIds(DefaultInitialTicketEncryptionTypes);
        init
        {
            field = SnapshotEncryptionTypeIds(value);
            _hasInitialTicketEncryptionTypeIds = true;
        }
    }

    /// <summary>Gets the permitted encryption type IDs in configuration order.</summary>
    /// <remarks>By default the IDs follow the corresponding names. An explicit value, including null or an empty list, is independent of the names.</remarks>
    public IReadOnlyList<EncryptionType>? PermittedEncryptionTypeIds
    {
        get => _hasPermittedEncryptionTypeIds ? field : ResolveConfigurationEncryptionTypeIds(PermittedEncryptionTypes);
        init
        {
            field = SnapshotEncryptionTypeIds(value);
            _hasPermittedEncryptionTypeIds = true;
        }
    }

    public bool DnsCanonicalizeHostname { get; init; } = true;
    public bool DnsLookupKdc { get; init; }
    public bool DnsLookupRealm { get; init; }

    /// <summary>Gets the configured extra addresses, or an empty list when unspecified.</summary>
    /// <remarks>Assign null for a null JSON value, or an empty list for an empty JSON array.</remarks>
    [AllowNull]
    public IReadOnlyList<IPAddress> ExtraAddresses
    {
        get => ExtraAddressesForJson ?? [];
        init => ExtraAddressesForJson = value;
    }

    internal IReadOnlyList<IPAddress>? ExtraAddressesForJson { get; private init; }

    public bool Forwardable { get; init; }
    public bool IgnoreAcceptorHostname { get; init; }
    public bool K5LoginAuthoritative { get; init; }
    public string K5LoginDirectory { get; init; } = CurrentUser.Home;
    public KerberosFlags KdcDefaultOptions
    {
        get;
        init
        {
            field = value;
            KdcDefaultOptionByteCount = null;
        }
    } = new KerberosFlags(0x10);
    public int KdcTimeSync { get; init; } = 1;
    public bool NoAddresses { get; init; } = true;
    public IReadOnlyList<int> PreferredPreauthenticationTypes { get; init; } = [17, 16, 15, 14];
    public bool Proxiable { get; init; }
    public bool ReverseDns { get; init; } = true;
    public int RealmTryDomains { get; init; } = -1;
    public TimeSpan RenewLifetime
    {
        get;
        init
        {
            field = value;
            RenewLifetimeNanoseconds = null;
        }
    }
    public int SafeChecksumType { get; init; } = 8;
    public TimeSpan TicketLifetime
    {
        get;
        init
        {
            field = value;
            TicketLifetimeNanoseconds = null;
        }
    } = TimeSpan.FromDays(1);
    public int UdpPreferenceLimit { get; init; } = 1465;
    public bool VerifyApplicationRequestNoFail { get; init; }
    internal int? KdcDefaultOptionByteCount { get; init; }

    // Exact durations can have a nonzero sign with zero whole ticks. For TimeSpan assignments, use the tick sign.
    internal int RenewLifetimeSign => Math.Sign(RenewLifetimeNanoseconds ?? RenewLifetime.Ticks);

    internal TimeSpan TicketLifetimeForRequest => FloorLifetimeToTick(TicketLifetime, TicketLifetimeNanoseconds);
    internal TimeSpan RenewLifetimeForRequest => FloorLifetimeToTick(RenewLifetime, RenewLifetimeNanoseconds);

    /// <summary>Returns the exact clock skew in signed nanoseconds.</summary>
    /// <exception cref="OverflowException">The clock skew exceeds the signed 64-bit nanosecond range.</exception>
    public long GetClockSkewNanoseconds() => ClockSkewNanoseconds ?? ToNanoseconds(ClockSkew);

    /// <summary>Returns a copy with the specified exact clock skew. The TimeSpan view truncates toward zero.</summary>
    public KerberosLibraryDefaults WithClockSkewNanoseconds(long nanoseconds) =>
        this with { ClockSkew = FromNanoseconds(nanoseconds), ClockSkewNanoseconds = nanoseconds };

    /// <summary>Returns the exact renewal lifetime in signed nanoseconds.</summary>
    /// <exception cref="OverflowException">The renewal lifetime exceeds the signed 64-bit nanosecond range.</exception>
    public long GetRenewLifetimeNanoseconds() => RenewLifetimeNanoseconds ?? ToNanoseconds(RenewLifetime);

    /// <summary>Returns a copy with the specified exact renewal lifetime. The TimeSpan view truncates toward zero.</summary>
    public KerberosLibraryDefaults WithRenewLifetimeNanoseconds(long nanoseconds) =>
        this with { RenewLifetime = FromNanoseconds(nanoseconds), RenewLifetimeNanoseconds = nanoseconds };

    /// <summary>Returns the exact ticket lifetime in signed nanoseconds.</summary>
    /// <exception cref="OverflowException">The ticket lifetime exceeds the signed 64-bit nanosecond range.</exception>
    public long GetTicketLifetimeNanoseconds() => TicketLifetimeNanoseconds ?? ToNanoseconds(TicketLifetime);

    /// <summary>Returns a copy with the specified exact ticket lifetime. The TimeSpan view truncates toward zero.</summary>
    public KerberosLibraryDefaults WithTicketLifetimeNanoseconds(long nanoseconds) =>
        this with { TicketLifetime = FromNanoseconds(nanoseconds), TicketLifetimeNanoseconds = nanoseconds };

    public IReadOnlyList<EncryptionType> GetInitialTicketTypes() => DefaultInitialTicketEncryptionTypeIds ?? [];
    public IReadOnlyList<EncryptionType> GetServiceTicketTypes() => DefaultServiceTicketEncryptionTypeIds ?? [];
    public IReadOnlyList<EncryptionType> GetPermittedTypes() => PermittedEncryptionTypeIds ?? [];

    public static IReadOnlyList<EncryptionType> ResolveEncryptionTypes(IEnumerable<string> names)
    {
        var result = new List<EncryptionType>();
        foreach (var name in names)
        {
            var type = KerberosIana.EncryptionTypeId.GetSupportedType(name);
            if (type != 0)
                result.Add((EncryptionType)type);
        }
        return result.AsReadOnly();
    }

    internal static TimeSpan FromNanoseconds(long nanoseconds) => TimeSpan.FromTicks(nanoseconds / TimeSpan.NanosecondsPerTick);

    // Rounding down preserves the exact deadline's whole second when added to a tick-aligned clock.
    private static TimeSpan FloorLifetimeToTick(TimeSpan lifetime, long? nanoseconds)
        => nanoseconds is long exact && exact % TimeSpan.NanosecondsPerTick < 0
            ? TimeSpan.FromTicks(lifetime.Ticks - 1)
            : lifetime;

    private static long ToNanoseconds(TimeSpan duration) => checked(duration.Ticks * TimeSpan.NanosecondsPerTick);

    private IReadOnlyList<EncryptionType>? ResolveConfigurationEncryptionTypeIds(IReadOnlyList<string> names)
    {
        var ids = ResolveEncryptionTypes(AllowWeakCrypto ? names : names.Where(name => !WeakEncryptionTypeNames.Contains(name)));
        return ids.Count == 0 ? null : ids;
    }

    private static IReadOnlyList<EncryptionType>? SnapshotEncryptionTypeIds(IReadOnlyList<EncryptionType>? ids) =>
        ids is null ? null : Array.AsReadOnly(ids.ToArray());

    private static (string Id, string Home) GetCurrentUser()
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (OperatingSystem.IsWindows())
        {
            using var identity = WindowsIdentity.GetCurrent();
            return (identity.User?.Value ?? "0", home);
        }

        var id = "0";
        if (OperatingSystem.IsLinux())
        {
            try
            {
                var line = File.ReadLines("/proc/self/status").FirstOrDefault(value => value.StartsWith("Uid:", StringComparison.Ordinal));
                if (line is not null)
                {
                    id = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)[1];
                    foreach (var account in File.ReadLines("/etc/passwd"))
                    {
                        var fields = account.Split(':');
                        if (fields.Length >= 6 && fields[2] == id)
                            return (id, fields[5]);
                    }
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
            }
        }
        return (id, home);
    }
}

public sealed record KerberosRealmConfiguration
{
    private EndpointOrder _kdcs = EndpointOrder.Unspecified;
    private EndpointOrder _passwordServers = EndpointOrder.Unspecified;

    public string Name { get; init; }

    /// <summary>Gets the configured KDCs, or an empty list when unspecified.</summary>
    /// <remarks>Assign null for a null JSON value, or an empty list for an empty JSON array.</remarks>
    [AllowNull]
    public IReadOnlyList<string> Kdcs
    {
        get => Volatile.Read(ref _kdcs).Hosts;
        init => _kdcs = value is null ? EndpointOrder.Unspecified : new EndpointOrder(value);
    }

    /// <summary>Gets the configured admin servers, or an empty list when unspecified.</summary>
    /// <remarks>Assign null for a null JSON value, or an empty list for an empty JSON array.</remarks>
    [AllowNull]
    public IReadOnlyList<string> AdminServers
    {
        get => AdminServersForJson ?? [];
        init => AdminServersForJson = value;
    }

    /// <summary>Gets the configured password servers, or an empty list when unspecified.</summary>
    /// <remarks>Assign null for a null JSON value, or an empty list for an empty JSON array.</remarks>
    [AllowNull]
    public IReadOnlyList<string> PasswordServers
    {
        get => Volatile.Read(ref _passwordServers).Hosts;
        init => _passwordServers = value is null ? EndpointOrder.Unspecified : new EndpointOrder(value);
    }

    /// <summary>Gets the configured master KDCs, or an empty list when unspecified.</summary>
    /// <remarks>Assign null for a null JSON value, or an empty list for an empty JSON array.</remarks>
    [AllowNull]
    public IReadOnlyList<string> MasterKdcs
    {
        get => MasterKdcsForJson ?? [];
        init => MasterKdcsForJson = value;
    }

    public string DefaultDomain { get; init; } = string.Empty;

    internal IReadOnlyList<string>? KdcsForJson => Volatile.Read(ref _kdcs).HostsForJson;
    internal IReadOnlyList<string>? AdminServersForJson { get; private init; }
    internal IReadOnlyList<string>? PasswordServersForJson => Volatile.Read(ref _passwordServers).HostsForJson;
    internal IReadOnlyList<string>? MasterKdcsForJson { get; private init; }

    // The Go parser's fallback splits the admin server at its first colon, even for IPv6.
    internal IReadOnlyList<string>? ParsedPasswordServerHosts
    {
        init => _passwordServers = _passwordServers with { RawHosts = value };
    }

    public KerberosRealmConfiguration(string Name)
    {
        this.Name = Name;
    }

    public void Deconstruct(out string Name)
    {
        Name = this.Name;
    }

    internal KerberosEndpoint[]? OrderKdcs() => OrderEndpoints(ref _kdcs, static host => KerberosEndpoint.Parse(host.TrimEnd(), 88));
    internal string[]? OrderKdcHosts() => OrderEndpoints(ref _kdcs, static host => host);
    internal KerberosEndpoint[]? OrderPasswordServers()
        => OrderEndpoints(ref _passwordServers, static host => KerberosEndpoint.Parse(host.TrimEnd(), 464));
    internal string[]? OrderPasswordHosts() => OrderEndpoints(ref _passwordServers, static host => host, useRawHosts: true);

    private static T[]? OrderEndpoints<T>(ref EndpointOrder current, Func<string, T> mapHost, bool useRawHosts = false)
    {
        var order = Volatile.Read(ref current);
        var lookupHosts = useRawHosts ? order.RawHosts ?? order.Hosts : order.Hosts;
        var count = order.Hosts.Count;
        if (count == 0)
            return null;
        if (count == 1)
            return [mapHost(lookupHosts[0])];

        var indices = Enumerable.Range(0, count).ToArray();
        Random.Shared.Shuffle(indices);
        var endpoints = new T[count];
        var hosts = new string[count];
        var rawHosts = order.RawHosts is null ? null : new string[count];
        for (var index = 0; index < count; index++)
        {
            var preferenceIndex = indices[index];
            var storedIndex = count - 1 - preferenceIndex;
            endpoints[preferenceIndex] = mapHost(lookupHosts[index]);
            hosts[storedIndex] = order.Hosts[index];
            if (rawHosts is not null)
                rawHosts[storedIndex] = order.RawHosts![index];
        }

        // Publish a complete reverse preference order for readers and record copies.
        Volatile.Write(ref current, order with { Hosts = Array.AsReadOnly(hosts), RawHosts = rawHosts });
        return endpoints;
    }

    private sealed record EndpointOrder
    {
        internal static readonly EndpointOrder Unspecified = new EndpointOrder(Source: null);

        public IReadOnlyList<string>? Source { get; init; }
        internal IReadOnlyList<string> Hosts { get; init; }
        internal IReadOnlyList<string>? RawHosts { get; init; }
        internal IReadOnlyList<string>? HostsForJson => Source is null ? null : RawHosts ?? Hosts;

        public EndpointOrder(IReadOnlyList<string>? Source)
        {
            this.Source = Source;
            this.Hosts = Source is null ? [] : Array.AsReadOnly(Source.ToArray());
        }

        public void Deconstruct(out IReadOnlyList<string>? Source)
        {
            Source = this.Source;
        }

        // Lookups change the preference order while a realm may be in a hash collection.
        public bool Equals(EndpointOrder? other) => other is not null &&
            EqualityComparer<IReadOnlyList<string>>.Default.Equals(Source, other.Source);

        public override int GetHashCode() => Source?.GetHashCode() ?? 0;
    }
}

public enum KerberosConfigurationError { Invalid, UnsupportedDirective }

public sealed class KerberosConfigurationException
    : FormatException
{
    internal const string InvalidPrefix = "invalid krb5 config ";

    public KerberosConfigurationError Kind { get; }

    public KerberosConfigurationException(KerberosConfigurationError kind, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        Kind = kind;
    }

    /// <summary>Creates an invalid configuration exception with the given message or invariant composite format.</summary>
    public static KerberosConfigurationException CreateInvalid(string format, params object?[] arguments) => new KerberosConfigurationException(KerberosConfigurationError.Invalid, InvalidPrefix + (arguments.Length == 0 ? format : string.Format(CultureInfo.InvariantCulture, format, arguments)));
}

public sealed partial record KerberosConfiguration
{
    private const int MaxScanLineBytes = 64 * 1024;
    private const string LegacyRealmWarning = "v4 configurations are not supported";
    private static readonly Regex DurationParts = new Regex(@"\G([0-9]+(?:\.[0-9]*)?|\.[0-9]+)(ns|us|µs|μs|ms|s|m|h)", RegexOptions.CultureInvariant);

    private static readonly IReadOnlyDictionary<string, string> EmptyDomainRealms =
        new ReadOnlyDictionary<string, string>(new Dictionary<string, string>(StringComparer.Ordinal));

    private KerberosLibraryDefaults _defaults = new KerberosLibraryDefaults();
    private IReadOnlyList<KerberosRealmConfiguration>? _realms;
    private IReadOnlyDictionary<string, string>? _domainRealms = EmptyDomainRealms;
    internal static JsonSerializerOptions JsonOptions { get; } = new JsonSerializerOptions { WriteIndented = true, Converters = { new IpAddressJsonConverter() } };

    public KerberosLibraryDefaults Defaults
    {
        get => Volatile.Read(ref _defaults);
        init => _defaults = value;
    }

    /// <summary>Gets the configured realms, using an empty list for a nil realm list.</summary>
    /// <remarks>Assign null to represent a nil list in <see cref="ToJson"/>.</remarks>
    [System.Diagnostics.CodeAnalysis.AllowNull]
    public IReadOnlyList<KerberosRealmConfiguration> Realms
    {
        get => Volatile.Read(ref _realms) ?? [];
        init => _realms = value;
    }

    /// <summary>Gets the host and domain mappings, using an empty dictionary for a nil map.</summary>
    /// <remarks>Assign null to represent a nil map in <see cref="ToJson"/>.</remarks>
    [System.Diagnostics.CodeAnalysis.AllowNull]
    public IReadOnlyDictionary<string, string> DomainRealms
    {
        get => Volatile.Read(ref _domainRealms) ?? EmptyDomainRealms;
        init => _domainRealms = value;
    }

    public IReadOnlyList<KerberosEndpoint> DnsResolvers { get; init; } = [];

    /// <summary>Replaces the library defaults on this configuration.</summary>
    public void SetDefaults(KerberosLibraryDefaults defaults)
    {
        ArgumentNullException.ThrowIfNull(defaults);
        Volatile.Write(ref _defaults, defaults);
    }

    /// <summary>Replaces the realms on this configuration.</summary>
    /// <remarks>The read-only snapshot preserves order and duplicate names. Null serializes as null and an empty sequence as [].</remarks>
    public void SetRealms(IEnumerable<KerberosRealmConfiguration>? realms)
    {
        Volatile.Write(ref _realms, realms is null ? null : Array.AsReadOnly(realms.ToArray()));
    }

    /// <summary>Replaces the host and domain mappings on this configuration.</summary>
    /// <remarks>The read-only snapshot uses verbatim keys with ordinal comparison. Null serializes as null and an empty sequence as {}.</remarks>
    public void SetDomainRealms(IEnumerable<KeyValuePair<string, string>>? mappings)
    {
        Volatile.Write(ref _domainRealms, mappings is null ? null :
            new ReadOnlyDictionary<string, string>(new Dictionary<string, string>(mappings, StringComparer.Ordinal)));
    }

    /// <summary>Sets the default realm on this configuration. An empty name clears it.</summary>
    public void SetDefaultRealm(string realm)
    {
        ArgumentNullException.ThrowIfNull(realm);
        KerberosLibraryDefaults current;
        KerberosLibraryDefaults updated;
        do
        {
            current = Defaults;
            updated = current with { DefaultRealm = realm };
        }
        while (!ReferenceEquals(Interlocked.CompareExchange(ref _defaults, updated, current), current));
    }

    /// <summary>Adds or replaces a host or domain mapping on this configuration.</summary>
    /// <remarks>The published map is read-only and uses ordinal comparison. The supplied key is used verbatim.</remarks>
    public void SetDomainRealm(string hostOrDomain, string realm)
    {
        ArgumentNullException.ThrowIfNull(hostOrDomain);
        ArgumentNullException.ThrowIfNull(realm);
        IReadOnlyDictionary<string, string>? current;
        IReadOnlyDictionary<string, string> updated;
        do
        {
            current = Volatile.Read(ref _domainRealms);
            var entries = new Dictionary<string, string>(current ?? EmptyDomainRealms, StringComparer.Ordinal) { [hostOrDomain] = realm };
            updated = new ReadOnlyDictionary<string, string>(entries);
        }
        while (Interlocked.CompareExchange(ref _domainRealms, updated, current) != current);
    }

    /// <summary>Replaces the realm at the specified zero-based index on this configuration.</summary>
    /// <remarks>Use a record <c>with</c> expression to edit the realm's name or settings before replacing it.</remarks>
    public void ReplaceRealm(int index, KerberosRealmConfiguration realm)
    {
        ArgumentNullException.ThrowIfNull(realm);
        IReadOnlyList<KerberosRealmConfiguration> current;
        IReadOnlyList<KerberosRealmConfiguration> updated;
        do
        {
            current = Realms;
            ArgumentOutOfRangeException.ThrowIfNegative(index);
            ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(index, current.Count);
            var entries = current.ToArray();
            entries[index] = realm;
            updated = Array.AsReadOnly(entries);
        }
        while (Interlocked.CompareExchange(ref _realms, updated, current) != current);
    }

    public static KerberosConfiguration Load(string path) => Load(path, out _);

    /// <summary>Loads a configuration and reports any unsupported Kerberos 4 realm directives.</summary>
    /// <remarks>File-open failures use standard .NET exceptions. Once open, the file uses the reader's scan rules.</remarks>
    public static KerberosConfiguration Load(string path, out KerberosConfigurationException? warning)
    {
        using var reader = new StreamReader(path, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        // StreamReader switches to UTF-8 with a preamble when it consumes a UTF-8 BOM.
        // Restore that character for the parser and keep automatic UTF-16/UTF-32 decoding.
        try { _ = reader.Peek(); }
        catch (IOException)
        {
            warning = null;
            return new KerberosConfiguration();
        }
        var encoding = reader.CurrentEncoding;
        var hasUtf8Bom = encoding.CodePage == Encoding.UTF8.CodePage && !encoding.Preamble.IsEmpty;
        return ParseTokens(ReadLines(reader, hasUtf8Bom), out warning);
    }

    public static KerberosConfiguration Parse(string input) => Parse(input, out _);

    public static KerberosConfiguration Parse(string input, out KerberosConfigurationException? warning)
    {
        using StringReader reader = new StringReader(input);
        return Parse(reader, out warning);
    }

    public static KerberosConfiguration Parse(TextReader reader) => Parse(reader, out _);

    /// <summary>Parses Kerberos 5 settings and reports any unsupported Kerberos 4 realm directives.</summary>
    /// <remarks>
    /// Lines split at LF and may end in CRLF. Scanning stops when an input line fills 64 KiB of UTF-8
    /// without an LF or when a read throws <see cref="IOException"/>. An already-read trailing line
    /// below the byte limit is used if the reader ends or fails. A reader that supplies only
    /// <see cref="TextReader.ReadLine()"/> supplies pre-split lines subject to the content byte limit.
    /// </remarks>
    /// <exception cref="KerberosConfigurationException">The scanned configuration is invalid.</exception>
    public static KerberosConfiguration Parse(TextReader reader, out KerberosConfigurationException? warning)
    {
        ArgumentNullException.ThrowIfNull(reader);
        return ParseTokens(ReadLines(reader), out warning);
    }

    /// <summary>Parses tokens supplied by a caller-defined scanner.</summary>
    public static KerberosConfiguration ParseTokens(IEnumerable<string> tokens) => ParseTokens(tokens, out _);

    /// <summary>Parses tokens supplied by a caller-defined scanner and reports any unsupported Kerberos 4 realm directives.</summary>
    /// <remarks>Each token is processed as one scanner result. The sequence controls token boundaries, size limits, and when scanning ends.</remarks>
    /// <exception cref="KerberosConfigurationException">The supplied configuration is invalid.</exception>
    public static KerberosConfiguration ParseTokens(IEnumerable<string> tokens, out KerberosConfigurationException? warning)
    {
        ArgumentNullException.ThrowIfNull(tokens);
        return ParseCore(tokens, out warning);
    }

    public string ResolveRealm(string hostname)
    {
        var mappings = DomainRealms;
        if (hostname.EndsWith('.'))
            hostname = hostname[..^1];
        if (mappings.TryGetValue(hostname, out var exact))
            return exact;
        for (var index = hostname.IndexOf('.'); index >= 0; index = hostname.IndexOf('.', index + 1))
            if (mappings.TryGetValue(hostname[index..], out var suffix))
                return suffix;
        return string.Empty;
    }

    /// <summary>Returns KDC strings in preference order, preserving their configured spelling.</summary>
    /// <remarks>A null or empty realm uses the default realm. The last matching realm's KDCs take precedence over DNS.</remarks>
    /// <exception cref="KerberosException">No KDCs are configured and DNS discovery is disabled or fails.</exception>
    public async ValueTask<IReadOnlyList<string>> GetKdcHostsAsync(string? realm, bool tcp, CancellationToken cancellationToken = default)
    {
        var defaults = Defaults;
        realm = string.IsNullOrEmpty(realm) ? defaults.DefaultRealm : realm;
        if (Realms.LastOrDefault(entry => entry.Name == realm)?.OrderKdcHosts() is { } hosts)
            return hosts;
        if (!defaults.DnsLookupKdc)
            throw new KerberosException(KerberosErrorCode.Generic, $"no KDCs defined in configuration for realm {realm}");
        return await DnsServiceDiscovery.LookupHostsAsync("kerberos", tcp, realm, DnsResolvers, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Returns password server strings in preference order, preserving their configured spelling.</summary>
    /// <remarks>When DNS discovery is disabled, the first matching realm supplies password servers or admin hosts with port 464.</remarks>
    /// <exception cref="KerberosException">DNS discovery fails or the selected configuration supplies no servers.</exception>
    public async ValueTask<IReadOnlyList<string>> GetPasswordHostsAsync(string realm, bool tcp, CancellationToken cancellationToken = default)
    {
        if (Defaults.DnsLookupKdc)
            return await DnsServiceDiscovery.LookupHostsAsync("kpasswd", tcp, realm, DnsResolvers, cancellationToken).ConfigureAwait(false);

        if (Realms.FirstOrDefault(entry => entry.Name == realm) is { } configured)
        {
            if (configured.OrderPasswordHosts() is { } hosts)
                return hosts;

            List<string> adminHosts = [];
            foreach (var endpoint in configured.AdminServers)
                if (TryGetAdminHost(endpoint, out var host))
                    adminHosts.Add(host.ToString() + ":464");
            if (adminHosts.Count > 0)
            {
                var ordered = adminHosts.ToArray();
                Random.Shared.Shuffle(ordered);
                return ordered;
            }
        }

        throw new KerberosException(KerberosErrorCode.Generic, $"no kpasswd or kadmin defined in configuration for realm {realm}");
    }

    public async ValueTask<IReadOnlyList<KerberosEndpoint>> GetKdcEndpointsAsync(string? realm, bool tcp, CancellationToken cancellationToken = default)
    {
        realm = string.IsNullOrEmpty(realm) ? Defaults.DefaultRealm : realm;
        if (Realms.LastOrDefault(entry => entry.Name == realm)?.OrderKdcs() is { } endpoints)
            return endpoints;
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
            // The reference resolver reports both NODATA and NXDOMAIN as lookup failures.
            return await DnsServiceDiscovery.LookupAsync("kpasswd", tcp, realm, DnsResolvers, cancellationToken,
                requireRecords: true).ConfigureAwait(false);
        }
        if (Realms.FirstOrDefault(entry => entry.Name == realm) is { } configured)
        {
            if (configured.OrderPasswordServers() is { } passwordEndpoints)
                return passwordEndpoints;
            List<KerberosEndpoint> adminEndpoints = [];
            foreach (var endpoint in configured.AdminServers)
            {
                if (TryGetAdminHost(endpoint, out var host) && !host.IsEmpty)
                    adminEndpoints.Add(new KerberosEndpoint(host.ToString(), 464));
            }
            if (adminEndpoints.Count > 0)
            {
                var ordered = adminEndpoints.ToArray();
                Random.Shared.Shuffle(ordered);
                return ordered;
            }
        }

        throw new KerberosException(KerberosErrorCode.Generic, $"No password servers defined for realm {realm}.");
    }

    public static TimeSpan ParseDuration(string value) => KerberosLibraryDefaults.FromNanoseconds(ParseDurationNanoseconds(value));

    private static IEnumerable<string> ReadLines(TextReader reader, bool prependBom = false)
    {
        var buffer = new char[1024];
        var count = Read(reader, buffer);
        if (count == 0 && !prependBom)
        {
            // Some callers supply a custom TextReader that implements only ReadLine.
            while (ReadLine(reader) is string line && line.Length < MaxScanLineBytes && Encoding.UTF8.GetByteCount(line) < MaxScanLineBytes)
                yield return line;
            yield break;
        }

        // Match Go's ScanLines, which splits on LF and drops one trailing CR from each token.
        var token = new StringBuilder();
        var byteCount = 0;
        var previousHighSurrogate = false;
        if (prependBom)
        {
            token.Append('\uFEFF');
            byteCount = 3;
        }
        while (count > 0)
        {
            for (var index = 0; index < count; index++)
            {
                var character = buffer[index];
                if (character == '\n')
                {
                    yield return FinishToken(token);
                    token.Clear();
                    byteCount = 0;
                    previousHighSurrogate = false;
                    continue;
                }

                // A high surrogate counts as a three-byte replacement until a low surrogate
                // completes the four-byte scalar, including when the pair straddles two reads.
                byteCount += character switch
                {
                    <= '\u007F' => 1,
                    <= '\u07FF' => 2,
                    _ when previousHighSurrogate && char.IsLowSurrogate(character) => 1,
                    _ => 3
                };
                if (byteCount >= MaxScanLineBytes)
                    yield break;
                token.Append(character);
                previousHighSurrogate = char.IsHighSurrogate(character);
            }
            count = Read(reader, buffer.AsSpan(0, Math.Min(buffer.Length, MaxScanLineBytes - byteCount)));
        }
        if (token.Length > 0)
            yield return FinishToken(token);

        static int? Read(TextReader reader, Span<char> buffer)
        {
            int count;
            try { count = reader.Read(buffer); }
            catch (IOException) { return null; }
            if ((uint)count > (uint)buffer.Length)
                throw new InvalidOperationException("The configuration reader returned an invalid character count.");
            return count;
        }

        static string? ReadLine(TextReader reader)
        {
            try { return reader.ReadLine(); }
            catch (IOException) { return null; }
        }

        static string FinishToken(StringBuilder token)
        {
            if (token.Length > 0 && token[^1] == '\r')
                token.Length--;
            return token.ToString();
        }
    }

    private static KerberosConfiguration ParseCore(IEnumerable<string> lines, out KerberosConfigurationException? warning)
    {
        warning = null;
        var hasLegacyDirective = false;
        var defaults = new KerberosLibraryDefaults();
        var domainRealms = new Dictionary<string, string>(StringComparer.Ordinal);
        var realms = new List<KerberosRealmConfiguration>();
        string? section = null;
        string? realmName = null;
        List<(string Raw, string Trimmed)> realmLines = [];
        var realmDepth = 0;
        var pendingRealmSection = false;
        foreach (var rawLine in lines)
        {
            // Go tests the token for comment and section prefixes before parsing its body.
            var prefix = rawLine.AsSpan().TrimStart(" \t\f\r");
            if (!prefix.IsEmpty && prefix[0] is '#' or ';' or '\n')
                continue;
            if (!prefix.IsEmpty && prefix[0] == '[' && prefix.IndexOfAny(']', '\n') is int close && close > 0 && prefix[close] == ']')
            {
                realmName = null;
                realmLines.Clear();
                realmDepth = 0;
                section = prefix[1..close].ToString();
                pendingRealmSection = section == "realms";
                continue;
            }

            var comment = rawLine.AsSpan().IndexOfAny('#', ';');
            var uncommented = comment < 0 ? rawLine : rawLine[..comment];
            var line = uncommented.Trim();

            // Go indexes headers by body line count, including blank lines and skipping comments.
            // Adjacent headers share an index and the last header wins.
            if (pendingRealmSection)
            {
                realms.Clear();
                pendingRealmSection = false;
            }
            if (line.Length == 0)
                continue;

            if (section == "realms")
            {
                // A realm and its warning are available only after its closing line.
                var startsRealm = false;
                if (line.Contains('{'))
                {
                    var equals = line.IndexOf('=');
                    if (equals < 0)
                        throw SectionError(section, $"realm configuration line invalid: {line}");
                    startsRealm = realmDepth++ == 0;
                    if (startsRealm)
                        realmName = line[..equals].Trim();
                }
                if (line.Contains('}'))
                {
                    if (--realmDepth < 0)
                        throw SectionError(section, "invalid Realms section in configuration");
                    if (realmDepth == 0)
                    {
                        realms.Add(ParseRealm(realmName!, realmLines, out var realmHasLegacyDirective));
                        hasLegacyDirective |= realmHasLegacyDirective;
                        realmLines.Clear();
                        realmName = null;
                    }
                }
                if (realmDepth > 0 && !startsRealm)
                    realmLines.Add((rawLine, line));
                continue;
            }

            if (section == "libdefaults")
            {
                var equals = line.IndexOf('=');
                if (equals < 0)
                    throw InvalidSectionLine(section, line);
                (var key, var value) = ParseSetting(line, equals);
                try { defaults = SetDefault(defaults, key, value); }
                catch (Exception exception) when (exception is FormatException or OverflowException)
                {
                    var detail = key switch
                    {
                        "ccache_type" or "kdc_timesync" or "realm_try_domains" or "safe_checksum_type" or "udp_preference_limit" => null,
                        "clockskew" or "renew_lifetime" or "ticket_lifetime" =>
                            value.Contains('d') ? "invalid time duration" : "invalid time duration value",
                        "kdc_default_options" => DescribeInvalidHex(value),
                        _ => exception.Message
                    };
                    throw InvalidSectionLine(section, line, detail, exception);
                }
            }
            else if (section == "domain_realm")
            {
                var equals = line.IndexOf('=');
                if (equals < 0)
                    throw InvalidSectionLine(section, uncommented);
                (var host, var realm) = ParseSetting(line, equals);
                domainRealms[host] = realm;
            }
        }

        if (pendingRealmSection)
            realms.Clear();
        if (hasLegacyDirective)
            warning = new KerberosConfigurationException(KerberosConfigurationError.UnsupportedDirective, LegacyRealmWarning);
        return new KerberosConfiguration
        {
            Defaults = defaults,
            Realms = realms.Count == 0 ? null : realms.AsReadOnly(),
            DomainRealms = new ReadOnlyDictionary<string, string>(domainRealms)
        };
    }

    private static KerberosConfigurationException InvalidSectionLine(string section, string line, string? detail = null, Exception? cause = null)
    {
        var label = section == "domain_realm" ? "realm" : $"{section} section";
        var message = KerberosConfigurationException.InvalidPrefix + $"{label} line ({line})";
        if (detail is not null)
            message += $": {detail}";
        return SectionError(section, message, cause);
    }

    private static KerberosConfigurationException SectionError(string section, string message, Exception? cause = null)
    {
        // The upstream domain_realm wrapper includes this spelling.
        var label = section == "domain_realm" ? "domaain_realm" : section;
        return new KerberosConfigurationException(KerberosConfigurationError.Invalid, $"error processing {label} section: {message}", cause);
    }

    // Match net.SplitHostPort's syntax, including empty host and port fields.
    private static bool TryGetAdminHost(ReadOnlySpan<char> endpoint, out ReadOnlySpan<char> host)
    {
        host = default;
        var colon = endpoint.LastIndexOf(':');
        if (colon < 0 || endpoint[(colon + 1)..].IndexOfAny('[', ']') >= 0)
            return false;

        host = endpoint[..colon];
        if (host.StartsWith('[') && host.EndsWith(']'))
            host = host[1..^1];
        else if (host.Contains(':'))
            return false;
        return host.IndexOfAny('[', ']') < 0;
    }

    private static KerberosRealmConfiguration ParseRealm(string name, List<(string Raw, string Trimmed)> lines, out bool hasLegacyDirective)
    {
        hasLegacyDirective = false;
        Dictionary<string, List<string>> servers = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        HashSet<string> final = new HashSet<string>(StringComparer.Ordinal);
        var domain = string.Empty;
        var ignoreLegacyBlock = false;
        var depth = 0;
        foreach (var (raw, line) in lines)
        {
            var opens = line.Contains('{');
            var closes = line.Contains('}');
            if (ignoreLegacyBlock && depth > 0 && raw.AsSpan().IndexOfAny('{', '}') < 0)
                continue;

            var equals = line.IndexOf('=');
            if (equals < 0 && !closes)
                throw InvalidSectionLine("realms", line);

            if (line.Contains("v4_", StringComparison.Ordinal))
                hasLegacyDirective = ignoreLegacyBlock = true;

            if (opens)
                depth++;
            if (closes && --depth == 0)
                ignoreLegacyBlock = false;
            if (opens || closes)
                continue;

            if (depth > 0)
                continue;
            (var key, var value) = ParseSetting(line, equals);
            if (key == "default_domain")
            {
                domain = value;
                continue;
            }
            if (key is not ("kdc" or "admin_server" or "kpasswd_server" or "master_kdc") || final.Contains(key))
                continue;
            if (!servers.TryGetValue(key, out var values))
                servers[key] = values = [];
            var isFinal = value.EndsWith('*');
            var host = isFinal ? value[..^1] : value;
            if (isFinal)
                final.Add(key);
            if (key == "kdc" && !host.Contains(':'))
                host = host.TrimEnd() + ":88";
            values.Add(host);
        }

        var admin = Get("admin_server");
        var passwords = Get("kpasswd_server");
        IReadOnlyList<string>? parsedPasswordHosts = null;
        if (passwords is null && admin is not null)
        {
            passwords = admin.Select(AdminPasswordEndpoint).ToArray();
            parsedPasswordHosts = admin.Select(host => host.Split(':', 2)[0] + ":464").ToArray();
        }
        return new KerberosRealmConfiguration(name)
        {
            Kdcs = Get("kdc"), AdminServers = admin,
            PasswordServers = passwords, ParsedPasswordServerHosts = parsedPasswordHosts,
            MasterKdcs = Get("master_kdc"), DefaultDomain = domain
        };

        IReadOnlyList<string>? Get(string key) => servers.TryGetValue(key, out var values) ? values.AsReadOnly() : null;
    }

    private static string AdminPasswordEndpoint(string server)
    {
        var host = server.TrimEnd();
        var bracket = host.IndexOf(']');
        var colon = host.IndexOf(':');
        if (host.StartsWith('[') && bracket >= 0)
            host = host[1..bracket];
        else if (colon >= 0 && colon == host.LastIndexOf(':'))
            host = host[..colon];
        return new KerberosEndpoint(host, 464).ToString();
    }

    private static KerberosLibraryDefaults SetDefault(KerberosLibraryDefaults defaults, string key, string value)
    {
        switch (key)
        {
            case "extra_addresses":
                var addresses = value.Split(',').Select(static text => HostAddress.ParseIpLiteral(text)).OfType<IPAddress>().ToArray();
                return addresses.Length == 0 ? defaults : defaults with { ExtraAddresses = [..defaults.ExtraAddresses, ..addresses] };
            case "clockskew":
                return defaults.WithClockSkewNanoseconds(ParseDurationNanoseconds(value));
            case "renew_lifetime":
                return defaults.WithRenewLifetimeNanoseconds(ParseDurationNanoseconds(value));
            case "ticket_lifetime":
                return defaults.WithTicketLifetimeNanoseconds(ParseDurationNanoseconds(value));
            case "kdc_default_options":
                var bytes = Convert.FromHexString(value.Replace("0x", string.Empty, StringComparison.Ordinal));
                return defaults with
                {
                    KdcDefaultOptions = new KerberosFlags(bytes, checked(bytes.Length * 8)),
                    KdcDefaultOptionByteCount = bytes.Length < sizeof(uint) ? bytes.Length : null
                };
        }

        return key switch
        {
            "allow_weak_crypto" => defaults with { AllowWeakCrypto = ParseBool(value) },
            "canonicalize" => defaults with { Canonicalize = ParseBool(value) },
            "ccache_type" => defaults with { CredentialCacheType = ParseUnsigned(value, 4) },
            "default_client_keytab_name" => defaults with { DefaultClientKeytabName = value },
            "default_keytab_name" => defaults with { DefaultKeytabName = value },
            "default_realm" => defaults with { DefaultRealm = value },
            "default_tgs_enctypes" => defaults with { DefaultServiceTicketEncryptionTypes = SplitFields(value) },
            "default_tkt_enctypes" => defaults with { DefaultInitialTicketEncryptionTypes = SplitFields(value) },
            "dns_canonicalize_hostname" => defaults with { DnsCanonicalizeHostname = ParseBool(value) },
            "dns_lookup_kdc" => defaults with { DnsLookupKdc = ParseBool(value) },
            "dns_lookup_realm" => defaults with { DnsLookupRealm = ParseBool(value) },
            "forwardable" => defaults with { Forwardable = ParseBool(value) },
            "ignore_acceptor_hostname" => defaults with { IgnoreAcceptorHostname = ParseBool(value) },
            "k5login_authoritative" => defaults with { K5LoginAuthoritative = ParseBool(value) },
            "k5login_directory" => defaults with { K5LoginDirectory = value },
            "kdc_timesync" => defaults with { KdcTimeSync = ParseInt(value, 0) },
            "noaddresses" => defaults with { NoAddresses = ParseBool(value) },
            "permitted_enctypes" => defaults with { PermittedEncryptionTypes = SplitFields(value) },
            "preferred_preauth_types" => defaults with { PreferredPreauthenticationTypes = value.Split(',').Select(ParsePreauthenticationType).ToArray() },
            "proxiable" => defaults with { Proxiable = ParseBool(value) },
            "rdns" => defaults with { ReverseDns = ParseBool(value) },
            "realm_try_domains" => defaults with { RealmTryDomains = ParseInt(value, -1) },
            "safe_checksum_type" => defaults with { SafeChecksumType = ParseInt(value, 0) },
            "udp_preference_limit" => defaults with { UdpPreferenceLimit = ParseUnsigned(value, 32700) },
            "verify_ap_req_nofail" => defaults with { VerifyApplicationRequestNoFail = ParseBool(value) },
            _ => defaults
        };
    }

    private static string DescribeInvalidHex(string value)
    {
        var utf8 = Encoding.UTF8.GetBytes(value.Replace("0x", string.Empty, StringComparison.Ordinal));
        var invalid = utf8.AsSpan().IndexOfAnyExcept("0123456789abcdefABCDEF"u8);
        if (invalid < 0)
            return "encoding/hex: odd length hex string";

        var code = utf8[invalid];
        var message = FormattableString.Invariant($"encoding/hex: invalid byte: U+{code:X4}");
        return GoText.IsPrintable(new Rune(code)) ? message + $" '{(char)code}'" : message;
    }

    private static long ParseDurationNanoseconds(string value)
    {
        value = value.Trim().Replace(" ", string.Empty, StringComparison.Ordinal);
        const long nanosecondsPerSecond = 1_000_000_000;
        const long nanosecondsPerMinute = 60 * nanosecondsPerSecond;
        const long nanosecondsPerHour = 60 * nanosecondsPerMinute;

        var day = value.IndexOf('d');
        if (day >= 0)
        {
            var dayCount = value.AsSpan(0, day);
            if (dayCount.Contains('\0'))
                throw new FormatException($"Invalid Kerberos duration {value}.");
            var days = uint.Parse(dayCount, NumberStyles.None, CultureInfo.InvariantCulture);
            var remaining = value[(day + 1)..];
            var remainder = remaining.Length == 0 ? 0 : ParseUnitDuration(remaining);
            return unchecked(days * (24 * nanosecondsPerHour) + remainder);
        }

        if (!value.Contains('\0') && uint.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds) && seconds > 0)
            return seconds * nanosecondsPerSecond;
        if (value.Contains(':'))
        {
            var fields = value.Split(':');
            if (fields.Length is not (2 or 3))
                throw new FormatException($"Invalid Kerberos duration {value}.");
            var duration = ParseInt(fields[0], short.MinValue, short.MaxValue) * nanosecondsPerHour
                + ParseInt(fields[1], short.MinValue, short.MaxValue) * nanosecondsPerMinute;
            return fields.Length == 2 ? duration : duration + ParseInt(fields[2], short.MinValue, short.MaxValue) * nanosecondsPerSecond;
        }

        return ParseUnitDuration(value);

        static long ParseUnitDuration(string duration)
        {
            var negative = duration.StartsWith('-');
            if (negative || duration.StartsWith('+'))
                duration = duration[1..];
            if (duration == "0")
                return 0;

            var limit = negative ? 1UL << 63 : long.MaxValue;
            ulong total = 0;
            var end = 0;
            foreach (Match match in DurationParts.Matches(duration))
            {
                ulong unit = match.Groups[2].Value switch
                {
                    "h" => nanosecondsPerHour, "m" => nanosecondsPerMinute, "s" => nanosecondsPerSecond,
                    "ms" => 1_000_000, "ns" => 1, _ => 1_000
                };
                var number = match.Groups[1].ValueSpan;
                var dot = number.IndexOf('.');
                var whole = dot < 0 ? number : number[..dot];
                var count = whole.IsEmpty ? 0 : ulong.Parse(whole, NumberStyles.None, CultureInfo.InvariantCulture);
                if (count > (limit - total) / unit)
                    throw new OverflowException("Kerberos duration exceeds the nanosecond range.");
                total += count * unit;
                if (dot >= 0)
                {
                    var fraction = FractionalNanoseconds(number[(dot + 1)..], unit);
                    if (fraction > limit - total)
                        throw new OverflowException("Kerberos duration exceeds the nanosecond range.");
                    total += fraction;
                }
                end = match.Index + match.Length;
            }
            if (end != duration.Length || end == 0)
                throw new FormatException($"Invalid Kerberos duration {duration}.");
            return negative ? unchecked(-(long)total) : (long)total;
        }
    }

    private static ulong FractionalNanoseconds(ReadOnlySpan<char> digits, ulong unit)
    {
        const ulong limit = 1UL << 63;
        ulong fraction = 0;
        double scale = 1;
        foreach (var digit in digits)
        {
            if (fraction > limit / 10)
                break;
            var next = fraction * 10 + (uint)(digit - '0');
            if (next > limit)
                break;
            fraction = next;
            scale *= 10;
        }
        return (ulong)(fraction * (unit / scale));
    }

    private static (string Key, string Value) ParseSetting(string line, int equals)
    {
        var value = line.AsSpan(equals + 1);
        var next = value.IndexOf('=');
        if (next >= 0)
            value = value[..next];
        var key = GoLowercase.ToLower(line[..equals].Trim());
        return (key, value.Trim().ToString());
    }

    private static string[] SplitFields(string input) => input.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);

    private static bool ParseBool(string input) => input switch
    {
        "true" or "TRUE" or "True" or "1" or "t" or "T" => true,
        "false" or "FALSE" or "False" or "0" or "f" or "F" => false,
        _ when input.Equals("yes", StringComparison.OrdinalIgnoreCase) || input.Equals("y", StringComparison.OrdinalIgnoreCase) => true,
        _ when input.Equals("no", StringComparison.OrdinalIgnoreCase) || input.Equals("n", StringComparison.OrdinalIgnoreCase) => false,
        _ => throw new FormatException("invalid boolean value")
    };

    private static int ParsePreauthenticationType(string input)
    {
        var negative = input.StartsWith('-');
        var digits = input.AsSpan();
        if (negative || input.StartsWith('+'))
            digits = digits[1..];
        if (digits.IsEmpty)
            throw InvalidNumber("invalid syntax");

        // Go checks the unsigned magnitude while reading digits and the signed range after reading them.
        ulong magnitude = 0;
        foreach (var digit in digits)
        {
            if (!char.IsAsciiDigit(digit))
                throw InvalidNumber("invalid syntax");
            magnitude = magnitude * 10 + (uint)(digit - '0');
            if (magnitude > uint.MaxValue)
                throw InvalidNumber("value out of range");
        }
        var value = negative ? -(long)magnitude : (long)magnitude;
        if (value is < int.MinValue or > int.MaxValue)
            throw InvalidNumber("value out of range");
        return (int)value;

        FormatException InvalidNumber(string reason) => new FormatException($"strconv.ParseInt: parsing {GoText.Quote(input)}: {reason}");
    }

    private static int ParseInt(string input, int min = int.MinValue, int max = int.MaxValue)
    {
        if (input.Contains('\0') || !int.TryParse(input, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var value)
            || value < min || value > max)
            throw new FormatException($"Invalid Kerberos number {input}.");
        return value;
    }

    private static int ParseUnsigned(string input, int max)
    {
        if (input.Contains('\0') || !int.TryParse(input, NumberStyles.None, CultureInfo.InvariantCulture, out var value) || value > max)
            throw new FormatException($"Invalid Kerberos number {input}.");
        return value;
    }

    private sealed class IpAddressJsonConverter : JsonConverter<IPAddress>
    {
        public override IPAddress Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
            => IPAddress.Parse(reader.GetString() ?? string.Empty);

        public override void Write(Utf8JsonWriter writer, IPAddress value, JsonSerializerOptions options)
            => writer.WriteStringValue(value.ToString());
    }
}

public sealed record KerberosEndpoint
{
    public string Host { get; init; }
    public int Port { get; init; }

    public KerberosEndpoint(string Host, int Port)
    {
        this.Host = Host;
        this.Port = Port;
    }

    public void Deconstruct(out string Host, out int Port)
    {
        Host = this.Host;
        Port = this.Port;
    }

    public static KerberosEndpoint Parse(string endpoint, int defaultPort)
    {
        if (endpoint.Length == 0)
            throw new FormatException("An endpoint must specify a hostname.");
        if (endpoint[0] == '[')
        {
            var end = endpoint.IndexOf(']');
            if (end < 0)
                throw new FormatException($"Invalid Kerberos endpoint {endpoint}.");
            if (end + 1 == endpoint.Length)
                return new KerberosEndpoint(endpoint[1..end], defaultPort);
            if (endpoint[end + 1] == ':')
                return new KerberosEndpoint(endpoint[1..end], ParsePort(endpoint[(end + 2)..]));
            throw new FormatException($"Invalid Kerberos endpoint {endpoint}.");
        }

        var colon = endpoint.IndexOf(':');
        if (colon < 0 || endpoint.IndexOf(':', colon + 1) >= 0)
            return new KerberosEndpoint(endpoint, defaultPort);
        return new KerberosEndpoint(endpoint[..colon], ParsePort(endpoint[(colon + 1)..]));
    }

    public override string ToString() => Host.Contains(':') ? $"[{Host}]:{Port}" : $"{Host}:{Port}";

    private static int ParsePort(string port)
        => ushort.TryParse(port, NumberStyles.None, CultureInfo.InvariantCulture, out var value) && value != 0
            ? value : throw new FormatException($"Invalid Kerberos endpoint port {port}.");
}
