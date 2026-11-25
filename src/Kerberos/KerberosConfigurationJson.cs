using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Smb.Kerberos;

public sealed partial record KerberosConfiguration
{
    private static readonly JsonSerializerOptions ConfigurationJsonOptions = new()
    {
        WriteIndented = true, NewLine = "\n", Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };
    private static readonly Regex JsonEscapes = new(@"\\\\|\\u([0-9a-fA-F]{4})|[<>&]", RegexOptions.CultureInvariant);
    private static readonly HashSet<string> WeakEncryptionTypes = new(
        SplitFields(KerberosLibraryDefaults.WeakEncryptionTypes), StringComparer.Ordinal);
    private static readonly Comparer<byte[]> Utf8ByteOrder = Comparer<byte[]>.Create(
        (left, right) => left.AsSpan().SequenceCompareTo(right));

    /// <summary>Returns the configuration as gokrb5-compatible JSON.</summary>
    public string ToJson()
    {
        KerberosLibraryDefaults defaults = Defaults;
        KerberosFlags flags = defaults.KdcDefaultOptions;
        ReadOnlyMemory<byte> options = flags.ToByteArray();
        int optionBitLength = flags.BitLength;
        if (defaults.KdcDefaultOptionByteCount is int shortLength)
        {
            options = options[..shortLength];
            optionBitLength = shortLength * 8;
        }

        var configuration = new
        {
            LibDefaults = new
            {
                defaults.AllowWeakCrypto,
                defaults.Canonicalize,
                CCacheType = defaults.CredentialCacheType,
                Clockskew = defaults.ClockSkewNanoseconds ?? ToNanoseconds(defaults.ClockSkew),
                defaults.DefaultClientKeytabName,
                defaults.DefaultKeytabName,
                defaults.DefaultRealm,
                DefaultTGSEnctypes = defaults.DefaultServiceTicketEncryptionTypes,
                DefaultTktEnctypes = defaults.DefaultInitialTicketEncryptionTypes,
                DefaultTGSEnctypeIDs = JsonEncryptionTypeIds(defaults.DefaultServiceTicketEncryptionTypes, defaults.AllowWeakCrypto),
                DefaultTktEnctypeIDs = JsonEncryptionTypeIds(defaults.DefaultInitialTicketEncryptionTypes, defaults.AllowWeakCrypto),
                DNSCanonicalizeHostname = defaults.DnsCanonicalizeHostname,
                DNSLookupKDC = defaults.DnsLookupKdc,
                DNSLookupRealm = defaults.DnsLookupRealm,
                ExtraAddresses = defaults.ExtraAddresses.Count == 0 ? null : defaults.ExtraAddresses.Select(FormatAddress),
                defaults.Forwardable,
                defaults.IgnoreAcceptorHostname,
                defaults.K5LoginAuthoritative,
                defaults.K5LoginDirectory,
                KDCDefaultOptions = new { Bytes = options, BitLength = optionBitLength },
                KDCTimeSync = defaults.KdcTimeSync,
                defaults.NoAddresses,
                PermittedEnctypes = defaults.PermittedEncryptionTypes,
                PermittedEnctypeIDs = JsonEncryptionTypeIds(defaults.PermittedEncryptionTypes, defaults.AllowWeakCrypto),
                PreferredPreauthTypes = defaults.PreferredPreauthenticationTypes,
                defaults.Proxiable,
                RDNS = defaults.ReverseDns,
                defaults.RealmTryDomains,
                RenewLifetime = defaults.RenewLifetimeNanoseconds ?? ToNanoseconds(defaults.RenewLifetime),
                defaults.SafeChecksumType,
                TicketLifetime = defaults.TicketLifetimeNanoseconds ?? ToNanoseconds(defaults.TicketLifetime),
                UDPPreferenceLimit = defaults.UdpPreferenceLimit,
                VerifyAPReqNofail = defaults.VerifyApplicationRequestNoFail
            },
            Realms = Realms.Count == 0 ? null : Realms.Select(realm => new
            {
                Realm = realm.Name,
                AdminServer = NullIfEmpty(realm.AdminServers),
                realm.DefaultDomain,
                KDC = NullIfEmpty(realm.Kdcs),
                KPasswdServer = NullIfEmpty(realm.GetPasswordServersForJson()),
                MasterKDC = NullIfEmpty(realm.MasterKdcs)
            }),
            DomainRealm = DomainRealms.OrderBy(entry => Encoding.UTF8.GetBytes(entry.Key), Utf8ByteOrder)
                .ToDictionary(entry => entry.Key, entry => entry.Value)
        };

        // encoding/json escapes HTML-sensitive text but writes other Unicode directly, including supplementary characters.
        return JsonEscapes.Replace(JsonSerializer.Serialize(configuration, ConfigurationJsonOptions), FormatJsonEscape);
    }

    private static long ToNanoseconds(TimeSpan duration) => checked(duration.Ticks * 100);

    private static IReadOnlyList<string>? NullIfEmpty(IReadOnlyList<string> values) => values.Count == 0 ? null : values;

    private static IReadOnlyList<EncryptionType>? JsonEncryptionTypeIds(IReadOnlyList<string> names, bool allowWeak)
    {
        var ids = KerberosLibraryDefaults.ResolveEncryptionTypes(allowWeak ? names : names.Where(name => !WeakEncryptionTypes.Contains(name)));
        return ids.Count == 0 ? null : ids;
    }

    private static string FormatAddress(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
            return address.MapToIPv4().ToString();
        if (address.AddressFamily != AddressFamily.InterNetworkV6)
            return address.ToString();

        string text = address.ScopeId == 0 ? address.ToString() : new IPAddress(address.GetAddressBytes()).ToString();
        if (!text.Contains('.'))
            return text;

        // Go uses hex groups for IPv4-compatible IPv6 addresses.
        byte[] bytes = address.GetAddressBytes();
        ushort high = BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(12));
        ushort low = BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(14));
        return text[..(text.LastIndexOf(':') + 1)] + high.ToString("x", CultureInfo.InvariantCulture)
            + ":" + low.ToString("x", CultureInfo.InvariantCulture);
    }

    private static string FormatJsonEscape(Match match)
    {
        if (match.Groups[1].Success)
        {
            char value = (char)int.Parse(match.Groups[1].ValueSpan, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            return value is <= '\u001f' or '"' or '\\' or '<' or '>' or '&' or '\u2028' or '\u2029'
                ? match.Value.ToLowerInvariant()
                : value.ToString();
        }
        return match.Value switch
        {
            "<" => @"\u003c", ">" => @"\u003e", "&" => @"\u0026", _ => match.Value
        };
    }
}
