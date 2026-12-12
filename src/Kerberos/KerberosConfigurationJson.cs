using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Smb.Kerberos;

public sealed partial record KerberosConfiguration
{
    /// <summary>Returns the configuration as gokrb5-compatible JSON.</summary>
    /// <exception cref="OverflowException">A duration exceeds the signed 64-bit nanosecond range.</exception>
    public string ToJson()
    {
        var defaults = Defaults;
        var flags = defaults.KdcDefaultOptions;
        ReadOnlyMemory<byte> options = flags.ToByteArray();

        var optionBitLength = flags.BitLength;
        if (defaults.KdcDefaultOptionByteCount is int shortLength)
        {
            options = options[..shortLength];
            optionBitLength = shortLength * 8;
        }

        var configuredRealms = Volatile.Read(ref _realms);
        var configuredDomainRealms = Volatile.Read(ref _domainRealms);
        var context = KerberosJsonContext.Default;
        var realms = new JsonArray();
        if (configuredRealms is not null)
        {
            foreach (var realm in configuredRealms)
            {
                realms.Add((JsonNode)new JsonObject
                {
                    ["Realm"] = realm.Name,
                    ["AdminServer"] = GoJson.Strings(realm.AdminServersForJson),
                    ["DefaultDomain"] = realm.DefaultDomain,
                    ["KDC"] = GoJson.Strings(realm.KdcsForJson),
                    ["KPasswdServer"] = GoJson.Strings(realm.PasswordServersForJson),
                    ["MasterKDC"] = GoJson.Strings(realm.MasterKdcsForJson),
                });
            }
        }

        var configuration = new JsonObject
        {
            ["LibDefaults"] = new JsonObject
            {
                ["AllowWeakCrypto"] = defaults.AllowWeakCrypto,
                ["Canonicalize"] = defaults.Canonicalize,
                ["CCacheType"] = defaults.CredentialCacheType,
                ["Clockskew"] = defaults.GetClockSkewNanoseconds(),
                ["DefaultClientKeytabName"] = defaults.DefaultClientKeytabName,
                ["DefaultKeytabName"] = defaults.DefaultKeytabName,
                ["DefaultRealm"] = defaults.DefaultRealm,
                ["DefaultTGSEnctypes"] = GoJson.Strings(defaults.DefaultServiceTicketEncryptionTypes),
                ["DefaultTktEnctypes"] = GoJson.Strings(defaults.DefaultInitialTicketEncryptionTypes),
                ["DefaultTGSEnctypeIDs"] = JsonSerializer.SerializeToNode(defaults.DefaultServiceTicketEncryptionTypeIds, context.IReadOnlyListEncryptionType),
                ["DefaultTktEnctypeIDs"] = JsonSerializer.SerializeToNode(defaults.DefaultInitialTicketEncryptionTypeIds, context.IReadOnlyListEncryptionType),
                ["DNSCanonicalizeHostname"] = defaults.DnsCanonicalizeHostname,
                ["DNSLookupKDC"] = defaults.DnsLookupKdc,
                ["DNSLookupRealm"] = defaults.DnsLookupRealm,
                ["ExtraAddresses"] = GoJson.Strings(defaults.ExtraAddressesForJson?.Select(FormatAddress).ToArray()),
                ["Forwardable"] = defaults.Forwardable,
                ["IgnoreAcceptorHostname"] = defaults.IgnoreAcceptorHostname,
                ["K5LoginAuthoritative"] = defaults.K5LoginAuthoritative,
                ["K5LoginDirectory"] = defaults.K5LoginDirectory,
                ["KDCDefaultOptions"] = new JsonObject { ["Bytes"] = Convert.ToBase64String(options.Span), ["BitLength"] = optionBitLength },
                ["KDCTimeSync"] = defaults.KdcTimeSync,
                ["NoAddresses"] = defaults.NoAddresses,
                ["PermittedEnctypes"] = GoJson.Strings(defaults.PermittedEncryptionTypes),
                ["PermittedEnctypeIDs"] = JsonSerializer.SerializeToNode(defaults.PermittedEncryptionTypeIds, context.IReadOnlyListEncryptionType),
                ["PreferredPreauthTypes"] = JsonSerializer.SerializeToNode(defaults.PreferredPreauthenticationTypes, context.IReadOnlyListInt32),
                ["Proxiable"] = defaults.Proxiable,
                ["RDNS"] = defaults.ReverseDns,
                ["RealmTryDomains"] = defaults.RealmTryDomains,
                ["RenewLifetime"] = defaults.GetRenewLifetimeNanoseconds(),
                ["SafeChecksumType"] = defaults.SafeChecksumType,
                ["TicketLifetime"] = defaults.GetTicketLifetimeNanoseconds(),
                ["UDPPreferenceLimit"] = defaults.UdpPreferenceLimit,
                ["VerifyAPReqNofail"] = defaults.VerifyApplicationRequestNoFail,
            },
            ["Realms"] = configuredRealms is null ? null : realms,
            ["DomainRealm"] = configuredDomainRealms is null ? null : JsonSerializer.SerializeToNode(GoJson.OrderByKey(configuredDomainRealms).ToDictionary(), context.DictionaryStringString),
        };

        return GoJson.SerializeIndented(configuration);
    }

    private static string FormatAddress(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
            return address.MapToIPv4().ToString();
        if (address.AddressFamily != AddressFamily.InterNetworkV6)
            return address.ToString();

        var text = address.ScopeId == 0 ? address.ToString() : new IPAddress(address.GetAddressBytes()).ToString();
        if (!text.Contains('.'))
            return text;

        // Go uses hex groups for IPv4-compatible IPv6 addresses.
        var bytes = address.GetAddressBytes();
        var high = BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(12));
        var low = BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(14));
        return text[..(text.LastIndexOf(':') + 1)] + high.ToString("x", CultureInfo.InvariantCulture) + ":" + low.ToString("x", CultureInfo.InvariantCulture);
    }
}
