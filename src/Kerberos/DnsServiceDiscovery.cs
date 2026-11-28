using System.Globalization;
using Smb.Shared;

namespace Smb.Kerberos;

internal static class DnsServiceDiscovery
{
    internal static async ValueTask<IReadOnlyList<string>> LookupHostsAsync(string service, bool tcp,
        string realm, IReadOnlyList<KerberosEndpoint> configuredResolvers, CancellationToken cancellationToken)
    {
        // Go's SRV resolver reports NODATA and NXDOMAIN as errors, including for kpasswd.
        var endpoints = await LookupAsync(service, tcp, realm, configuredResolvers, cancellationToken,
            requireRecords: true, rawHosts: true).ConfigureAwait(false);
        return endpoints.Select(endpoint => endpoint.Host.TrimEnd('.') + ":" + endpoint.Port.ToString(CultureInfo.InvariantCulture)).ToArray();
    }

    internal static async ValueTask<IReadOnlyList<KerberosEndpoint>> LookupAsync(string service, bool tcp,
        string realm, IReadOnlyList<KerberosEndpoint> configuredResolvers, CancellationToken cancellationToken,
        bool requireRecords = false, bool rawHosts = false)
    {
        var protocol = tcp ? "tcp" : "udp";
        var name = $"_{service}._{protocol}.{(rawHosts ? realm : realm.TrimEnd('.'))}";
        // The Go lookup can query the DNS root when the realm is empty.
        if (rawHosts && name.EndsWith('.'))
            name = name[..^1];
        try
        {
            var resolvers = configuredResolvers.Select(endpoint => (endpoint.Host, endpoint.Port)).ToArray();
            var (status, records) = await DnsSrvLookup.QueryAsync(name, resolvers, cancellationToken, rawHosts)
                .ConfigureAwait(false);
            if (requireRecords && status != DnsSrvLookup.LookupStatus.Success)
            {
                var reason = status == DnsSrvLookup.LookupStatus.NameError
                    ? "the DNS name does not exist" : "the reply contains no usable SRV records";
                throw new KerberosException(KerberosErrorCode.Generic, $"DNS SRV lookup failed for {service} in realm {realm}: {reason}.");
            }
            return records.Select(endpoint => new KerberosEndpoint(endpoint.Host, endpoint.Port)).ToArray();
        }
        catch (IOException error)
        {
            throw new KerberosException(KerberosErrorCode.Generic, $"DNS SRV lookup failed for {service} in realm {realm}.", error.InnerException ?? error);
        }
    }
}
