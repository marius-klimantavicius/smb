using System.Runtime.CompilerServices;
using Smb.Kerberos;
using CredentialCache = Smb.Kerberos.CredentialCache;

internal static class CredentialFileCacheTests
{
    private const string Realm = "TEST.GOKRB5";
    private const string User = "testuser1";
    private static readonly PrincipalName Tgt = new(PrincipalNameType.ServiceInstance, ["krbtgt", Realm]);
    private static readonly PrincipalName Service = new(PrincipalNameType.Principal, ["HTTP", "host.test.gokrb5"]);

    internal static void Run(CredentialCache cache, byte[] zeroGob)
    {
        Check(cache.Version == 4 && cache.Header.Count == 1);
        Check(cache.Header[0].Type == 1 && cache.Header[0].Value.AsSpan().SequenceEqual(
            new byte[] { 0, 0, 0, 6, 0, 0, 0, 0 }));
        CheckDefaultIdentity(cache);
        Check(cache.Entries.Count == 3 && cache.GetEntries().Count() == 2);
        Check(cache.Contains(Tgt) && cache.Contains(Service));
        Check(GetService(cache, Tgt).Service.Principal.Type == Tgt.Type);

        CredentialCacheEntry found = GetService(cache, Service);
        Check(found.Service.Principal.Type == Service.Type);
        Check(ReferenceEquals(found, cache.GetEntry(Service with { Type = PrincipalNameType.ServiceHost })));
        Check(!cache.Contains(new(PrincipalNameType.Principal, ["http", "host.test.gokrb5"])));
        Check(cache.GetEntry(new(PrincipalNameType.Principal, "HTTP/host.test.gokrb5/extra")) is null);
        Check(found.AuthTime.EqualsExact(LocalTime(1499880334)));
        Check(found.StartTime.EqualsExact(LocalTime(1499880398)));
        Check(found.EndTime.EqualsExact(LocalTime(1499923534)));
        Check(found.RenewUntil.EqualsExact(LocalTime(1499966728)));

        CredentialCacheEntry configuration = cache.Entries.Single(entry => entry.Service.Realm == "X-CACHECONF:");
        Check(cache.Contains(configuration.Service.Principal));
        Check(!cache.GetEntries().Contains(configuration));

        KerberosCredentials empty = KerberosCredentials.DecodeGoGob(zeroGob);
        CheckZeroIdentity(empty);
        byte[] encoded = empty.EncodeGoGob();
        KerberosCredentials roundTrip = KerberosCredentials.DecodeGoGob(encoded);
        CheckZeroIdentity(roundTrip);
        Check(roundTrip.EncodeGoGob().AsSpan().SequenceEqual(encoded));
        CheckZeroIdentity(KerberosCredentials.Decode(empty.Encode()));
    }

    internal static void RunNative(string directory)
    {
        foreach (string filename in new[] { "tgt.ccache", "service.ccache" })
        {
            CredentialCache cache = CredentialCache.Load(Path.Combine(directory, filename));
            Check(cache.Version == 4);
            CheckDefaultIdentity(cache);
            bool withService = filename == "service.ccache";
            Check(cache.GetEntries().Count() == (withService ? 2 : 1));
            Check(cache.Contains(Service) == withService);
            CheckTicketMetadata(GetService(cache, Tgt));
            if (withService)
                CheckTicketMetadata(GetService(cache, Service));
        }
        Console.WriteLine("MIT FILE caches passed for TGT-only and TGT plus service ticket.");
    }

    private static void CheckDefaultIdentity(CredentialCache cache)
    {
        Check(cache.DefaultPrincipal.Realm == Realm);
        PrincipalName principal = cache.DefaultPrincipal.Principal;
        Check(principal.Type == PrincipalNameType.Principal && principal.Components.SequenceEqual(new[] { User }));
        KerberosCredentials identity = cache.GetClientCredentials();
        Check(identity.Username == User && identity.Realm == Realm);
        Check(identity.Principal.Type == principal.Type && identity.Principal.Matches(principal));
        Check(!identity.Authenticated && !identity.HasPassword && !identity.HasKeytab);
    }

    private static CredentialCacheEntry GetService(CredentialCache cache, PrincipalName principal)
    {
        CredentialCacheEntry entry = cache.GetEntry(principal)
            ?? throw new InvalidOperationException("Expected service principal in the test FILE cache.");
        Check(entry.Service.Realm == Realm && entry.Service.Principal.Matches(principal));
        return entry;
    }

    private static void CheckTicketMetadata(CredentialCacheEntry entry)
    {
        Check(entry.AuthTime <= entry.StartTime && entry.StartTime < entry.EndTime);
        Check(entry.Client.Realm == Realm && entry.Client.Principal.Components.SequenceEqual(new[] { User }));
        Ticket ticket = Ticket.Decode(entry.Ticket);
        Check(ticket.Realm == entry.Service.Realm && ticket.Service.Matches(entry.Service.Principal));
    }

    private static void CheckZeroIdentity(KerberosCredentials identity)
    {
        Check(identity.Username == "" && identity.DisplayName == "" && identity.Realm == "");
        Check(identity.Principal.Type == PrincipalNameType.Unknown && identity.Principal.Components.Count == 0);
        Check(identity.SessionId == Guid.Empty && identity.SessionIdText == "");
        Check(identity.AuthTime == default && identity.ValidUntil == default && !identity.IsExpired());
        Check(!identity.Authenticated && !identity.Human && !identity.HasPassword && !identity.HasKeytab);
        Check(identity.Attributes.Count == 0 && identity.AuthorizationState.Count == 0);
    }

    private static DateTimeOffset LocalTime(long seconds) => DateTimeOffset.FromUnixTimeSeconds(seconds).ToLocalTime();

    private static void Check(bool condition, [CallerArgumentExpression(nameof(condition))] string? assertion = null)
    {
        if (!condition)
            throw new InvalidOperationException($"Credential FILE cache check failed: {assertion}");
    }
}
