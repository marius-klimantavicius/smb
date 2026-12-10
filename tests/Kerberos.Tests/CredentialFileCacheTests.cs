using System.Runtime.CompilerServices;
using Smb.Kerberos;
using CredentialCache = Smb.Kerberos.CredentialCache;

public static class CredentialFileCacheTests
{
    private const string Realm = "TEST.GOKRB5";
    private const string User = "testuser1";
    private static readonly PrincipalName Tgt = new PrincipalName(PrincipalNameType.ServiceInstance, ["krbtgt", Realm]);
    private static readonly PrincipalName Service = new PrincipalName(PrincipalNameType.Principal, ["HTTP", "host.test.gokrb5"]);

    [Fact]
    public static void DecodesFileCacheAndZeroIdentityFixtures()
    {
        var cache = KerberosTestFixtures.Cache();
        var zeroGob = KerberosTestFixtures.Hex("credential-zero-gob");
        Check(cache.Version == 4 && cache.Header.Count == 1);
        Check(cache.Header[0].Type == 1 && cache.Header[0].Value.AsSpan().SequenceEqual(new byte[] { 0, 0, 0, 6, 0, 0, 0, 0 }));
        CheckDefaultIdentity(cache);
        Check(cache.Entries.Count == 3 && cache.GetEntries().Count() == 2);
        Check(cache.Contains(Tgt) && cache.Contains(Service));
        Check(GetService(cache, Tgt).Service.Principal.Type == Tgt.Type);

        var found = GetService(cache, Service);
        Check(found.Service.Principal.Type == Service.Type);
        Check(ReferenceEquals(found, cache.GetEntry(Service with { Type = PrincipalNameType.ServiceHost })));
        Check(!cache.Contains(new PrincipalName(PrincipalNameType.Principal, ["http", "host.test.gokrb5"])));
        Check(cache.GetEntry(new PrincipalName(PrincipalNameType.Principal, "HTTP/host.test.gokrb5/extra")) is null);
        Check(found.AuthTime.EqualsExact(LocalTime(1499880334)));
        Check(found.StartTime.EqualsExact(LocalTime(1499880398)));
        Check(found.EndTime.EqualsExact(LocalTime(1499923534)));
        Check(found.RenewUntil.EqualsExact(LocalTime(1499966728)));

        var configuration = cache.Entries.Single(entry => entry.Service.Realm == "X-CACHECONF:");
        Check(cache.Contains(configuration.Service.Principal));
        Check(!cache.GetEntries().Contains(configuration));

        var empty = KerberosCredentials.DecodeGoGob(zeroGob);
        CheckZeroIdentity(empty);

        var encoded = empty.EncodeGoGob();
        var roundTrip = KerberosCredentials.DecodeGoGob(encoded);
        CheckZeroIdentity(roundTrip);
        Check(roundTrip.EncodeGoGob().AsSpan().SequenceEqual(encoded));
        CheckZeroIdentity(KerberosCredentials.Decode(empty.Encode()));
    }

    [Fact]
    public static void WritesNativeFileCacheWithoutLosingConfiguration()
    {
        var directory = Directory.CreateTempSubdirectory("kerberos-file-cache-");
        try
        {
            var path = Path.Combine(directory.FullName, "tickets");
            var fixture = KerberosTestFixtures.Hex("ccache");
            var cache = CredentialCache.Decode(fixture);
            cache.Save(path);
            Assert.Equal(fixture, File.ReadAllBytes(path));

            // Native readers skip unknown version 4 header tags and keep cache configuration entries.
            fixture[5] = 2;
            File.WriteAllBytes(path, fixture);

            using var client = KerberosClient.WithPassword(User, Realm, "", new KerberosConfiguration(), new KerberosClientOptions { CredentialCachePath = path, AutoRenewTickets = false });
            client.ClearCachedTickets();

            var cleared = CredentialCache.Load(path);
            Assert.Equal(2, Assert.Single(cleared.Header).Type);
            Assert.Equal(2, cleared.Entries.Count);
            Assert.True(cleared.Contains(Tgt));
            Assert.Equal(cache.Entries[1].Ticket, cleared.Entries.Single(entry => entry.Service.Realm == "X-CACHECONF:").Ticket);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    internal static void RunNative(string directory)
    {
        foreach (var filename in new[] { "tgt.ccache", "service.ccache" })
        {
            var cache = CredentialCache.Load(Path.Combine(directory, filename));
            Check(cache.Version == 4);
            CheckDefaultIdentity(cache);

            var withService = filename == "service.ccache";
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

        var principal = cache.DefaultPrincipal.Principal;
        Check(principal.Type == PrincipalNameType.Principal && principal.Components.SequenceEqual(new[] { User }));

        var identity = cache.GetClientCredentials();
        Check(identity.Username == User && identity.Realm == Realm);
        Check(identity.Principal.Type == principal.Type && identity.Principal.Matches(principal));
        Check(!identity.Authenticated && !identity.HasPassword && !identity.HasKeytab);
    }

    private static CredentialCacheEntry GetService(CredentialCache cache, PrincipalName principal)
    {
        var entry = cache.GetEntry(principal) ?? throw new InvalidOperationException("Expected service principal in the test FILE cache.");
        Check(entry.Service.Realm == Realm && entry.Service.Principal.Matches(principal));
        return entry;
    }

    private static void CheckTicketMetadata(CredentialCacheEntry entry)
    {
        Check(entry.AuthTime <= entry.StartTime && entry.StartTime < entry.EndTime);
        Check(entry.Client.Realm == Realm && entry.Client.Principal.Components.SequenceEqual(new[] { User }));

        var ticket = Ticket.Decode(entry.Ticket);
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
