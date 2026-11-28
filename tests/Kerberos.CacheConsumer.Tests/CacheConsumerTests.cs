using System.Runtime.CompilerServices;
using System.Text.Json;
using Smb.Kerberos;

public sealed class CacheConsumerTests
{
    [Fact]
    public static void CheckFilePath()
    {
        // FILE v4 with an empty header and the default principal user@EX.TEST.
        var bytes = Convert.FromHexString("0504000000000001000000010000000745582e544553540000000475736572");
        var decoded = CredentialCache.Decode(bytes);
        Check(decoded.Path == string.Empty);

        var directory = Directory.CreateTempSubdirectory("kerberos-cache-consumer-");
        try
        {
            var path = Path.Combine(directory.FullName, ".", "credentials");
            File.WriteAllBytes(path, bytes);
            var loaded = CredentialCache.Load(path);
            Check(loaded.Path == string.Empty && loaded.DefaultPrincipal.Realm == "EX.TEST");
            loaded.Path = "caller-supplied";
            Check(loaded.Path == "caller-supplied" && CredentialCache.Load(path).Path == string.Empty);
        }
        finally { directory.Delete(recursive: true); }
    }

    [Fact]
    public static void CheckMetadata()
    {
        var entry = new KerberosServiceCacheEntry("issued/service", default, default, default);
        var metadata = new KerberosServiceCacheMetadata(new Dictionary<string, KerberosServiceCacheEntry>
        {
            ["key/😀"] = entry with { Spn = "first" },
            ["key/\uE000"] = entry with { Spn = "second" },
            ["Key"] = entry,
        });
        var entries = metadata.Entries;
        Check(entries.Keys.SequenceEqual(["Key", "key/\uE000", "key/😀"]));
        Check(entries["Key"] == entry && !entries.ContainsKey("key") && !entries.ContainsKey(entry.Spn));
        using var json = JsonDocument.Parse(metadata.ToJson());
        Check(json.RootElement.EnumerateArray().Select(item => item.GetProperty("SPN").GetString())
            .SequenceEqual([entry.Spn, "second", "first"]));
        Check(!metadata.RemoveEntry("key") && metadata.RemoveEntry("Key"));
        metadata.Clear();
        Check(metadata.Entries.Count == 0 && metadata.ToJson() == "null" && entries.Count == 3);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public static async Task LiveServiceCache()
    {
        var endpoint = Environment.GetEnvironmentVariable("KERBEROS_TEST_KDC");
        Assert.SkipWhen(endpoint is null, "Requires KERBEROS_TEST_KDC");
        await CheckClientCacheAsync(endpoint!);
    }

    private static async Task CheckClientCacheAsync(string endpoint)
    {
        var realm = Setting("KERBEROS_TEST_REALM");
        var firstService = Setting("KERBEROS_TEST_SERVICE");
        var secondService = Setting("KERBEROS_TEST_CACHE_SECOND_SERVICE");
        var configuration = new KerberosConfiguration
        {
            Defaults = new KerberosLibraryDefaults { DefaultRealm = realm, UdpPreferenceLimit = 1 },
            Realms = [new KerberosRealmConfiguration(realm) { Kdcs = [endpoint] }],
        };
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var clock = new TestClock();
        await using var client = KerberosClient.WithPassword(Setting("KERBEROS_TEST_USERNAME"), realm,
            Setting("KERBEROS_TEST_PASSWORD"), configuration, new KerberosClientOptions { AutoRenewTickets = false, TimeProvider = clock });

        await client.LoginAsync(deadline.Token);
        var session = client.GetSessionTimes(realm);
        Check(session is not null && client.GetServiceCacheMetadata().Entries.Count == 0);

        var second = await client.GetServiceTicketAsync(secondService, deadline.Token);
        var first = await client.GetServiceTicketAsync(firstService, deadline.Token);
        var firstKey = first.Ticket.Service.ToString();
        var secondKey = second.Ticket.Service.ToString();
        Check(firstKey != secondKey);

        var snapshot = client.GetServiceCacheMetadata();
        var entries = snapshot.Entries;
        Check(entries.Count == 2);
        Check(entries[firstKey] == Metadata(first) && entries[secondKey] == Metadata(second));
        using var json = JsonDocument.Parse(snapshot.ToJson());
        Check(json.RootElement[0].EnumerateObject().Select(property => property.Name)
            .SequenceEqual(["SPN", "AuthTime", "StartTime", "EndTime", "RenewTill"]));

        clock.UtcNow = first.EndTime;
        Check(!client.TryGetCachedTicket(firstKey, out _) && client.GetServiceCacheMetadata().Entries[firstKey] == Metadata(first));
        clock.UtcNow = null;

        snapshot.Clear();
        client.RemoveCachedTicket(firstKey + "@" + realm);
        Check(client.GetServiceCacheMetadata().Entries.Count == 2 && entries.Count == 2);
        client.RemoveCachedTicket(firstKey);
        Check(await client.GetCachedTicketAsync(firstKey, deadline.Token) is null);
        Check(client.GetServiceCacheMetadata().Entries.Keys.SequenceEqual([secondKey]));
        await client.GetServiceTicketAsync(firstService, deadline.Token);
        Check(client.GetServiceCacheMetadata().Entries.Count == 2);

        var reads = Enumerable.Range(0, 12).Select(_ => Task.Run(() =>
        {
            var current = client.GetServiceCacheMetadata().Entries;
            Check(current.Count == 0 || (current.Count == 2 && current.ContainsKey(firstKey) && current.ContainsKey(secondKey)));
        }));
        await Task.WhenAll(reads.Append(Task.Run(client.ClearCachedTickets))).WaitAsync(deadline.Token);
        Check(client.GetServiceCacheMetadata().Entries.Count == 0 && entries.Count == 2);
        Check(await client.GetCachedTicketAsync(secondKey, deadline.Token) is null);
        Check(client.GetSessionTimes(realm) == session);
        await client.GetServiceTicketAsync(secondService, deadline.Token);
        Check(client.GetServiceCacheMetadata().Entries.Keys.SequenceEqual([secondKey]));

        await client.DisposeAsync();
        try { client.ClearCachedTickets(); }
        catch (ObjectDisposedException) { return; }
        throw new InvalidOperationException("Clearing a disposed client's cache should fail.");

        static KerberosServiceCacheEntry Metadata(KerberosServiceTicket ticket) => new KerberosServiceCacheEntry(ticket.Ticket.Service.ToString(), ticket.AuthTime, ticket.HasStartTime ? ticket.StartTime : default, ticket.EndTime, ticket.RenewUntil);
    }

    private static string Setting(string name) => Environment.GetEnvironmentVariable(name)
        ?? throw new InvalidOperationException($"Missing test setting {name}.");

    private static void Check(bool condition, [CallerArgumentExpression(nameof(condition))] string? expression = null)
    {
        if (!condition)
            throw new InvalidOperationException($"Cache consumer check failed: {expression}");
    }
}

sealed class TestClock : TimeProvider
{
    public DateTimeOffset? UtcNow { get; set; }
    public override DateTimeOffset GetUtcNow() => UtcNow ?? DateTimeOffset.UtcNow;
}
