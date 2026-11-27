namespace Smb.Kerberos;

public sealed class KerberosReplayCache
{
    private static readonly object Initialization = new object();
    private static KerberosReplayCache? shared;

    private readonly TimeProvider clock;
    private readonly Dictionary<(string Client, DateTimeOffset Timestamp), ReplayEntry> entries = [];
    private readonly ITimer? cleanup;

    public KerberosReplayCache(TimeProvider? clock = null) : this(clock ?? TimeProvider.System, null) { }

    private KerberosReplayCache(TimeProvider clock, TimeSpan? retention)
    {
        this.clock = clock;
        if (retention.HasValue)
        {
            var interval = retention.Value <= TimeSpan.Zero ? TimeSpan.FromSeconds(1) : retention.Value;
            if (interval > TimeSpan.FromDays(30))
                interval = TimeSpan.FromDays(30);
            cleanup = clock.CreateTimer(
                _ => ClearOldEntries(retention.Value), null, interval, interval);
        }
    }

    public static KerberosReplayCache GetShared(TimeSpan retention)
    {
        lock (Initialization)
            return shared ??= new KerberosReplayCache(TimeProvider.System, retention);
    }

    public void AddEntry(PrincipalName service, KerberosAuthenticator authenticator)
    {
        var key = Identity(authenticator);
        lock (entries)
            entries[key] = new ReplayEntry(service, clock.GetUtcNow());
    }

    public bool IsReplay(PrincipalName service, KerberosAuthenticator authenticator)
    {
        var key = Identity(authenticator);
        lock (entries)
        {
            if (entries.TryGetValue(key, out var previous) && previous.Service.Matches(service))
                return true;
            entries[key] = new ReplayEntry(service, clock.GetUtcNow());
            return false;
        }
    }

    public void ClearOldEntries(TimeSpan retention)
    {
        var now = clock.GetUtcNow();
        lock (entries)
        {
            foreach (var (key, entry) in entries)
                if (now - entry.Recorded > retention)
                    entries.Remove(key);
        }
    }

    private static (string Client, DateTimeOffset Timestamp) Identity(KerberosAuthenticator authenticator)
        => (authenticator.Client.ToString(),
            authenticator.Time.AddTicks((long)authenticator.Microseconds * TimeSpan.TicksPerMicrosecond));

    private sealed record ReplayEntry(PrincipalName Service, DateTimeOffset Recorded);
}
