namespace Smb.Kerberos;

public sealed class KerberosReplayCache
{
    private static readonly object Initialization = new object();
    private static KerberosReplayCache? shared;

    private readonly TimeProvider _clock;
    private readonly Dictionary<(string Client, DateTimeOffset Timestamp), ReplayEntry> _entries = [];
    private readonly ITimer? _cleanup;

    public KerberosReplayCache(TimeProvider? clock = null) : this(clock ?? TimeProvider.System, null) { }

    private KerberosReplayCache(TimeProvider clock, TimeSpan? retention)
    {
        _clock = clock;
        if (retention.HasValue)
        {
            var interval = retention.Value <= TimeSpan.Zero ? TimeSpan.FromSeconds(1) : retention.Value;
            if (interval > TimeSpan.FromDays(30))
                interval = TimeSpan.FromDays(30);
            _cleanup = clock.CreateTimer(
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
        lock (_entries)
            _entries[key] = new ReplayEntry(service, _clock.GetUtcNow());
    }

    public bool IsReplay(PrincipalName service, KerberosAuthenticator authenticator)
    {
        var key = Identity(authenticator);
        lock (_entries)
        {
            if (_entries.TryGetValue(key, out var previous) && previous.Service.Matches(service))
                return true;
            _entries[key] = new ReplayEntry(service, _clock.GetUtcNow());
            return false;
        }
    }

    public void ClearOldEntries(TimeSpan retention)
    {
        var now = _clock.GetUtcNow();
        lock (_entries)
        {
            foreach (var (key, entry) in _entries)
                if (now - entry.Recorded > retention)
                    _entries.Remove(key);
        }
    }

    private static (string Client, DateTimeOffset Timestamp) Identity(KerberosAuthenticator authenticator)
        => (authenticator.Client.ToString(),
            authenticator.Time.AddTicks((long)authenticator.Microseconds * TimeSpan.TicksPerMicrosecond));

    private sealed record ReplayEntry
    {
        public PrincipalName Service { get; init; }
        public DateTimeOffset Recorded { get; init; }

        public ReplayEntry(PrincipalName Service, DateTimeOffset Recorded)
        {
            this.Service = Service;
            this.Recorded = Recorded;
        }

        public void Deconstruct(out PrincipalName Service, out DateTimeOffset Recorded)
        {
            Service = this.Service;
            Recorded = this.Recorded;
        }
    }
}
