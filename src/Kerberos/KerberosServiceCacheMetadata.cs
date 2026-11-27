using System.Collections.ObjectModel;

namespace Smb.Kerberos;

/// <summary>Service principal and timestamps for a cached Kerberos ticket.</summary>
public sealed record KerberosServiceCacheEntry
{
    public string Spn { get; init; }
    public DateTimeOffset AuthTime { get; init; }
    public DateTimeOffset StartTime { get; init; }
    public DateTimeOffset EndTime { get; init; }
    public DateTimeOffset? RenewTill { get; init; }

    public KerberosServiceCacheEntry(
        string Spn,
        DateTimeOffset AuthTime,
        DateTimeOffset StartTime,
        DateTimeOffset EndTime,
        DateTimeOffset? RenewTill = null)
    {
        this.Spn = Spn;
        this.AuthTime = AuthTime;
        this.StartTime = StartTime;
        this.EndTime = EndTime;
        this.RenewTill = RenewTill;
    }

    public void Deconstruct(
        out string Spn,
        out DateTimeOffset AuthTime,
        out DateTimeOffset StartTime,
        out DateTimeOffset EndTime,
        out DateTimeOffset? RenewTill)
    {
        Spn = this.Spn;
        AuthTime = this.AuthTime;
        StartTime = this.StartTime;
        EndTime = this.EndTime;
        RenewTill = this.RenewTill;
    }
}

/// <summary>A detached view of Kerberos service ticket cache metadata.</summary>
public sealed class KerberosServiceCacheMetadata
{
    private readonly Lock _gate = new Lock();
    private readonly Dictionary<string, KerberosServiceCacheEntry> _entries;

    /// <summary>Returns a read-only snapshot with ordinal key lookup and enumeration in UTF-8 key order.</summary>
    public IReadOnlyDictionary<string, KerberosServiceCacheEntry> Entries
    {
        get
        {
            lock (_gate)
            {
                var snapshot = new OrderedDictionary<string, KerberosServiceCacheEntry>(_entries.Count, StringComparer.Ordinal);
                foreach (var pair in GoJson.OrderByKey(_entries))
                    snapshot.Add(pair.Key, pair.Value);
                return new ReadOnlyDictionary<string, KerberosServiceCacheEntry>(snapshot);
            }
        }
    }

    public KerberosServiceCacheMetadata() : this([]) { }

    /// <summary>Copies entries and their lookup keys into a new metadata view.</summary>
    public KerberosServiceCacheMetadata(IEnumerable<KeyValuePair<string, KerberosServiceCacheEntry>> entries)
        => _entries = new Dictionary<string, KerberosServiceCacheEntry>(entries, StringComparer.Ordinal);

    /// <summary>Removes the entry with the given lookup key from this view.</summary>
    public bool RemoveEntry(string key)
    {
        lock (_gate)
            return _entries.Remove(key);
    }

    /// <summary>Removes all entries from this view.</summary>
    public void Clear()
    {
        lock (_gate)
            _entries.Clear();
    }

    /// <summary>Returns gokrb5-compatible redacted JSON ordered by lookup key.</summary>
    public string ToJson()
    {
        lock (_gate)
        {
            return GoJson.SerializeIndented(_entries.Count == 0 ? null : GoJson.OrderByKey(_entries).Select(pair => new
            {
                SPN = pair.Value.Spn,
                AuthTime = GoJson.FormatTime(pair.Value.AuthTime),
                StartTime = GoJson.FormatTime(pair.Value.StartTime),
                EndTime = GoJson.FormatTime(pair.Value.EndTime),
                RenewTill = GoJson.FormatTime(pair.Value.RenewTill.GetValueOrDefault())
            }));
        }
    }
}
