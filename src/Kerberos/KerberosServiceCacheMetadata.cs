using System.Collections.ObjectModel;

namespace Smb.Kerberos;

/// <summary>Service principal and timestamps for a cached Kerberos ticket.</summary>
public sealed record KerberosServiceCacheEntry(string Spn, DateTimeOffset AuthTime, DateTimeOffset StartTime,
    DateTimeOffset EndTime, DateTimeOffset? RenewTill = null);

/// <summary>A detached view of Kerberos service ticket cache metadata.</summary>
public sealed class KerberosServiceCacheMetadata
{
    private readonly Lock gate = new Lock();
    private readonly Dictionary<string, KerberosServiceCacheEntry> entries;

    public KerberosServiceCacheMetadata() : this([]) { }

    /// <summary>Copies entries and their lookup keys into a new metadata view.</summary>
    public KerberosServiceCacheMetadata(IEnumerable<KeyValuePair<string, KerberosServiceCacheEntry>> entries)
        => this.entries = new Dictionary<string, KerberosServiceCacheEntry>(entries, StringComparer.Ordinal);

    /// <summary>Returns a read-only snapshot with ordinal key lookup and enumeration in UTF-8 key order.</summary>
    public IReadOnlyDictionary<string, KerberosServiceCacheEntry> Entries
    {
        get
        {
            lock (gate)
            {
                var snapshot = new OrderedDictionary<string, KerberosServiceCacheEntry>(entries.Count, StringComparer.Ordinal);
                foreach (var pair in GoJson.OrderByKey(entries))
                    snapshot.Add(pair.Key, pair.Value);
                return new ReadOnlyDictionary<string, KerberosServiceCacheEntry>(snapshot);
            }
        }
    }

    /// <summary>Removes the entry with the given lookup key from this view.</summary>
    public bool RemoveEntry(string key)
    {
        lock (gate)
            return entries.Remove(key);
    }

    /// <summary>Removes all entries from this view.</summary>
    public void Clear()
    {
        lock (gate)
            entries.Clear();
    }

    /// <summary>Returns gokrb5-compatible redacted JSON ordered by lookup key.</summary>
    public string ToJson()
    {
        lock (gate)
        {
            return GoJson.SerializeIndented(entries.Count == 0 ? null : GoJson.OrderByKey(entries).Select(pair => new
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
