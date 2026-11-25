namespace Smb.Kerberos;

/// <summary>Service principal and timestamps for a cached Kerberos ticket.</summary>
public sealed record KerberosServiceCacheEntry(string Spn, DateTimeOffset AuthTime, DateTimeOffset StartTime,
    DateTimeOffset EndTime, DateTimeOffset? RenewTill = null);

/// <summary>A detached view of Kerberos service ticket cache metadata.</summary>
public sealed class KerberosServiceCacheMetadata
{
    private readonly Lock gate = new();
    private readonly Dictionary<string, KerberosServiceCacheEntry> entries;

    public KerberosServiceCacheMetadata() : this([]) { }

    /// <summary>Copies entries and their lookup keys into a new metadata view.</summary>
    public KerberosServiceCacheMetadata(IEnumerable<KeyValuePair<string, KerberosServiceCacheEntry>> entries)
        => this.entries = new(entries, StringComparer.Ordinal);

    /// <summary>Removes the entry with the given lookup key from this view.</summary>
    public bool RemoveEntry(string key)
    {
        lock (gate)
            return entries.Remove(key);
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
