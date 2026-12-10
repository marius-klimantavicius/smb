namespace Smb.Kerberos;

public sealed partial class KerberosClient
{
    private static string GetCredentialCachePath(string name)
    {
        if (name.StartsWith("FILE:", StringComparison.Ordinal))
            name = name[5..];
        else if (!Path.IsPathRooted(name) && name.IndexOf(':') >= 0)
            throw new ArgumentException("Expected a filesystem path or a FILE: credential cache name.", nameof(name));

        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        return Path.GetFullPath(name);
    }

    private void ImportCredentialCache(CredentialCache cache, bool requireTgt)
    {
        foreach (var entry in cache.GetEntries())
        {
            if (!cache.IsOrdinaryEntry(entry) || entry.EndTime == DateTimeOffset.UnixEpoch)
                continue;

            var ticket = FromCacheEntry(entry);
            if (CredentialCache.IsTgt(entry) && ticket.Ticket.Service.Matches(entry.Service.Principal) && ticket.Ticket.Realm == entry.Service.Realm)
            {
                var realm = entry.Service.Principal.Components[1];
                _sessions[realm] = new AcquiredTicket(ticket, null, ticket.HasStartTime ? ticket.StartTime : null);
                if (_credentialCachePath is not null)
                    continue;

                // The explicit cache import also exposes TGTs through the legacy service-cache API.
                ticket = Copy(ticket);
            }

            StoreServiceTicket(ticket, ticket.Ticket.Realm, ticket.HasStartTime ? ticket.StartTime : null, imported: true);
        }

        if (requireTgt && !_sessions.ContainsKey(Realm))
            throw new KerberosException(KerberosErrorCode.NoKey, "No ticket-granting ticket exists in the credential cache.");
    }

    private void PersistTicket(KerberosServiceTicket ticket)
    {
        if (_credentialCachePath is null)
            return;

        var entry = new CredentialCacheEntry(new RealmPrincipal(ticket.Client, ticket.ClientRealm),
            new RealmPrincipal(ticket.Ticket.Service, ticket.Ticket.Realm), ticket.SessionKey, ticket.AuthTime,
            ticket.HasStartTime ? ticket.StartTime : DateTimeOffset.UnixEpoch, ticket.EndTime, ticket.RenewUntil ?? DateTimeOffset.UnixEpoch,
            false, ticket.Flags, ticket.Addresses, [], ticket.Ticket.Encode(), []);
        CredentialCache.UpdateFile(_credentialCachePath, new RealmPrincipal(Principal, Realm), cache =>
        {
            cache.ReplaceEntry(entry);
            return true;
        });
    }

    private void RemoveFileServiceTickets(string? spn)
    {
        if (_credentialCachePath is not null)
            CredentialCache.UpdateFile(_credentialCachePath, new RealmPrincipal(Principal, Realm), cache => cache.RemoveServiceEntries(spn));
    }
}
