using System.Globalization;

namespace Smb.Kerberos;

public sealed partial class KerberosClient
{
    private static readonly string EmptyKeytabJson = new Keytab().ToJson();
    private readonly KerberosCredentials diagnosticIdentity;
    private readonly bool fromCredentialCache;

    /// <summary>Writes the six redacted gokrb5 client detail sections without resolving KDCs.</summary>
    /// <remarks>Each section is written separately. Writer I/O failures are ignored, matching gokrb5.</remarks>
    public void Print(TextWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);
        string[] sections;
        gate.Wait();
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            sections = FormatClientDetailSections(Config);
        }
        finally { gate.Release(); }

        foreach (string section in sections)
        {
            try { writer.Write(section); }
            catch (Exception exception) when (exception is IOException or ObjectDisposedException) { }
        }
    }

    /// <summary>Prints the gokrb5 client details and resolves KDCs for its UDP and TCP report sections.</summary>
    /// <remarks>Both lookups use UDP service discovery. Each section is written separately and writer I/O failures are ignored.</remarks>
    /// <exception cref="KerberosException">The keytab or KDC checks reported errors.</exception>
    public async Task DiagnosticsAsync(TextWriter writer, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(writer);
        using var operation = BeginOperation(cancellationToken);
        CancellationToken token = operation.Token;
        string[] sections;
        KerberosConfiguration configuration;
        var errors = new List<string>();
        await gate.WaitAsync(token).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            configuration = Config;
            sections = FormatClientDetailSections(configuration);
            CheckKeytabEnctypes(configuration.Defaults, errors);
        }
        finally { gate.Release(); }

        foreach (string section in sections)
            await WriteDiagnosticSectionAsync(writer, section, token).ConfigureAwait(false);
        await WriteDiagnosticKdcHostsAsync(configuration, writer, "UDP", errors, token).ConfigureAwait(false);
        await WriteDiagnosticKdcHostsAsync(configuration, writer, "TCP", errors, token).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        if (errors.Count > 0)
            throw new KerberosException(KerberosErrorCode.Generic, string.Join('\n', errors));
    }

    private string[] FormatClientDetailSections(KerberosConfiguration configuration)
    {
        string credentials = diagnosticIdentity.ToJson(keytab?.Entries.Count > 0, !string.IsNullOrEmpty(password));
        string tgtSessions = GoJson.SerializeIndented(sessions.Count == 0 ? null : GoJson.OrderByKey(sessions).Select(pair => new
        {
            Realm = pair.Key,
            AuthTime = GoJson.FormatTime(pair.Value.Ticket.AuthTime),
            EndTime = GoJson.FormatTime(pair.Value.Ticket.EndTime),
            RenewTill = GoJson.FormatTime(pair.Value.Ticket.RenewUntil.GetValueOrDefault()),
            SessionKeyExpiration = GoJson.FormatTime(pair.Value.KeyExpiration.GetValueOrDefault())
        }));
        string keytabJson = keytab?.ToJson() ?? (fromCredentialCache ? "null" : EmptyKeytabJson);

        return
        [
            $"Credentials:\n{credentials}\n",
            $"TGT Sessions:\n{tgtSessions}\n",
            $"Service ticket cache:\n{CopyServiceCacheMetadata().ToJson()}\n",
            $"Settings:\n{options.ToJson()}\n",
            $"Krb5 config:\n{configuration.ToJson()}\n",
            $"Keytab:\n{keytabJson}\n"
        ];
    }

    private void CheckKeytabEnctypes(KerberosLibraryDefaults defaults, List<string> errors)
    {
        if (keytab is not { Entries.Count: > 0 })
            return;

        var available = keytab.Entries.Where(entry => entry.Realm == Realm).Select(entry => (int)entry.Key.Type).ToHashSet();
        foreach (EncryptionType type in defaults.GetInitialTicketTypes())
            if (!available.Contains((int)type))
                errors.Add(FormattableString.Invariant($"default_tkt_enctypes specifies {(int)type} but this enctype is not available in the client's keytab"));
        foreach (int type in defaults.PreferredPreauthenticationTypes)
            if (!available.Contains(type))
                errors.Add(FormattableString.Invariant($"preferred_preauth_types specifies {type} but this enctype is not available in the client's keytab"));
    }

    private async Task WriteDiagnosticKdcHostsAsync(KerberosConfiguration configuration, TextWriter writer, string label,
        List<string> errors, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        IReadOnlyList<string> hosts;
        try { hosts = await GetDiagnosticKdcHostsAsync(configuration, token).ConfigureAwait(false); }
        catch (Exception exception) when (exception is KerberosException or FormatException)
        {
            errors.Add($"error when resolving KDCs for {label} communication: {exception.Message}");
            hosts = [];
        }

        if (hosts.Count == 0)
        {
            errors.Add($"no KDCs resolved for communication via {label}.");
            return;
        }

        var orderedHosts = hosts.Select((host, index) => KeyValuePair.Create((index + 1).ToString(CultureInfo.InvariantCulture), host));
        string json = GoJson.SerializeIndented(GoJson.OrderByKey(orderedHosts).ToDictionary());
        await WriteDiagnosticSectionAsync(writer, $"{label} KDCs: {json}\n", token).ConfigureAwait(false);
    }

    private static async Task WriteDiagnosticSectionAsync(TextWriter writer, string section, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        try { await writer.WriteAsync(section.AsMemory(), token).ConfigureAwait(false); }
        catch (Exception exception) when (exception is IOException or ObjectDisposedException) { }
    }

    private async ValueTask<IReadOnlyList<string>> GetDiagnosticKdcHostsAsync(KerberosConfiguration configuration,
        CancellationToken token)
    {
        string realm = Realm.Length == 0 ? configuration.Defaults.DefaultRealm : Realm;
        // Configured hosts are printed verbatim, including their original port spelling.
        if (configuration.Realms.LastOrDefault(entry => entry.Name == realm)?.OrderKdcHosts() is { } hosts)
            return hosts;
        if (!configuration.Defaults.DnsLookupKdc)
            throw new KerberosException(KerberosErrorCode.Generic, $"no KDCs defined in configuration for realm {realm}");

        var endpoints = await DnsServiceDiscovery.LookupAsync("kerberos", tcp: false, realm, configuration.DnsResolvers, token)
            .ConfigureAwait(false);
        if (endpoints.Count == 0)
            throw new KerberosException(KerberosErrorCode.Generic, $"no KDC SRV records found for realm {realm}");
        return endpoints.Select(endpoint => endpoint.Host + ":" + endpoint.Port.ToString(CultureInfo.InvariantCulture)).ToArray();
    }

    private static KerberosCredentials CopyDiagnosticIdentity(KerberosCredentials identity)
    {
        var copy = new KerberosCredentials(identity.Principal, identity.Realm, identity.SessionIdText,
            hasAttributeMap: false, hasGroupMembershipMap: false)
        {
            Username = identity.Username,
            DisplayName = identity.DisplayName,
            Authenticated = identity.Authenticated,
            Human = identity.Human,
            AuthTime = identity.AuthTime,
            ValidUntil = identity.ValidUntil
        };
        copy.SetGoTimes(identity.GoAuthTime, identity.GoValidUntil);
        return copy;
    }
}
