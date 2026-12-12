using System.Globalization;
using System.Text.Json.Nodes;

namespace Smb.Kerberos;

public sealed partial class KerberosClient
{
    private readonly KerberosCredentials _diagnosticIdentity;
    private readonly bool _fromCredentialCache;

    /// <summary>Writes the six redacted gokrb5 client detail sections without resolving KDCs.</summary>
    /// <remarks>Each section is written separately. Writer I/O failures are ignored, matching gokrb5.</remarks>
    public void Print(TextWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);
        string[] sections;
        _gate.Wait();

        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            sections = FormatClientDetailSections(Config);
        }
        finally
        {
            _gate.Release();
        }

        foreach (var section in sections)
        {
            try
            {
                writer.Write(section);
            }
            catch (Exception exception) when (exception is IOException or ObjectDisposedException)
            {
            }
        }
    }

    /// <summary>Prints the gokrb5 client details and resolves KDCs for its UDP and TCP report sections.</summary>
    /// <remarks>Both lookups use UDP service discovery. Each section is written separately and writer I/O failures are ignored.</remarks>
    /// <exception cref="KerberosException">The keytab or KDC checks reported errors.</exception>
    public async Task DiagnosticsAsync(TextWriter writer, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(writer);

        using var operation = BeginOperation(cancellationToken);
        var token = operation.Token;
        string[] sections;
        KerberosConfiguration configuration;

        var errors = new List<string>();
        await _gate.WaitAsync(token).ConfigureAwait(false);

        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            configuration = Config;
            sections = FormatClientDetailSections(configuration);
            CheckKeytabEnctypes(configuration.Defaults, errors);
        }
        finally
        {
            _gate.Release();
        }

        foreach (var section in sections)
            await WriteDiagnosticSectionAsync(writer, section, token).ConfigureAwait(false);

        await WriteDiagnosticKdcHostsAsync(configuration, writer, "UDP", errors, token).ConfigureAwait(false);
        await WriteDiagnosticKdcHostsAsync(configuration, writer, "TCP", errors, token).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        if (errors.Count > 0)
            throw new KerberosException(KerberosErrorCode.Generic, string.Join('\n', errors));
    }

    private string[] FormatClientDetailSections(KerberosConfiguration configuration)
    {
        var credentials = _diagnosticIdentity.ToJson(_keytab?.Entries.Count > 0, !string.IsNullOrEmpty(_password));
        var sessions = new JsonArray();
        foreach (var (realm, session) in GoJson.OrderByKey(_sessions))
        {
            sessions.Add((JsonNode)new JsonObject
            {
                ["Realm"] = realm,
                ["AuthTime"] = GoJson.FormatTime(session.Ticket.AuthTime),
                ["EndTime"] = GoJson.FormatTime(session.Ticket.EndTime),
                ["RenewTill"] = GoJson.FormatTime(session.Ticket.RenewUntil.GetValueOrDefault()),
                ["SessionKeyExpiration"] = GoJson.FormatTime(session.KeyExpiration.GetValueOrDefault()),
            });
        }

        var tgtSessions = GoJson.SerializeIndented(sessions.Count == 0 ? null : sessions);
        var keytabJson = _keytab?.ToJson() ?? (_fromCredentialCache ? "null" : new Keytab().ToJson());

        return
        [
            $"Credentials:\n{credentials}\n",
            $"TGT Sessions:\n{tgtSessions}\n",
            $"Service ticket cache:\n{CopyServiceCacheMetadata().ToJson()}\n",
            $"Settings:\n{_options.ToJson()}\n",
            $"Krb5 config:\n{configuration.ToJson()}\n",
            $"Keytab:\n{keytabJson}\n",
        ];
    }

    private void CheckKeytabEnctypes(KerberosLibraryDefaults defaults, List<string> errors)
    {
        if (_keytab is not { Entries.Count: > 0 })
            return;

        var available = _keytab.Entries.Where(entry => entry.Realm == Realm).Select(entry => (int)entry.Key.Type).ToHashSet();
        foreach (var type in defaults.GetInitialTicketTypes())
        {
            if (!available.Contains((int)type))
                errors.Add(FormattableString.Invariant($"default_tkt_enctypes specifies {(int)type} but this enctype is not available in the client's keytab"));
        }

        foreach (var type in defaults.PreferredPreauthenticationTypes)
        {
            if (!available.Contains(type))
                errors.Add(FormattableString.Invariant($"preferred_preauth_types specifies {type} but this enctype is not available in the client's keytab"));
        }
    }

    private async Task WriteDiagnosticKdcHostsAsync(KerberosConfiguration configuration, TextWriter writer, string label, List<string> errors, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        IReadOnlyList<string> hosts;

        try
        {
            hosts = await configuration.GetKdcHostsAsync(Realm, tcp: false, token).ConfigureAwait(false);
        }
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
        var hostMap = new JsonObject();
        foreach (var (index, host) in GoJson.OrderByKey(orderedHosts))
            hostMap.Add(index, host);

        var json = GoJson.SerializeIndented(hostMap);
        await WriteDiagnosticSectionAsync(writer, $"{label} KDCs: {json}\n", token).ConfigureAwait(false);
    }

    private static async Task WriteDiagnosticSectionAsync(TextWriter writer, string section, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        try
        {
            await writer.WriteAsync(section.AsMemory(), token).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is IOException or ObjectDisposedException)
        {
        }
    }

    private static KerberosCredentials CopyDiagnosticIdentity(KerberosCredentials identity)
    {
        var copy = new KerberosCredentials(identity.Principal, identity.Realm, identity.SessionIdText, hasAttributeMap: false, hasGroupMembershipMap: false)
        {
            Username = identity.Username,
            DisplayName = identity.DisplayName,
            Authenticated = identity.Authenticated,
            Human = identity.Human,
            AuthTime = identity.AuthTime,
            ValidUntil = identity.ValidUntil,
        };
        copy.SetGoTimes(identity.GoAuthTime, identity.GoValidUntil);
        return copy;
    }
}
