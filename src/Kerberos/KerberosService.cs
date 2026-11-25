using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;

namespace Smb.Kerberos;

public sealed record KerberosServiceOptions
{
    public TimeSpan MaxClockSkew { get; init; } = TimeSpan.FromMinutes(5);
    public string? KeytabPrincipal { get; init; }
    public bool DecodePac { get; init; } = true;
    public bool RequireValidPac { get; init; }
    public bool RequireHostAddress { get; init; }
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
    public Action<string>? Logger { get; init; }
}

public sealed record KerberosAcceptance(string Username, string Realm, byte[] SessionKey, byte[] OutputToken,
    IReadOnlyList<string> Groups, DateTimeOffset ValidUntil);

public sealed class KerberosService
{
    private readonly Keytab keytab;
    private readonly KerberosServiceOptions options;
    private readonly PrincipalName? keytabPrincipal;
    private readonly TimeSpan skew;
    private readonly ReplayCache replayCache = new();

    public KerberosService(Keytab keytab, KerberosServiceOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(keytab);
        this.keytab = keytab;
        this.options = options ?? new();
        if (this.options.KeytabPrincipal is not null)
            keytabPrincipal = PrincipalName.Parse(this.options.KeytabPrincipal).Name;
        skew = this.options.MaxClockSkew == TimeSpan.Zero ? TimeSpan.FromMinutes(5) : this.options.MaxClockSkew;
    }

    public KerberosAcceptance Accept(ReadOnlyMemory<byte> token, IPAddress? clientAddress = null)
    {
        ApplicationRequest request;
        try
        {
            ReadOnlyMemory<byte> mechanismToken = token;
            try
            {
                var (initial, response) = Spnego.Decode(token);
                mechanismToken = (initial?.MechanismToken ?? response?.ResponseToken) ??
                    throw new KerberosException(KerberosErrorCode.MessageType, "SPNEGO token contains no mechanism token.");
            }
            catch (AsnContentException)
            {
                // Direct Kerberos GSS tokens are accepted by the SMB Kerberos adapter.
            }

            request = Spnego.DecodeKerberosRequest(mechanismToken);
        }
        catch (Exception exception) when (exception is AsnContentException or OverflowException)
        {
            throw new KerberosException(KerberosErrorCode.MessageType, "Invalid Kerberos application token.", exception);
        }
        return Verify(request, clientAddress);
    }

    public KerberosAcceptance Verify(ApplicationRequest request, IPAddress? clientAddress = null)
    {
        Ticket envelope = request.Ticket;
        (EncryptionKey serviceKey, _) = keytab.GetEncryptionKey(keytabPrincipal ?? envelope.Service,
            envelope.Realm, envelope.EncryptedPart.KeyVersion, envelope.EncryptedPart.Type);

        EncryptionKey? sessionKey = null;
        EncryptionKey? subkey = null;
        try
        {
            EncryptedTicketPart ticket = envelope.Decrypt(serviceKey);
            sessionKey = ticket.Key;
            DateTimeOffset now = options.TimeProvider.GetUtcNow();
            if ((ticket.StartTime ?? DateTimeOffset.MinValue) - now > skew || ticket.Flags.IsSet(7))
                throw new KerberosException(KerberosErrorCode.TicketNotYetValid, "The service ticket is not yet valid.");
            if (now - ticket.EndTime > skew)
                throw new KerberosException(KerberosErrorCode.TicketExpired, "The service ticket has expired.");

            HostAddress? host = clientAddress is null ? null : HostAddress.FromIpAddress(clientAddress);
            if ((ticket.Addresses.Count > 0 && (host is null || !ticket.Addresses.Any(host.Matches))) ||
                (options.RequireHostAddress && ticket.Addresses.Count == 0))
                throw new KerberosException(KerberosErrorCode.BadAddress, "The client address does not match the service ticket.");

            var authenticator = request.DecryptAuthenticator(ticket.Key);
            subkey = authenticator.Subkey;
            if (!authenticator.Client.Matches(ticket.Client))
                throw new KerberosException(KerberosErrorCode.BadMatch, "The client principal differs between the ticket and authenticator.");
            DateTimeOffset presented = authenticator.Time.AddTicks((long)authenticator.Microseconds * TimeSpan.TicksPerMicrosecond);
            if ((presented - now).Duration() > skew)
                throw new KerberosException(KerberosErrorCode.ClockSkew, "Clock skew between the service and the client is too large.");
            if (replayCache.IsReplay(envelope.Service, authenticator, presented, now, skew))
                throw new KerberosException(KerberosErrorCode.Repeat, "Kerberos authenticator replay detected.");

            IReadOnlyList<string> groups = [];
            if (options.DecodePac)
            {
                try
                {
                    groups = KerberosPac.FindAndVerify(ticket.AuthorizationData, serviceKey, options.Logger)?.GroupSids ?? [];
                }
                catch (Exception ex) when (!options.RequireValidPac && ex is FormatException or KerberosException)
                {
                    options.Logger?.Invoke(ex.Message);
                }
            }

            EncryptionKey selected = subkey is { Value.Length: > 0 } ? subkey : ticket.Key;
            byte[] response = new SpnegoResponseToken(SpnegoState.AcceptCompleted, Spnego.KerberosOid).Encode();
            return new(authenticator.Client.ToString(), authenticator.Realm, selected.Value.ToArray(), response, groups, ticket.EndTime);
        }
        catch (Exception exception) when (exception is AsnContentException or CryptographicException or ArgumentOutOfRangeException or OverflowException)
        {
            throw new KerberosException(KerberosErrorCode.BadIntegrity, "Invalid encrypted Kerberos application exchange.", exception);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(serviceKey.Value);
            if (sessionKey is not null)
                CryptographicOperations.ZeroMemory(sessionKey.Value);
            if (subkey is not null)
                CryptographicOperations.ZeroMemory(subkey.Value);
        }
    }

    private sealed class ReplayCache
    {
        private readonly Dictionary<(string Client, DateTimeOffset Timestamp), ReplayEntry> entries = [];
        private readonly PriorityQueue<((string Client, DateTimeOffset Timestamp) Identity, ReplayEntry Entry), DateTimeOffset> expiry = new();

        public bool IsReplay(PrincipalName service, KerberosAuthenticator authenticator,
            DateTimeOffset presented, DateTimeOffset now, TimeSpan skew)
        {
            var identity = (authenticator.Client.ToString(), presented);
            lock (entries)
            {
                while (expiry.TryPeek(out var queued, out DateTimeOffset time) && time < now)
                {
                    expiry.Dequeue();
                    if (entries.TryGetValue(queued.Identity, out ReplayEntry? current) && ReferenceEquals(current, queued.Entry))
                        entries.Remove(queued.Identity);
                }

                if (entries.TryGetValue(identity, out ReplayEntry? previous) && previous.Service.Matches(service))
                    return true;

                ReplayEntry entry = new(service);
                entries[identity] = entry;
                expiry.Enqueue((identity, entry), now.Add(skew));
                return false;
            }
        }

        private sealed record ReplayEntry(PrincipalName Service);
    }
}
