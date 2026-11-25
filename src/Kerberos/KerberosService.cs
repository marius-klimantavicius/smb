using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;

namespace Smb.Kerberos;

public sealed record KerberosServiceOptions
{
    public TimeSpan MaxClockSkew { get; init; } = TimeSpan.FromMinutes(5);
    public string? KeytabPrincipal { get; init; }
    public bool DecodePac { get; init; } = true;
    public bool RequireValidPac { get; init; } = true;
    public bool RequireHostAddress { get; init; }
    public IPAddress? ClientAddress { get; init; }
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
    public Action<string>? Logger { get; init; }
}

public sealed record KerberosAcceptance(string Username, string Realm, byte[] SessionKey, byte[] OutputToken,
    IReadOnlyList<string> Groups, DateTimeOffset ValidUntil)
{
    public KerberosCredentials? Credentials { get; init; }
    public VerifiedKerberosPac? Pac { get; init; }
}

public sealed class KerberosService
{
    private readonly Keytab keytab;
    private readonly KerberosServiceOptions options;
    private readonly PrincipalName? keytabPrincipal;
    private readonly TimeSpan skew;
    private readonly KerberosReplayCache? replayCache;

    internal TimeProvider Clock => options.TimeProvider;

    internal void Log(string message) => options.Logger?.Invoke(message);

    internal void Log(string format, object?[] arguments)
        => KerberosLog.Write(options.Logger, format, arguments);

    public KerberosService(Keytab keytab, KerberosServiceOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(keytab);
        this.keytab = keytab;
        this.options = options ?? new();
        if (this.options.KeytabPrincipal is not null)
            keytabPrincipal = PrincipalName.Parse(this.options.KeytabPrincipal).Name;
        skew = this.options.MaxClockSkew == TimeSpan.Zero ? TimeSpan.FromMinutes(5) : this.options.MaxClockSkew;
        if (this.options.TimeProvider != TimeProvider.System)
            replayCache = new KerberosReplayCache(this.options.TimeProvider);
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
            envelope.ValidateLifetime(ticket.StartTime, ticket.EndTime, ticket.Flags, skew, now);

            IPAddress? address = options.ClientAddress ?? clientAddress;
            HostAddress? host = address is null ? null : HostAddress.FromIpAddress(address);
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

            // Go checks authenticator skew for omitted starts. Still enforce the effective start before acceptance.
            if (ticket.StartTime is null && ticket.AuthTime - now > skew)
                envelope.ValidateLifetime(ticket.AuthTime, ticket.EndTime, ticket.Flags, skew, now);

            replayCache?.ClearOldEntries(skew);
            if ((replayCache ?? KerberosReplayCache.GetShared(skew)).IsReplay(envelope.Service, authenticator))
                throw new KerberosException(KerberosErrorCode.Repeat, "Kerberos authenticator replay detected.");

            VerifiedKerberosPac? pac = null;
            if (options.DecodePac)
            {
                try
                {
                    pac = KerberosPac.FindAndVerify(ticket.AuthorizationData, serviceKey, options.Logger);
                }
                catch (Exception ex) when (!options.RequireValidPac && ex is FormatException or KerberosException)
                {
                    options.Logger?.Invoke(ex.Message);
                }
            }

            EncryptionKey selected = subkey is { Value.Length: > 0 } ? subkey : ticket.Key;
            byte[] response = new SpnegoResponseToken(SpnegoState.AcceptCompleted, Spnego.KerberosOid).Encode();
            var credentials = new KerberosCredentials(authenticator.Client, authenticator.Realm)
            {
                Authenticated = true, AuthTime = now, ValidUntil = ticket.EndTime
            };
            if (pac is not null)
                credentials.ApplyActiveDirectory(pac.Logon);
            return new(authenticator.Client.ToString(), authenticator.Realm, selected.Value.ToArray(), response,
                pac?.GroupSids ?? [], ticket.EndTime) { Credentials = credentials, Pac = pac };
        }
        catch (Exception exception) when (exception is AsnContentException or CryptographicException or FormatException or ArgumentOutOfRangeException or OverflowException)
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

}
