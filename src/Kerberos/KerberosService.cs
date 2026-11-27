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

public sealed record KerberosAcceptance
{
    public string Username { get; init; }
    public string Realm { get; init; }
    public byte[] SessionKey { get; init; }
    public byte[] OutputToken { get; init; }
    public IReadOnlyList<string> Groups { get; init; }
    public DateTimeOffset ValidUntil { get; init; }

    public KerberosCredentials? Credentials { get; init; }
    public VerifiedKerberosPac? Pac { get; init; }

    /// <summary>Whether the output token completes mutual authentication with an AP-REP.</summary>
    public bool MutualAuthentication { get; init; }

    /// <summary>Metadata from the service ticket accepted by the verifier.</summary>
    public KerberosTicketMetadata? Ticket { get; init; }

    /// <summary>Metadata from the authenticator accepted by the verifier.</summary>
    public KerberosAuthenticatorMetadata? Authenticator { get; init; }

    public KerberosAcceptance(
        string Username,
        string Realm,
        byte[] SessionKey,
        byte[] OutputToken,
        IReadOnlyList<string> Groups,
        DateTimeOffset ValidUntil)
    {
        this.Username = Username;
        this.Realm = Realm;
        this.SessionKey = SessionKey;
        this.OutputToken = OutputToken;
        this.Groups = Groups;
        this.ValidUntil = ValidUntil;
    }

    public void Deconstruct(
        out string Username,
        out string Realm,
        out byte[] SessionKey,
        out byte[] OutputToken,
        out IReadOnlyList<string> Groups,
        out DateTimeOffset ValidUntil)
    {
        Username = this.Username;
        Realm = this.Realm;
        SessionKey = this.SessionKey;
        OutputToken = this.OutputToken;
        Groups = this.Groups;
        ValidUntil = this.ValidUntil;
    }
}

/// <summary>Metadata from the envelope and decrypted body of an accepted service ticket, including top-level authorization data type IDs.</summary>
public sealed record KerberosTicketMetadata
{
    public int Version { get; init; }
    public string Realm { get; init; }
    public PrincipalName Service { get; init; }
    public string ClientRealm { get; init; }
    public PrincipalName Client { get; init; }
    public KerberosFlags Flags { get; init; }
    public TransitedEncoding Transited { get; init; }
    public DateTimeOffset AuthTime { get; init; }
    public DateTimeOffset? EncodedStartTime { get; init; }
    public DateTimeOffset EndTime { get; init; }
    public DateTimeOffset? RenewUntil { get; init; }
    public IReadOnlyList<HostAddress> Addresses { get; init; }
    public IReadOnlyList<int> AuthorizationDataTypes { get; init; }

    /// <summary>The effective start time, using the authentication time when the ticket omits its start time.</summary>
    public DateTimeOffset StartTime => EncodedStartTime ?? AuthTime;

    public KerberosTicketMetadata(
        int Version,
        string Realm,
        PrincipalName Service,
        string ClientRealm,
        PrincipalName Client,
        KerberosFlags Flags,
        TransitedEncoding Transited,
        DateTimeOffset AuthTime,
        DateTimeOffset? EncodedStartTime,
        DateTimeOffset EndTime,
        DateTimeOffset? RenewUntil,
        IReadOnlyList<HostAddress> Addresses,
        IReadOnlyList<int> AuthorizationDataTypes)
    {
        this.Version = Version;
        this.Realm = Realm;
        this.Service = Service;
        this.ClientRealm = ClientRealm;
        this.Client = Client;
        this.Flags = Flags;
        this.Transited = Transited;
        this.AuthTime = AuthTime;
        this.EncodedStartTime = EncodedStartTime;
        this.EndTime = EndTime;
        this.RenewUntil = RenewUntil;
        this.Addresses = Addresses;
        this.AuthorizationDataTypes = AuthorizationDataTypes;
    }

    public void Deconstruct(
        out int Version,
        out string Realm,
        out PrincipalName Service,
        out string ClientRealm,
        out PrincipalName Client,
        out KerberosFlags Flags,
        out TransitedEncoding Transited,
        out DateTimeOffset AuthTime,
        out DateTimeOffset? EncodedStartTime,
        out DateTimeOffset EndTime,
        out DateTimeOffset? RenewUntil,
        out IReadOnlyList<HostAddress> Addresses,
        out IReadOnlyList<int> AuthorizationDataTypes)
    {
        Version = this.Version;
        Realm = this.Realm;
        Service = this.Service;
        ClientRealm = this.ClientRealm;
        Client = this.Client;
        Flags = this.Flags;
        Transited = this.Transited;
        AuthTime = this.AuthTime;
        EncodedStartTime = this.EncodedStartTime;
        EndTime = this.EndTime;
        RenewUntil = this.RenewUntil;
        Addresses = this.Addresses;
        AuthorizationDataTypes = this.AuthorizationDataTypes;
    }
}

/// <summary>Metadata from a decrypted authenticator, with checksum, subkey, and top-level authorization data represented by their type IDs.</summary>
public sealed record KerberosAuthenticatorMetadata
{
    public int Version { get; init; }
    public string Realm { get; init; }
    public PrincipalName Client { get; init; }
    public DateTimeOffset Time { get; init; }
    public int Microseconds { get; init; }
    public long SequenceNumber { get; init; }
    public int? ChecksumType { get; init; }
    public EncryptionType? SubkeyType { get; init; }
    public bool HasAuthorizationData { get; init; }
    public IReadOnlyList<int> AuthorizationDataTypes { get; init; }

    public KerberosAuthenticatorMetadata(
        int Version,
        string Realm,
        PrincipalName Client,
        DateTimeOffset Time,
        int Microseconds,
        long SequenceNumber,
        int? ChecksumType,
        EncryptionType? SubkeyType,
        bool HasAuthorizationData,
        IReadOnlyList<int> AuthorizationDataTypes)
    {
        this.Version = Version;
        this.Realm = Realm;
        this.Client = Client;
        this.Time = Time;
        this.Microseconds = Microseconds;
        this.SequenceNumber = SequenceNumber;
        this.ChecksumType = ChecksumType;
        this.SubkeyType = SubkeyType;
        this.HasAuthorizationData = HasAuthorizationData;
        this.AuthorizationDataTypes = AuthorizationDataTypes;
    }

    public void Deconstruct(
        out int Version,
        out string Realm,
        out PrincipalName Client,
        out DateTimeOffset Time,
        out int Microseconds,
        out long SequenceNumber,
        out int? ChecksumType,
        out EncryptionType? SubkeyType,
        out bool HasAuthorizationData,
        out IReadOnlyList<int> AuthorizationDataTypes)
    {
        Version = this.Version;
        Realm = this.Realm;
        Client = this.Client;
        Time = this.Time;
        Microseconds = this.Microseconds;
        SequenceNumber = this.SequenceNumber;
        ChecksumType = this.ChecksumType;
        SubkeyType = this.SubkeyType;
        HasAuthorizationData = this.HasAuthorizationData;
        AuthorizationDataTypes = this.AuthorizationDataTypes;
    }
}

public sealed class KerberosService
{
    private readonly Keytab _keytab;
    private readonly KerberosServiceOptions _options;
    private readonly PrincipalName? _keytabPrincipal;
    private readonly TimeSpan _skew;
    private readonly KerberosReplayCache? _replayCache;

    internal TimeProvider Clock => _options.TimeProvider;

    public KerberosService(Keytab keytab, KerberosServiceOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(keytab);
        _keytab = keytab;
        _options = options ?? new KerberosServiceOptions();
        if (_options.KeytabPrincipal is not null)
            _keytabPrincipal = PrincipalName.Parse(_options.KeytabPrincipal).Name;
        _skew = _options.MaxClockSkew == TimeSpan.Zero ? TimeSpan.FromMinutes(5) : _options.MaxClockSkew;
        if (_options.TimeProvider != TimeProvider.System)
            _replayCache = new KerberosReplayCache(_options.TimeProvider);
    }

    public KerberosAcceptance Accept(ReadOnlyMemory<byte> token, IPAddress? clientAddress = null)
        => Accept(token, completeMutualAuthentication: false, clientAddress);

    /// <summary>Verifies a service token and includes an AP-REP if the initiator requested mutual authentication.</summary>
    /// <remarks>When an AP-REP is sent, the returned session key is the acceptor subkey carried in the reply.</remarks>
    public KerberosAcceptance AcceptWithMutualAuthentication(ReadOnlyMemory<byte> token, IPAddress? clientAddress = null)
        => Accept(token, completeMutualAuthentication: true, clientAddress);

    public KerberosAcceptance Verify(ApplicationRequest request, IPAddress? clientAddress = null)
        => Verify(request, completeMutualAuthentication: false, clientAddress);

    internal void Log(string message) => _options.Logger?.Invoke(message);

    internal void Log(string format, object?[] arguments)
        => KerberosLog.Write(_options.Logger, format, arguments);

    internal static void ValidateClientPrincipal(PrincipalName ticketClient, PrincipalName authenticatorClient)
    {
        if (!authenticatorClient.Matches(ticketClient))
            throw new KerberosException(KerberosErrorCode.BadMatch, "The client principal differs between the ticket and authenticator.");
    }

    private KerberosAcceptance Accept(ReadOnlyMemory<byte> token, bool completeMutualAuthentication, IPAddress? clientAddress)
    {
        ApplicationRequest request;
        try
        {
            var mechanismToken = token;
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
        return Verify(request, completeMutualAuthentication, clientAddress);
    }

    private KerberosAcceptance Verify(ApplicationRequest request, bool completeMutualAuthentication, IPAddress? clientAddress)
    {
        var envelope = request.Ticket;
        (var serviceKey, _) = _keytab.GetEncryptionKey(_keytabPrincipal ?? envelope.Service,
            envelope.Realm, envelope.EncryptedPart.KeyVersion, envelope.EncryptedPart.Type);

        EncryptionKey? sessionKey = null;
        EncryptionKey? subkey = null;
        EncryptionKey? acceptorSubkey = null;
        try
        {
            var ticket = envelope.Decrypt(serviceKey);
            sessionKey = ticket.Key;
            var now = _options.TimeProvider.GetUtcNow();
            envelope.ValidateLifetime(ticket.StartTime, ticket.EndTime, ticket.Flags, _skew, now);

            var address = _options.ClientAddress ?? clientAddress;
            var host = address is null ? null : HostAddress.FromIpAddress(address);
            if ((ticket.Addresses.Count > 0 && (host is null || !ticket.Addresses.Any(host.Matches))) ||
                (_options.RequireHostAddress && ticket.Addresses.Count == 0))
                throw new KerberosException(KerberosErrorCode.BadAddress, "The client address does not match the service ticket.");

            var authenticator = request.DecryptAuthenticator(ticket.Key);
            subkey = authenticator.Subkey;
            ValidateClientPrincipal(ticket.Client, authenticator.Client);
            var presented = authenticator.Time.AddTicks((long)authenticator.Microseconds * TimeSpan.TicksPerMicrosecond);
            if ((presented - now).Duration() > _skew)
                throw new KerberosException(KerberosErrorCode.ClockSkew, "Clock skew between the service and the client is too large.");

            // Go checks authenticator skew for omitted starts. Still enforce the effective start before acceptance.
            if (ticket.StartTime is null && ticket.AuthTime - now > _skew)
                envelope.ValidateLifetime(ticket.AuthTime, ticket.EndTime, ticket.Flags, _skew, now);

            _replayCache?.ClearOldEntries(_skew);
            if ((_replayCache ?? KerberosReplayCache.GetShared(_skew)).IsReplay(envelope.Service, authenticator))
                throw new KerberosException(KerberosErrorCode.Repeat, "Kerberos authenticator replay detected.");

            VerifiedKerberosPac? pac = null;
            if (_options.DecodePac)
            {
                try
                {
                    pac = KerberosPac.FindAndVerify(ticket.AuthorizationData, serviceKey, _options.Logger);
                }
                catch (Exception ex) when (!_options.RequireValidPac && ex is FormatException or KerberosException)
                {
                    _options.Logger?.Invoke(ex.Message);
                }
            }

            var selected = subkey is { Value.Length: > 0 } ? subkey : ticket.Key;
            byte[]? mechanismReply = null;
            if (completeMutualAuthentication && request.Options.IsSet(KerberosIana.FlagIndex.APOptionMutualRequired))
            {
                acceptorSubkey = KerberosCryptography.GenerateKey(ticket.Key.Type);
                mechanismReply = CreateApplicationReply(authenticator, ticket.Key, acceptorSubkey);
                selected = acceptorSubkey;
            }
            var response = new SpnegoResponseToken(SpnegoState.AcceptCompleted, Spnego.KerberosOid, mechanismReply).Encode();
            var credentials = new KerberosCredentials(authenticator.Client, authenticator.Realm)
            {
                Authenticated = true, AuthTime = now, ValidUntil = ticket.EndTime
            };
            if (pac is not null)
                credentials.ApplyActiveDirectory(pac.Logon);
            return new KerberosAcceptance(authenticator.Client.ToString(), authenticator.Realm, selected.Value.ToArray(), response,
                pac?.GroupSids ?? [], ticket.EndTime)
            {
                Credentials = credentials,
                Pac = pac,
                MutualAuthentication = mechanismReply is not null,
                Ticket = new KerberosTicketMetadata(envelope.Version, envelope.Realm, envelope.Service, ticket.ClientRealm, ticket.Client,
                    ticket.Flags, ticket.Transited, ticket.AuthTime, ticket.StartTime, ticket.EndTime, ticket.RenewUntil,
                    ticket.Addresses, Array.AsReadOnly(ticket.AuthorizationData.Select(static entry => entry.Type).ToArray())),
                Authenticator = new KerberosAuthenticatorMetadata(authenticator.Version, authenticator.Realm, authenticator.Client, authenticator.Time,
                    authenticator.Microseconds, authenticator.SequenceNumber, authenticator.Checksum?.Type, subkey?.Type,
                    authenticator.HasAuthorizationData,
                    Array.AsReadOnly(authenticator.AuthorizationData.Select(static entry => entry.Type).ToArray()))
            };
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
            if (acceptorSubkey is not null)
                CryptographicOperations.ZeroMemory(acceptorSubkey.Value);
        }
    }

    private static byte[] CreateApplicationReply(KerberosAuthenticator authenticator, EncryptionKey ticketKey,
        EncryptionKey acceptorSubkey)
    {
        var plain = new ApplicationReplyPart(authenticator.Time, authenticator.Microseconds)
        {
            Subkey = acceptorSubkey,
            SequenceNumber = RandomNumberGenerator.GetInt32(1 << 30)
        }.Encode();
        try
        {
            var reply = new ApplicationReply(KerberosIana.PVNO,
                KerberosCryptography.Encrypt(plain, ticketKey, KerberosIana.KeyUsage.AP_REP_ENCPART));
            return new KerberosMechanismToken(reply).Encode();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }
}
