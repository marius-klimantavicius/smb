using System.Formats.Asn1;
using System.Security.Cryptography;
using Smb.Kerberos;

namespace Smb.Authentication;

/// <summary>Uses a caller-owned Kerberos client for mutual authentication to a CIFS service.</summary>
public sealed class KerberosInitiator : IMutualAuthenticationInitiator, IDisposable
{
    private readonly IKerberosClient _client;
    private readonly string? _servicePrincipal;
    private KerberosClientContext? _context;
    private ApplicationReplyPart? _reply;
    private bool _completed;
    private bool _disposed;

    private EncryptionKey ContextKey => _reply is null
        ? throw new InvalidOperationException("The Kerberos acceptor has not been authenticated.")
        : _reply.Subkey ?? _context!.SessionKey;

    bool IAuthenticationInitiator.HostExchangesCanCreateForOtherHosts => true;

    public string MechanismOid => SpnegoToken.KerberosOid;

    /// <summary>Returns a copy of the SMB session key after verifying the acceptor's AP-REP.</summary>
    public byte[]? SessionKey
    {
        get
        {
            if (_reply is null)
                return null;

            var key = ContextKey.Value;
            var sessionKey = new byte[16];
            key.AsSpan(0, Math.Min(sessionKey.Length, key.Length)).CopyTo(sessionKey);
            return sessionKey;
        }
    }

    public KerberosInitiator(IKerberosClient client)
    {
        ArgumentNullException.ThrowIfNull(client);
        _client = client;
    }

    private KerberosInitiator(IKerberosClient client, string servicePrincipal) : this(client)
    {
        _servicePrincipal = servicePrincipal;
    }

    /// <summary>Creates a fresh exchange for cifs/host. The dialer calls this for each server it connects to.</summary>
    public KerberosInitiator CreateForHost(string host)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(host);
        return new KerberosInitiator(_client, $"cifs/{host.TrimEnd('.').ToLowerInvariant()}");
    }

    IAuthenticationInitiator IAuthenticationInitiator.CreateForHost(string host) => CreateForHost(host);

    public async ValueTask<byte[]> NegotiateAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_context is not null)
            throw new InvalidOperationException("The Kerberos exchange has already started.");

        var principal = _servicePrincipal ?? throw new InvalidOperationException("Call CreateForHost before starting a Kerberos exchange.");
        _context = await _client.CreateSpnegoTokenAsync(principal,
            GssContextFlags.Mutual | GssContextFlags.Integrity | GssContextFlags.Confidentiality,
            wrapSpnego: false, cancellationToken: cancellationToken).ConfigureAwait(false);
        return _context.Token;
    }

    public ValueTask<byte[]> AuthenticateAsync(ReadOnlyMemory<byte> challenge, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        AcceptReply(challenge);
        return ValueTask.FromResult(Array.Empty<byte>());
    }

    public ValueTask CompleteAsync(ReadOnlyMemory<byte> finalToken, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_completed)
            throw new InvalidOperationException("The Kerberos exchange is already complete.");

        if (_reply is null)
            AcceptReply(finalToken);
        else if (!finalToken.IsEmpty)
            throw new AuthenticationException("Unexpected token after the Kerberos AP-REP.");

        _completed = true;
        return ValueTask.CompletedTask;
    }

    public ValueTask<byte[]?> ComputeMicAsync(ReadOnlyMemory<byte> message, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var key = GetMicKey();
        var flags = _reply!.Subkey is null ? GssTokenFlags.None : GssTokenFlags.AcceptorSubkey;
        var mic = GssMicToken.Create(message.Span, key, flags: flags, sequenceNumber: (ulong)_context!.Authenticator.SequenceNumber);
        return ValueTask.FromResult<byte[]?>(mic.Encode());
    }

    public ValueTask VerifyMicAsync(ReadOnlyMemory<byte> message, ReadOnlyMemory<byte> mic, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var key = GetMicKey();
        var flags = _reply!.Subkey is null ? GssTokenFlags.SentByAcceptor : GssTokenFlags.SentByAcceptor | GssTokenFlags.AcceptorSubkey;
        var received = GssMicToken.Decode(mic.Span, expectFromAcceptor: true);
        if (received.Flags != flags || received.SequenceNumber != (ulong)(_reply.SequenceNumber ?? 0) || !received.Verify(message.Span, key, KerberosIana.KeyUsage.GSSAPI_ACCEPTOR_SIGN))
            throw new AuthenticationException("Invalid Kerberos mechanism list MIC.");

        return ValueTask.CompletedTask;
    }

    public void Dispose()
    {
        _disposed = true;
        if (_context is not null)
            CryptographicOperations.ZeroMemory(_context.SessionKey.Value);
        if (_reply?.Subkey is { } subkey)
            CryptographicOperations.ZeroMemory(subkey.Value);

        _reply = null;
        _context = null;
    }

    private EncryptionKey GetMicKey()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        var key = ContextKey;
        if (key.Type is EncryptionType.Des3CbcSha1 or EncryptionType.Rc4Hmac)
            throw new AuthenticationException("The Kerberos mechanism list MIC exchange requires an AES context key.");

        return key;
    }

    private void AcceptReply(ReadOnlyMemory<byte> token)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_context is null || _reply is not null)
            throw new InvalidOperationException("The Kerberos exchange is not awaiting an AP-REP.");

        ApplicationReplyPart? part = null;
        try
        {
            var reply = KerberosMechanismToken.Decode(token).Reply;
            if (reply is null || reply.Version != KerberosIana.PVNO || reply.EncryptedPart.Type != _context.SessionKey.Type)
                throw new AuthenticationException("Invalid Kerberos AP-REP.");

            var plain = KerberosCryptography.Decrypt(reply.EncryptedPart, _context.SessionKey, KerberosIana.KeyUsage.AP_REP_ENCPART);
            try
            {
                part = ApplicationReplyPart.Decode(plain);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plain);
            }

            if (part.ClientTime.ToUnixTimeSeconds() != _context.Authenticator.Time.ToUnixTimeSeconds() || part.ClientMicroseconds != _context.Authenticator.Microseconds)
                throw new AuthenticationException("Kerberos AP-REP does not match the request authenticator.");

            var key = part.Subkey ?? _context.SessionKey;
            if (key.Value.Length != KerberosCryptography.GetProfile(key.Type).KeySize)
                throw new AuthenticationException("Invalid Kerberos context key length.");

            _reply = part;
        }
        catch (Exception error) when (error is AsnContentException or KerberosException or OverflowException or CryptographicException or FormatException)
        {
            throw new AuthenticationException("Invalid Kerberos session setup reply.", error);
        }
        finally
        {
            if (_reply is null && part?.Subkey is { } rejectedKey)
                CryptographicOperations.ZeroMemory(rejectedKey.Value);
        }
    }
}
