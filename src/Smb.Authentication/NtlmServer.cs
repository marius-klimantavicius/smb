using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Smb.Authentication;

public sealed class NtlmServer : IAuthenticator
{
    private const int ChallengeSizeWithoutVersion = 48;

    private readonly ICredentialLookup _lookup;
    private readonly byte[] _targetName;
    private readonly FillRandomBytes _fillRandom;
    private readonly bool _standaloneProfile;
    private readonly SemaphoreSlim _exchangeLock = new SemaphoreSlim(1, 1);
    private byte[]? _negotiateToken;
    private byte[]? _challengeToken;
    private byte[]? _mechanismList;
    private bool _useSpnego;
    private bool _completed;

    /// <summary>Retains message protection state for the caller after a successful exchange.</summary>
    public bool CaptureSession { get; init; }

    /// <summary>The captured session, whose keys can be released by disposing the session.</summary>
    public NtlmSession? Session { get; private set; }

    public NtlmServer(ICredentialLookup lookup, string serverName)
        : this(lookup, serverName, RandomNumberGenerator.Fill)
    {
    }

    internal NtlmServer(ICredentialLookup lookup, string serverName, FillRandomBytes fillRandom, bool standaloneProfile = false)
    {
        ArgumentNullException.ThrowIfNull(lookup);
        ArgumentNullException.ThrowIfNull(serverName);

        _lookup = lookup;
        _fillRandom = fillRandom;
        _standaloneProfile = standaloneProfile;
        _targetName = Encoding.Unicode.GetBytes(serverName);
        if (_targetName.Length > ushort.MaxValue - 8)
            throw new ArgumentException("The NTLM server name is too long.", nameof(serverName));
    }

    private NtlmServer(ICredentialLookup lookup, byte[] targetName, FillRandomBytes fillRandom, bool standaloneProfile)
    {
        _lookup = lookup;
        _targetName = targetName;
        _fillRandom = fillRandom;
        _standaloneProfile = standaloneProfile;
    }

    public static AuthenticatorFactory CreateFactory(ICredentialLookup lookup, string serverName)
    {
        var prototype = new NtlmServer(lookup, serverName);
        return prototype.Clone;
    }

    public NtlmServer Clone() =>
        new NtlmServer(_lookup, _targetName, _fillRandom, _standaloneProfile)
    {
        CaptureSession = CaptureSession
    };

    public static byte[] ComputeResponseKey(string password, string user, string domain)
    {
        ArgumentNullException.ThrowIfNull(password);
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(domain);

        var passwordBytes = Encoding.Unicode.GetBytes(password);
        var hash = NtlmCrypto.ComputeNtHash(passwordBytes);
        CryptographicOperations.ZeroMemory(passwordBytes);
        try
        {
            return NtlmCrypto.HmacMd5(hash, Encoding.Unicode.GetBytes(GoUppercase.ToUpper(user)),
                Encoding.Unicode.GetBytes(domain));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hash);
        }
    }

    public async ValueTask<AcceptResult> AcceptAsync(
        ReadOnlyMemory<byte> token,
        CancellationToken cancellationToken = default)
    {
        await _exchangeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_completed)
                throw new AuthenticationException("ntlmssp: handshake already complete");
            if (_negotiateToken is null)
            {
                _useSpnego = !token.Span.StartsWith(NtlmMessages.Signature);
                return AcceptNegotiate(Unwrap(token, initial: true, out _));
            }

            var authenticate = Unwrap(token, initial: false, out var mechListMic);
            return await AcceptAuthenticateAsync(authenticate, mechListMic, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _exchangeLock.Release();
        }
    }

    private byte[] Unwrap(ReadOnlyMemory<byte> token, bool initial, out byte[]? mic)
    {
        mic = null;
        if (token.Span.StartsWith(NtlmMessages.Signature))
            return token.ToArray();

        if (initial)
        {
            var offer = SpnegoToken.DecodeInitialToken(token, null);
            if (offer.Mechanisms.Count != 0 && offer.Mechanisms[0] == SpnegoToken.NtlmOid &&
                offer.MechanismToken is { Length: > 0 } negotiate)
            {
                if (CaptureSession)
                    _mechanismList = SpnegoToken.EncodeMechanismList(offer.Mechanisms);
                return negotiate;
            }
        }
        else
        {
            var response = SpnegoToken.DecodeResponse(token);
            if (response.State != SpnegoState.Reject &&
                (response.Mechanism is null or SpnegoToken.NtlmOid) &&
                response.Token is { Length: > 0 } authenticate)
            {
                mic = response.MechanismListMic;
                return authenticate;
            }
        }

        throw new AuthenticationException("spnego: could not locate NTLMSSP token");
    }

    private AcceptResult AcceptNegotiate(byte[] token)
    {
        NtlmMessages.CheckType(token, NtlmMessageType.Negotiate, NtlmMessages.NegotiateHeaderLength);

        if (_standaloneProfile)
            return AcceptStandaloneNegotiate(token);

        var flags = NtlmMessages.ServerFlags;
        if (!_useSpnego)
        {
            var offered = (NtlmFlags)BinaryPrimitives.ReadUInt32LittleEndian(token.AsSpan(12));
            flags = offered & (NtlmMessages.ServerFlags | NtlmFlags.Negotiate56);
            flags |= NtlmFlags.TargetInfo | NtlmFlags.TargetTypeServer | NtlmFlags.RequestTarget;
        }

        var includeVersion = flags.HasFlag(NtlmFlags.Version);
        var headerLength = includeVersion ? NtlmMessages.ChallengeHeaderLength : ChallengeSizeWithoutVersion;
        var namePairLength = _targetName.Length == 0 ? 0 : _targetName.Length + 4;
        var targetInfoLength = 4 + (_useSpnego ? namePairLength : namePairLength * 2);
        if (targetInfoLength > ushort.MaxValue)
            throw new AuthenticationException("ntlmssp: target information exceeds 65535 bytes");
        var challenge = new byte[headerLength + _targetName.Length + targetInfoLength];
        Span<byte> output = challenge;
        NtlmMessages.WriteType(output, NtlmMessageType.Challenge);
        NtlmMessages.WriteField(output, 12, headerLength, _targetName.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(output[20..], (uint)flags);
        _fillRandom(output[24..32]);
        if (!_useSpnego && includeVersion)
            NtlmMessages.Version.CopyTo(output[ChallengeSizeWithoutVersion..]);

        _targetName.CopyTo(output[headerLength..]);
        var targetInfoOffset = headerLength + _targetName.Length;
        NtlmMessages.WriteField(output, 40, targetInfoOffset, targetInfoLength);
        if (_targetName.Length > 0)
        {
            NtlmMessages.WriteAvPair(output[targetInfoOffset..], NtlmMessages.AvNetBiosComputerName, _targetName);
            // A standalone server's machine name also identifies its account authority.
            if (!_useSpnego)
                NtlmMessages.WriteAvPair(output[(targetInfoOffset + namePairLength)..],
                    (ushort)NtlmAvId.NetBiosDomainName, _targetName);
        }

        var serverToken = _useSpnego
            ? SpnegoToken.EncodeResponse(SpnegoState.AcceptIncomplete, SpnegoToken.NtlmOid, challenge)
            : challenge.ToArray();
        _negotiateToken = token;
        _challengeToken = challenge;
        return new AcceptResult(OutputToken: serverToken);
    }

    private AcceptResult AcceptStandaloneNegotiate(byte[] token)
    {
        var offered = (NtlmFlags)BinaryPrimitives.ReadUInt32LittleEndian(token.AsSpan(12));
        var flags = offered & NtlmMessages.ClientFlags;
        var headerLength = (flags & NtlmFlags.Version) != 0 ? NtlmMessages.ChallengeHeaderLength : ChallengeSizeWithoutVersion;
        var challenge = new byte[headerLength + _targetName.Length + 4];
        Span<byte> bytes = challenge;
        NtlmMessages.WriteType(bytes, NtlmMessageType.Challenge);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes[20..], (uint)flags);
        _fillRandom(bytes[24..32]);
        if ((flags & NtlmFlags.Version) != 0)
            NtlmMessages.Version.CopyTo(bytes[ChallengeSizeWithoutVersion..]);

        var offset = headerLength;
        if ((flags & NtlmFlags.RequestTarget) != 0 && _targetName.Length != 0)
            NtlmMessages.AppendField(bytes, 12, ref offset, _targetName);
        if ((flags & NtlmFlags.TargetInfo) != 0)
            NtlmMessages.WriteField(bytes, 40, offset, 4);

        _negotiateToken = token;
        _challengeToken = challenge;
        return new AcceptResult(OutputToken: challenge.ToArray());
    }

    private async ValueTask<AcceptResult> AcceptAuthenticateAsync(byte[] token, byte[]? mechListMic,
        CancellationToken cancellationToken)
    {
        (var domain, var user, var hasMic, var flags) = ReadAuthenticate(token);
        if (_standaloneProfile)
        {
            var offered = (NtlmFlags)BinaryPrimitives.ReadUInt32LittleEndian(_challengeToken.AsSpan(20));
            if ((flags & ~offered) != 0)
                throw new LogonFailedException();
        }

        ReadOnlyMemory<byte>? key;
        try
        {
            key = await _lookup.LookupNtOwfV2Async(domain, user, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            throw new LogonFailedException();
        }
        cancellationToken.ThrowIfCancellationRequested();
        if (key is not { Length: 16 } responseKey)
            throw new LogonFailedException();

        var sessionKey = VerifyResponse(token, responseKey.Span, hasMic);
        var finalToken = _standaloneProfile || !_useSpnego ? null :
            SpnegoToken.EncodeResponse(SpnegoState.AcceptCompleted, SpnegoToken.NtlmOid);
        if (CaptureSession)
        {
            var info = _standaloneProfile
                ? new NtlmTargetInfo("", "", "", "", "")
                : NtlmMessages.ParseTargetInfo(NtlmMessages.ReadField(_challengeToken, 40, ChallengeSizeWithoutVersion));
            var session = new NtlmSession(user, flags, sessionKey.ToArray(), info, isClient: false);
            uint sequence = 0;
            if (mechListMic is not null &&
                (_mechanismList is null || !session.Verify(mechListMic, _mechanismList, ref sequence)))
            {
                session.Dispose();
                CryptographicOperations.ZeroMemory(sessionKey);
                throw new LogonFailedException();
            }
            Session = session;
        }
        _completed = true;
        _negotiateToken = null;
        _challengeToken = null;
        _mechanismList = null;
        return new AcceptResult(finalToken, new Identity(user, domain), sessionKey);
    }

    private (string Domain, string User, bool HasMic, NtlmFlags Flags) ReadAuthenticate(ReadOnlySpan<byte> token)
    {
        const int fixedLength = 64;
        NtlmMessages.CheckType(token, NtlmMessageType.Authenticate, fixedLength);
        var flags = (NtlmFlags)BinaryPrimitives.ReadUInt32LittleEndian(token[60..]);
        const NtlmFlags required = NtlmFlags.Unicode | NtlmFlags.ExtendedSessionSecurity;
        if ((flags & required) != required)
            throw new LogonFailedException();

        // Some SMB clients omit NEGOTIATE_NTLM in Type 3 after offering it in Type 1.
        if ((flags & NtlmFlags.Ntlm) == 0)
        {
            var offered = (NtlmFlags)BinaryPrimitives.ReadUInt32LittleEndian(_negotiateToken.AsSpan(12));
            var selected = (NtlmFlags)BinaryPrimitives.ReadUInt32LittleEndian(_challengeToken.AsSpan(20));
            const NtlmFlags negotiated = required | NtlmFlags.Ntlm;
            if (_standaloneProfile || (offered & selected & negotiated) != negotiated)
                throw new LogonFailedException();
        }

        var headerLength = flags.HasFlag(NtlmFlags.Version) ? 72 : fixedLength;
        if (token.Length < headerLength)
            throw new AuthenticationException("ntlmssp: truncated authenticate header");

        var ntResponse = NtlmMessages.ReadField(token, 20, headerLength, checkMaximumLength: false);
        var hasMic = ReadClientChallenge(ntResponse);
        if (hasMic)
            headerLength += 16;

        if (token.Length < headerLength)
            throw new AuthenticationException("ntlmssp: truncated authenticate MIC");

        NtlmMessages.ReadField(token, 12, headerLength, checkMaximumLength: false);
        NtlmMessages.ReadField(token, 20, headerLength, checkMaximumLength: false);
        var domain = NtlmMessages.ReadField(token, 28, headerLength, checkMaximumLength: false);
        var user = NtlmMessages.ReadField(token, 36, headerLength, checkMaximumLength: false);
        var workstation = NtlmMessages.ReadField(token, 44, headerLength, checkMaximumLength: false);
        var encryptedKey = NtlmMessages.ReadField(token, 52, headerLength, checkMaximumLength: false);

        if (user.IsEmpty || ((domain.Length | user.Length | workstation.Length) & 1) != 0 ||
            (encryptedKey.Length > 0 && (!flags.HasFlag(NtlmFlags.KeyExchange) || encryptedKey.Length != 16)) ||
            (_standaloneProfile && flags.HasFlag(NtlmFlags.KeyExchange) && encryptedKey.IsEmpty))
        {
            throw new LogonFailedException();
        }

        return _standaloneProfile
            ? (NtlmMessages.DecodeUnicode(domain), NtlmMessages.DecodeUnicode(user), hasMic, flags)
            : (Encoding.Unicode.GetString(domain), Encoding.Unicode.GetString(user), hasMic, flags);
    }

    private static bool ReadClientChallenge(ReadOnlySpan<byte> ntResponse)
    {
        const int avPairOffset = 16 + 28;
        if (ntResponse.Length < avPairOffset + 4 ||
            BinaryPrimitives.ReadUInt64LittleEndian(ntResponse[16..]) != 0x0101 ||
            BinaryPrimitives.ReadUInt32LittleEndian(ntResponse[40..]) != 0)
        {
            throw new LogonFailedException();
        }

        // The client challenge has a four-byte reserved tail after its AV pairs.
        var avPairs = ntResponse[avPairOffset..];
        var ranges = NtlmMessages.ReadAvPairs(avPairs, allowReservedTail: true);
        if (!ranges.TryGetValue(NtlmMessages.AvFlags, out var flagsRange))
            return false;

        var flags = avPairs[flagsRange];
        if (flags.Length != 4)
            throw new LogonFailedException();
        return (BinaryPrimitives.ReadUInt32LittleEndian(flags) & NtlmMessages.AvFlagMicPresent) != 0;
    }

    private byte[] VerifyResponse(byte[] token, ReadOnlySpan<byte> key, bool hasMic)
    {
        var ntResponse = NtlmMessages.ReadField(token, 20, 0, checkMaximumLength: false);
        var proof = NtlmCrypto.HmacMd5(key, _challengeToken.AsSpan(24, 8), ntResponse[16..]);
        if (!CryptographicOperations.FixedTimeEquals(proof, ntResponse[..16]))
            throw new LogonFailedException();

        var encryptedKey = NtlmMessages.ReadField(token, 52, 0, checkMaximumLength: false);
        var baseKey = HMACMD5.HashData(key, proof);
        var sessionKey = baseKey;
        if (!encryptedKey.IsEmpty)
        {
            sessionKey = new byte[16];
            using var cipher = new NtlmKeyStream(baseKey);
            cipher.Xor(encryptedKey, sessionKey);
            CryptographicOperations.ZeroMemory(baseKey);
        }

        if (hasMic)
        {
            var flags = (NtlmFlags)BinaryPrimitives.ReadUInt32LittleEndian(token.AsSpan(60));
            var mic = token.AsSpan(flags.HasFlag(NtlmFlags.Version) ? 72 : 64, 16);
            Span<byte> received = stackalloc byte[16];
            mic.CopyTo(received);
            mic.Clear();
            var expected = NtlmCrypto.HmacMd5(sessionKey, _negotiateToken, _challengeToken, token);
            if (!CryptographicOperations.FixedTimeEquals(received, expected))
            {
                CryptographicOperations.ZeroMemory(sessionKey);
                throw new LogonFailedException();
            }
        }

        return sessionKey;
    }
}
