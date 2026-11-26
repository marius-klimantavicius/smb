using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Smb.Authentication;

public sealed class NtlmServer : IAuthenticator
{
    private const int ChallengeSizeWithoutVersion = 48;

    private readonly ICredentialLookup lookup;
    private readonly byte[] targetName;
    private readonly FillRandomBytes fillRandom;
    private readonly bool standaloneProfile;
    private readonly SemaphoreSlim exchangeLock = new(1, 1);
    private byte[]? negotiateToken;
    private byte[]? challengeToken;
    private byte[]? mechanismList;
    private bool useSpnego;
    private bool completed;

    public NtlmServer(ICredentialLookup lookup, string serverName)
        : this(lookup, serverName, RandomNumberGenerator.Fill)
    {
    }

    internal NtlmServer(ICredentialLookup lookup, string serverName, FillRandomBytes fillRandom, bool standaloneProfile = false)
    {
        ArgumentNullException.ThrowIfNull(lookup);
        ArgumentNullException.ThrowIfNull(serverName);

        this.lookup = lookup;
        this.fillRandom = fillRandom;
        this.standaloneProfile = standaloneProfile;
        targetName = standaloneProfile ? Encoding.Unicode.GetBytes(serverName) : NtlmCrypto.EncodeServerString(serverName);
        if (targetName.Length > ushort.MaxValue - 8)
            throw new ArgumentException("The NTLM server name is too long.", nameof(serverName));
    }

    private NtlmServer(ICredentialLookup lookup, byte[] targetName, FillRandomBytes fillRandom, bool standaloneProfile)
    {
        this.lookup = lookup;
        this.targetName = targetName;
        this.fillRandom = fillRandom;
        this.standaloneProfile = standaloneProfile;
    }

    /// <summary>Retains message protection state for the caller after a successful exchange.</summary>
    public bool CaptureSession { get; init; }

    /// <summary>The captured session, whose keys can be released by disposing the session.</summary>
    public NtlmSession? Session { get; private set; }

    public static AuthenticatorFactory CreateFactory(ICredentialLookup lookup, string serverName)
    {
        var prototype = new NtlmServer(lookup, serverName);
        return prototype.Clone;
    }

    public NtlmServer Clone() => new(lookup, targetName, fillRandom, standaloneProfile)
    {
        CaptureSession = CaptureSession
    };

    public static byte[] ComputeResponseKey(string password, string user, string domain)
    {
        ArgumentNullException.ThrowIfNull(password);
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(domain);

        byte[] passwordBytes = NtlmCrypto.EncodeServerString(password);
        byte[] hash = NtlmCrypto.ComputeNtHash(passwordBytes);
        CryptographicOperations.ZeroMemory(passwordBytes);
        try
        {
            return NtlmCrypto.HmacMd5(hash, NtlmCrypto.EncodeServerString(GoUppercase.ToUpper(user)),
                NtlmCrypto.EncodeServerString(domain));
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
        await exchangeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (completed)
                throw new AuthenticationException("ntlmssp: handshake already complete");
            if (negotiateToken is null)
            {
                useSpnego = !token.Span.StartsWith(NtlmMessages.Signature);
                return AcceptNegotiate(Unwrap(token, initial: true, out _));
            }

            byte[] authenticate = Unwrap(token, initial: false, out byte[]? mechListMic);
            return await AcceptAuthenticateAsync(authenticate, mechListMic, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            exchangeLock.Release();
        }
    }

    private byte[] Unwrap(ReadOnlyMemory<byte> token, bool initial, out byte[]? mic)
    {
        mic = null;
        if (token.Span.StartsWith(NtlmMessages.Signature))
            return token.ToArray();

        if (initial)
        {
            SpnegoInitialToken offer = SpnegoToken.DecodeInitialToken(token, null);
            if (offer.Mechanisms.Count != 0 && offer.Mechanisms[0] == SpnegoToken.NtlmOid &&
                offer.MechanismToken is { Length: > 0 } negotiate)
            {
                if (CaptureSession)
                    mechanismList = SpnegoToken.EncodeMechanismList(offer.Mechanisms);
                return negotiate;
            }
        }
        else
        {
            SpnegoResponse response = SpnegoToken.DecodeResponse(token);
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

        if (standaloneProfile)
            return AcceptStandaloneNegotiate(token);

        NtlmFlags flags = NtlmMessages.ServerFlags;
        if (!useSpnego)
        {
            NtlmFlags offered = (NtlmFlags)BinaryPrimitives.ReadUInt32LittleEndian(token.AsSpan(12));
            flags = offered & (NtlmMessages.ServerFlags | NtlmFlags.Negotiate56);
            flags |= NtlmFlags.TargetInfo | NtlmFlags.TargetTypeServer | NtlmFlags.RequestTarget;
        }

        bool includeVersion = flags.HasFlag(NtlmFlags.Version);
        int headerLength = includeVersion ? NtlmMessages.ChallengeHeaderLength : ChallengeSizeWithoutVersion;
        int namePairLength = targetName.Length == 0 ? 0 : targetName.Length + 4;
        int targetInfoLength = 4 + (useSpnego ? namePairLength : namePairLength * 2);
        if (targetInfoLength > ushort.MaxValue)
            throw new AuthenticationException("ntlmssp: target information exceeds 65535 bytes");
        byte[] challenge = new byte[headerLength + targetName.Length + targetInfoLength];
        Span<byte> output = challenge;
        NtlmMessages.WriteType(output, NtlmMessageType.Challenge);
        NtlmMessages.WriteField(output, 12, headerLength, targetName.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(output[20..], (uint)flags);
        fillRandom(output[24..32]);
        if (!useSpnego && includeVersion)
            NtlmMessages.Version.CopyTo(output[ChallengeSizeWithoutVersion..]);

        targetName.CopyTo(output[headerLength..]);
        int targetInfoOffset = headerLength + targetName.Length;
        NtlmMessages.WriteField(output, 40, targetInfoOffset, targetInfoLength);
        if (targetName.Length > 0)
        {
            NtlmMessages.WriteAvPair(output[targetInfoOffset..], NtlmMessages.AvNetBiosComputerName, targetName);
            // A standalone server's machine name also identifies its account authority.
            if (!useSpnego)
                NtlmMessages.WriteAvPair(output[(targetInfoOffset + namePairLength)..],
                    (ushort)NtlmAvId.NetBiosDomainName, targetName);
        }

        byte[] serverToken = useSpnego
            ? SpnegoToken.EncodeResponse(SpnegoState.AcceptIncomplete, SpnegoToken.NtlmOid, challenge)
            : challenge.ToArray();
        negotiateToken = token;
        challengeToken = challenge;
        return new AcceptResult(OutputToken: serverToken);
    }

    private AcceptResult AcceptStandaloneNegotiate(byte[] token)
    {
        NtlmFlags offered = (NtlmFlags)BinaryPrimitives.ReadUInt32LittleEndian(token.AsSpan(12));
        NtlmFlags flags = offered & NtlmMessages.ClientFlags;
        int headerLength = (flags & NtlmFlags.Version) != 0 ? NtlmMessages.ChallengeHeaderLength : ChallengeSizeWithoutVersion;
        var challenge = new byte[headerLength + targetName.Length + 4];
        Span<byte> bytes = challenge;
        NtlmMessages.WriteType(bytes, NtlmMessageType.Challenge);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes[20..], (uint)flags);
        fillRandom(bytes[24..32]);
        if ((flags & NtlmFlags.Version) != 0)
            NtlmMessages.Version.CopyTo(bytes[ChallengeSizeWithoutVersion..]);

        int offset = headerLength;
        if ((flags & NtlmFlags.RequestTarget) != 0 && targetName.Length != 0)
            NtlmMessages.AppendField(bytes, 12, ref offset, targetName);
        if ((flags & NtlmFlags.TargetInfo) != 0)
            NtlmMessages.WriteField(bytes, 40, offset, 4);

        negotiateToken = token;
        challengeToken = challenge;
        return new AcceptResult(OutputToken: challenge.ToArray());
    }

    private async ValueTask<AcceptResult> AcceptAuthenticateAsync(byte[] token, byte[]? mechListMic,
        CancellationToken cancellationToken)
    {
        (string domain, string user, bool hasMic, NtlmFlags flags) = ReadAuthenticate(token);
        if (standaloneProfile)
        {
            NtlmFlags offered = (NtlmFlags)BinaryPrimitives.ReadUInt32LittleEndian(challengeToken.AsSpan(20));
            if ((flags & ~offered) != 0)
                throw new LogonFailedException();
        }

        ReadOnlyMemory<byte>? key;
        try
        {
            key = await lookup.LookupNtOwfV2Async(domain, user, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            throw new LogonFailedException();
        }
        cancellationToken.ThrowIfCancellationRequested();
        if (key is not { Length: 16 } responseKey)
            throw new LogonFailedException();

        byte[] sessionKey = VerifyResponse(token, responseKey.Span, hasMic);
        byte[]? finalToken = standaloneProfile || !useSpnego ? null :
            SpnegoToken.EncodeResponse(SpnegoState.AcceptCompleted, SpnegoToken.NtlmOid);
        if (CaptureSession)
        {
            NtlmTargetInfo info = standaloneProfile
                ? new("", "", "", "", "")
                : NtlmMessages.ParseTargetInfo(NtlmMessages.ReadField(challengeToken, 40, ChallengeSizeWithoutVersion));
            var session = new NtlmSession(user, flags, sessionKey.ToArray(), info, isClient: false);
            uint sequence = 0;
            if (mechListMic is not null &&
                (mechanismList is null || !session.Verify(mechListMic, mechanismList, ref sequence)))
            {
                session.Dispose();
                CryptographicOperations.ZeroMemory(sessionKey);
                throw new LogonFailedException();
            }
            Session = session;
        }
        completed = true;
        negotiateToken = null;
        challengeToken = null;
        mechanismList = null;
        return new AcceptResult(finalToken, new Identity(user, domain), sessionKey);
    }

    private (string Domain, string User, bool HasMic, NtlmFlags Flags) ReadAuthenticate(ReadOnlySpan<byte> token)
    {
        const int fixedLength = 64;
        NtlmMessages.CheckType(token, NtlmMessageType.Authenticate, fixedLength);
        NtlmFlags flags = (NtlmFlags)BinaryPrimitives.ReadUInt32LittleEndian(token[60..]);
        const NtlmFlags required = NtlmFlags.Unicode | NtlmFlags.ExtendedSessionSecurity;
        if ((flags & required) != required)
            throw new LogonFailedException();

        // Some SMB clients omit NEGOTIATE_NTLM in Type 3 after offering it in Type 1.
        if ((flags & NtlmFlags.Ntlm) == 0)
        {
            NtlmFlags offered = (NtlmFlags)BinaryPrimitives.ReadUInt32LittleEndian(negotiateToken.AsSpan(12));
            NtlmFlags selected = (NtlmFlags)BinaryPrimitives.ReadUInt32LittleEndian(challengeToken.AsSpan(20));
            const NtlmFlags negotiated = required | NtlmFlags.Ntlm;
            if (standaloneProfile || (offered & selected & negotiated) != negotiated)
                throw new LogonFailedException();
        }

        int headerLength = flags.HasFlag(NtlmFlags.Version) ? 72 : fixedLength;
        if (token.Length < headerLength)
            throw new AuthenticationException("ntlmssp: truncated authenticate header");

        ReadOnlySpan<byte> ntResponse = NtlmMessages.ReadField(token, 20, headerLength, checkMaximumLength: false);
        bool hasMic = ReadClientChallenge(ntResponse);
        if (hasMic)
            headerLength += 16;

        if (token.Length < headerLength)
            throw new AuthenticationException("ntlmssp: truncated authenticate MIC");

        NtlmMessages.ReadField(token, 12, headerLength, checkMaximumLength: false);
        NtlmMessages.ReadField(token, 20, headerLength, checkMaximumLength: false);
        ReadOnlySpan<byte> domain = NtlmMessages.ReadField(token, 28, headerLength, checkMaximumLength: false);
        ReadOnlySpan<byte> user = NtlmMessages.ReadField(token, 36, headerLength, checkMaximumLength: false);
        ReadOnlySpan<byte> workstation = NtlmMessages.ReadField(token, 44, headerLength, checkMaximumLength: false);
        ReadOnlySpan<byte> encryptedKey = NtlmMessages.ReadField(token, 52, headerLength, checkMaximumLength: false);

        if (user.IsEmpty || ((domain.Length | user.Length | workstation.Length) & 1) != 0 ||
            (encryptedKey.Length > 0 && (!flags.HasFlag(NtlmFlags.KeyExchange) || encryptedKey.Length != 16)) ||
            (standaloneProfile && flags.HasFlag(NtlmFlags.KeyExchange) && encryptedKey.IsEmpty))
        {
            throw new LogonFailedException();
        }

        return standaloneProfile
            ? (NtlmMessages.DecodeUnicode(domain), NtlmMessages.DecodeUnicode(user), hasMic, flags)
            : (NtlmCrypto.DecodeServerString(domain), NtlmCrypto.DecodeServerString(user), hasMic, flags);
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
        ReadOnlySpan<byte> avPairs = ntResponse[avPairOffset..];
        Dictionary<ushort, Range> ranges = NtlmMessages.ReadAvPairs(avPairs, allowReservedTail: true);
        if (!ranges.TryGetValue(NtlmMessages.AvFlags, out Range flagsRange))
            return false;

        ReadOnlySpan<byte> flags = avPairs[flagsRange];
        if (flags.Length != 4)
            throw new LogonFailedException();
        return (BinaryPrimitives.ReadUInt32LittleEndian(flags) & NtlmMessages.AvFlagMicPresent) != 0;
    }

    private byte[] VerifyResponse(byte[] token, ReadOnlySpan<byte> key, bool hasMic)
    {
        ReadOnlySpan<byte> ntResponse = NtlmMessages.ReadField(token, 20, 0, checkMaximumLength: false);
        byte[] proof = NtlmCrypto.HmacMd5(key, challengeToken.AsSpan(24, 8), ntResponse[16..]);
        if (!CryptographicOperations.FixedTimeEquals(proof, ntResponse[..16]))
            throw new LogonFailedException();

        ReadOnlySpan<byte> encryptedKey = NtlmMessages.ReadField(token, 52, 0, checkMaximumLength: false);
        byte[] baseKey = HMACMD5.HashData(key, proof);
        byte[] sessionKey = baseKey;
        if (!encryptedKey.IsEmpty)
        {
            sessionKey = new byte[16];
            using var cipher = new NtlmKeyStream(baseKey);
            cipher.Xor(encryptedKey, sessionKey);
            CryptographicOperations.ZeroMemory(baseKey);
        }

        if (hasMic)
        {
            NtlmFlags flags = (NtlmFlags)BinaryPrimitives.ReadUInt32LittleEndian(token.AsSpan(60));
            Span<byte> mic = token.AsSpan(flags.HasFlag(NtlmFlags.Version) ? 72 : 64, 16);
            Span<byte> received = stackalloc byte[16];
            mic.CopyTo(received);
            mic.Clear();
            byte[] expected = NtlmCrypto.HmacMd5(sessionKey, negotiateToken, challengeToken, token);
            if (!CryptographicOperations.FixedTimeEquals(received, expected))
            {
                CryptographicOperations.ZeroMemory(sessionKey);
                throw new LogonFailedException();
            }
        }

        return sessionKey;
    }
}
