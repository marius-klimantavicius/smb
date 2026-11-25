using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Smb.Authentication;

public sealed class NtlmServer : IAuthenticator
{
    private readonly ICredentialLookup lookup;
    private readonly byte[] targetName;
    private readonly FillRandomBytes fillRandom;
    private readonly SemaphoreSlim exchangeLock = new(1, 1);
    private byte[]? negotiateToken;
    private byte[]? challengeToken;
    private bool completed;

    public NtlmServer(ICredentialLookup lookup, string serverName)
        : this(lookup, serverName, RandomNumberGenerator.Fill)
    {
    }

    internal NtlmServer(ICredentialLookup lookup, string serverName, FillRandomBytes fillRandom)
    {
        ArgumentNullException.ThrowIfNull(lookup);
        ArgumentNullException.ThrowIfNull(serverName);

        this.lookup = lookup;
        this.fillRandom = fillRandom;
        targetName = NtlmCrypto.EncodeServerString(serverName);
        if (targetName.Length > ushort.MaxValue - 8)
            throw new ArgumentException("The NTLM server name is too long.", nameof(serverName));
    }

    private NtlmServer(ICredentialLookup lookup, byte[] targetName, FillRandomBytes fillRandom)
    {
        this.lookup = lookup;
        this.targetName = targetName;
        this.fillRandom = fillRandom;
    }

    public static AuthenticatorFactory CreateFactory(ICredentialLookup lookup, string serverName)
    {
        var prototype = new NtlmServer(lookup, serverName);
        return prototype.Clone;
    }

    public NtlmServer Clone() => new(lookup, targetName, fillRandom);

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
            return NtlmCrypto.HmacMd5(hash, NtlmCrypto.EncodeServerString(user.ToUpperInvariant()),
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
                return AcceptNegotiate(Unwrap(token, initial: true));

            return await AcceptAuthenticateAsync(Unwrap(token, initial: false), cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            exchangeLock.Release();
        }
    }

    private static byte[] Unwrap(ReadOnlyMemory<byte> token, bool initial)
    {
        if (token.Span.StartsWith(NtlmMessages.Signature))
            return token.ToArray();

        if (initial)
        {
            (string? mechanism, byte[]? ntlmToken) = SpnegoToken.DecodeInitial(token);
            if (mechanism == SpnegoToken.NtlmOid && ntlmToken is { Length: > 0 })
                return ntlmToken;
        }
        else
        {
            SpnegoResponse response = SpnegoToken.DecodeResponse(token);
            if (response.State != SpnegoState.Reject &&
                (response.Mechanism is null or SpnegoToken.NtlmOid) &&
                response.Token is { Length: > 0 })
            {
                return response.Token;
            }
        }

        throw new AuthenticationException("spnego: could not locate NTLMSSP token");
    }

    private AcceptResult AcceptNegotiate(byte[] token)
    {
        NtlmMessages.CheckType(token, 1, NtlmMessages.NegotiateHeaderLength);

        int targetInfoLength = targetName.Length == 0 ? 4 : targetName.Length + 8;
        byte[] challenge = new byte[NtlmMessages.ChallengeHeaderLength + targetName.Length + targetInfoLength];
        Span<byte> output = challenge;
        NtlmMessages.WriteType(output, 2);
        NtlmMessages.WriteField(output, 12, NtlmMessages.ChallengeHeaderLength, targetName.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(output[20..], (uint)NtlmMessages.ServerFlags);
        fillRandom(output[24..32]);

        targetName.CopyTo(output[NtlmMessages.ChallengeHeaderLength..]);
        int targetInfoOffset = NtlmMessages.ChallengeHeaderLength + targetName.Length;
        NtlmMessages.WriteField(output, 40, targetInfoOffset, targetInfoLength);
        if (targetName.Length > 0)
            NtlmMessages.WriteAvPair(output[targetInfoOffset..], NtlmMessages.AvNetBiosComputerName, targetName);

        byte[] serverToken = SpnegoToken.EncodeResponse(SpnegoState.AcceptIncomplete, SpnegoToken.NtlmOid, challenge);
        negotiateToken = token;
        challengeToken = challenge;
        return new AcceptResult(OutputToken: serverToken);
    }

    private async ValueTask<AcceptResult> AcceptAuthenticateAsync(byte[] token, CancellationToken cancellationToken)
    {
        (string domain, string user, bool hasMic) = ReadAuthenticate(token);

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
        byte[] finalToken = SpnegoToken.EncodeResponse(SpnegoState.AcceptCompleted, SpnegoToken.NtlmOid);
        completed = true;
        negotiateToken = null;
        challengeToken = null;
        return new AcceptResult(finalToken, new Identity(user, domain), sessionKey);
    }

    private static (string Domain, string User, bool HasMic) ReadAuthenticate(ReadOnlySpan<byte> token)
    {
        const int fixedLength = 64;
        NtlmMessages.CheckType(token, 3, fixedLength);
        NtlmFlags flags = (NtlmFlags)BinaryPrimitives.ReadUInt32LittleEndian(token[60..]);
        const NtlmFlags required = NtlmFlags.Unicode | NtlmFlags.Ntlm | NtlmFlags.ExtendedSessionSecurity;
        if ((flags & required) != required)
            throw new LogonFailedException();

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
            (encryptedKey.Length > 0 && (!flags.HasFlag(NtlmFlags.KeyExchange) || encryptedKey.Length != 16)))
        {
            throw new LogonFailedException();
        }

        return (NtlmCrypto.DecodeServerString(domain), NtlmCrypto.DecodeServerString(user), hasMic);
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
