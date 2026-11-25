using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Smb.Authentication;

internal delegate void FillRandomBytes(Span<byte> destination);

public sealed class NtlmInitiator : IAuthenticationInitiator, IDisposable
{
    private readonly string user;
    private readonly string domain;
    private readonly string workstation;
    private readonly string targetSpn;
    private readonly byte[] ntHash;
    private readonly TimeProvider clock;
    private readonly FillRandomBytes fillRandom;
    private byte[]? negotiateToken;
    private bool completed;
    private bool disposed;

    public NtlmInitiator(
        string user,
        string password = "",
        string domain = "",
        string workstation = "",
        string targetSpn = "",
        byte[]? ntHash = null)
        : this(user, password, domain, workstation, targetSpn, ntHash, TimeProvider.System, RandomNumberGenerator.Fill)
    {
    }

    internal NtlmInitiator(
        string user,
        string password,
        string domain,
        string workstation,
        string targetSpn,
        byte[]? ntHash,
        TimeProvider clock,
        FillRandomBytes fillRandom)
    {
        ArgumentException.ThrowIfNullOrEmpty(user);
        ArgumentNullException.ThrowIfNull(password);
        ArgumentNullException.ThrowIfNull(domain);
        ArgumentNullException.ThrowIfNull(workstation);
        ArgumentNullException.ThrowIfNull(targetSpn);
        if (ntHash is not null && ntHash.Length != 16)
            throw new ArgumentException("An NT password hash must contain 16 bytes.", nameof(ntHash));

        this.user = user;
        this.domain = domain;
        this.workstation = workstation;
        this.targetSpn = targetSpn;
        this.clock = clock;
        this.fillRandom = fillRandom;
        if (ntHash is not null)
        {
            this.ntHash = ntHash.ToArray();
        }
        else
        {
            byte[] passwordBytes = Encoding.Unicode.GetBytes(password);
            try
            {
                this.ntHash = NtlmCrypto.ComputeNtHash(passwordBytes);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(passwordBytes);
            }
        }
    }

    public string MechanismOid => SpnegoToken.NtlmOid;
    public byte[]? SessionKey => Session?.SessionKey;
    public NtlmSession? Session { get; private set; }

    public NtlmInitiator Clone()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        return new NtlmInitiator(user, "", domain, workstation, targetSpn, ntHash, clock, fillRandom);
    }

    public byte[] Negotiate()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (negotiateToken is not null)
            throw new InvalidOperationException("The NTLM exchange has already started.");

        byte[] token = new byte[NtlmMessages.NegotiateHeaderLength + NtlmMessages.Version.Length];
        NtlmMessages.WriteType(token, 1);
        BinaryPrimitives.WriteUInt32LittleEndian(token.AsSpan(12), (uint)NtlmMessages.ClientFlags);
        NtlmMessages.Version.CopyTo(token.AsSpan(NtlmMessages.NegotiateHeaderLength));
        negotiateToken = token;
        return token.ToArray();
    }

    public byte[] Authenticate(ReadOnlySpan<byte> challenge)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (negotiateToken is null || Session is not null)
            throw new InvalidOperationException("The NTLM exchange is not awaiting a challenge.");

        NtlmMessages.CheckType(challenge, 2, 48);
        NtlmFlags flags = NtlmMessages.ClientFlags & (NtlmFlags)BinaryPrimitives.ReadUInt32LittleEndian(challenge[20..]);
        const NtlmFlags requiredFlags = NtlmFlags.RequestTarget | NtlmFlags.TargetInfo |
            NtlmFlags.Unicode | NtlmFlags.Ntlm | NtlmFlags.ExtendedSessionSecurity;
        if ((flags & requiredFlags) != requiredFlags ||
            (flags.HasFlag(NtlmFlags.KeyExchange) && !flags.HasFlag(NtlmFlags.Sign)))
        {
            throw new AuthenticationException("ntlmssp: invalid negotiate flags");
        }

        int challengeHeaderLength = flags.HasFlag(NtlmFlags.Version) ? NtlmMessages.ChallengeHeaderLength : 48;
        if (challenge.Length < challengeHeaderLength)
            throw new AuthenticationException("ntlmssp: truncated challenge header");
        ReadOnlySpan<byte> targetName = NtlmMessages.ReadField(challenge, 12, challengeHeaderLength);
        ReadOnlySpan<byte> originalTargetInfo = NtlmMessages.ReadField(challenge, 40, challengeHeaderLength);
        Dictionary<ushort, Range> avPairs = NtlmMessages.ReadAvPairs(originalTargetInfo);

        // go-smb2 marks the challenge's AV flags in place before calculating the
        // transcript MIC. Keep that transcript behavior on our private copy.
        byte[] challengeBytes = challenge.ToArray();
        int targetInfoOffset = checked((int)BinaryPrimitives.ReadUInt32LittleEndian(challenge[44..]));
        Span<byte> challengeTargetInfo = challengeBytes.AsSpan(targetInfoOffset, originalTargetInfo.Length);
        byte[] clientTargetInfo = MakeClientTargetInfo(challengeTargetInfo, avPairs);

        byte[] domainBytes = domain.Length == 0 ? targetName.ToArray() : Encoding.Unicode.GetBytes(domain);
        byte[] userBytes = Encoding.Unicode.GetBytes(user);
        byte[] workstationBytes = Encoding.Unicode.GetBytes(workstation);
        const int lmResponseLength = 24;
        int ntResponseLength = 16 + 28 + clientTargetInfo.Length + 4;
        int tokenLength = checked(NtlmMessages.AuthenticateHeaderLength + domainBytes.Length + userBytes.Length +
            workstationBytes.Length + lmResponseLength + ntResponseLength + 16);

        byte[] token = new byte[tokenLength];
        Span<byte> output = token;
        NtlmMessages.WriteType(output, 3);
        int offset = NtlmMessages.AuthenticateHeaderLength;
        NtlmMessages.AppendField(output, 28, ref offset, domainBytes);
        NtlmMessages.AppendField(output, 36, ref offset, userBytes);
        NtlmMessages.AppendField(output, 44, ref offset, workstationBytes);

        // The pinned client writes an all-zero LMv2 response.
        NtlmMessages.WriteField(output, 12, offset, lmResponseLength);
        offset += lmResponseLength;
        NtlmMessages.WriteField(output, 20, offset, ntResponseLength);
        Span<byte> ntResponse = output.Slice(offset, ntResponseLength);
        Span<byte> clientChallenge = ntResponse[16..];
        clientChallenge[0] = 1;
        clientChallenge[1] = 1;
        if (avPairs.TryGetValue(NtlmMessages.AvTimestamp, out Range timestamp))
        {
            if (originalTargetInfo[timestamp].Length != 8)
                throw new AuthenticationException("ntlmssp: invalid server timestamp");
            originalTargetInfo[timestamp].CopyTo(clientChallenge[8..16]);
        }
        else
        {
            BinaryPrimitives.WriteInt64LittleEndian(clientChallenge[8..], clock.GetUtcNow().ToFileTime());
        }
        fillRandom(clientChallenge[16..24]);
        clientTargetInfo.CopyTo(clientChallenge[28..]);

        byte[] responseKey = NtlmCrypto.HmacMd5(ntHash, Encoding.Unicode.GetBytes(user.ToUpperInvariant()), domainBytes);
        byte[] sessionBaseKey;
        try
        {
            byte[] proof = NtlmCrypto.HmacMd5(responseKey, challenge[24..32], clientChallenge);
            proof.CopyTo(ntResponse);
            sessionBaseKey = HMACMD5.HashData(responseKey, proof);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(responseKey);
        }

        byte[] exporter = sessionBaseKey;
        if (flags.HasFlag(NtlmFlags.KeyExchange))
        {
            exporter = new byte[16];
            try
            {
                fillRandom(exporter);
                int keyOffset = offset + ntResponseLength;
                NtlmMessages.WriteField(output, 52, keyOffset, exporter.Length);
                using var cipher = new NtlmKeyStream(sessionBaseKey);
                cipher.Xor(exporter, output[keyOffset..]);
            }
            catch
            {
                CryptographicOperations.ZeroMemory(exporter);
                throw;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(sessionBaseKey);
            }
        }

        BinaryPrimitives.WriteUInt32LittleEndian(output[60..], (uint)flags);
        NtlmMessages.Version.CopyTo(output[64..]);
        byte[] mic = NtlmCrypto.HmacMd5(exporter, negotiateToken, challengeBytes, token);
        mic.CopyTo(output[72..]);
        Session = new NtlmSession(user, flags, exporter, new NtlmTargetInfo(
            DecodeTargetInfoText(originalTargetInfo, avPairs, 1),
            DecodeTargetInfoText(originalTargetInfo, avPairs, 2),
            DecodeTargetInfoText(originalTargetInfo, avPairs, 3),
            DecodeTargetInfoText(originalTargetInfo, avPairs, 4),
            DecodeTargetInfoText(originalTargetInfo, avPairs, 5)));
        return token;
    }

    public void Complete(ReadOnlySpan<byte> finalToken)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (Session is null || completed)
            throw new InvalidOperationException("The NTLM exchange is not awaiting completion.");
        if (!finalToken.IsEmpty)
            throw new AuthenticationException("ntlmssp: unexpected final NTLM token");
        completed = true;
    }

    public byte[]? ComputeMic(ReadOnlySpan<byte> message)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        NtlmSession session = Session ?? throw new InvalidOperationException("The NTLM exchange has no session.");
        uint sequenceNumber = 0;
        return session.Sign(message, ref sequenceNumber);
    }

    private byte[] MakeClientTargetInfo(Span<byte> targetInfo, Dictionary<ushort, Range> avPairs)
    {
        byte[] spn = Encoding.Unicode.GetBytes(targetSpn);
        bool hasFlags = avPairs.TryGetValue(NtlmMessages.AvFlags, out Range flags);
        int length = checked(targetInfo.Length + (hasFlags ? 0 : 8) + 20 + (spn.Length == 0 ? 0 : 4 + spn.Length));
        if (length > ushort.MaxValue - 48)
            throw new AuthenticationException("ntlmssp: client target info is too large");

        if (hasFlags)
        {
            Span<byte> avFlags = targetInfo[flags];
            if (avFlags.Length != 4)
                throw new AuthenticationException("ntlmssp: invalid target info flags");
            BinaryPrimitives.WriteUInt32LittleEndian(avFlags,
                BinaryPrimitives.ReadUInt32LittleEndian(avFlags) | NtlmMessages.AvFlagMicPresent);
        }

        byte[] result = new byte[length];
        targetInfo[..^4].CopyTo(result);
        int offset = targetInfo.Length - 4;
        if (!hasFlags)
            offset += NtlmMessages.WriteAvPair(result.AsSpan(offset), NtlmMessages.AvFlags, [2, 0, 0, 0]);

        Span<byte> emptyChannelBindings = stackalloc byte[16];
        emptyChannelBindings.Clear();
        offset += NtlmMessages.WriteAvPair(result.AsSpan(offset), NtlmMessages.AvChannelBindings, emptyChannelBindings);
        if (spn.Length > 0)
            NtlmMessages.WriteAvPair(result.AsSpan(offset), NtlmMessages.AvTargetName, spn);

        return result;
    }

    private static string DecodeTargetInfoText(
        ReadOnlySpan<byte> targetInfo,
        Dictionary<ushort, Range> ranges,
        ushort id)
    {
        if (!ranges.TryGetValue(id, out Range range))
            return "";
        ReadOnlySpan<byte> text = targetInfo[range];
        text = text[..(text.Length & ~1)];
        if (text.EndsWith(new byte[] { 0, 0 }))
            text = text[..^2];
        return Encoding.Unicode.GetString(text);
    }

    public void Dispose()
    {
        if (disposed)
            return;
        disposed = true;
        CryptographicOperations.ZeroMemory(ntHash);
        Session?.Dispose();
    }
}
