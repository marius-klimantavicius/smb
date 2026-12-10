using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Smb.Authentication;

internal delegate void FillRandomBytes(Span<byte> destination);

public sealed class NtlmInitiator : IAuthenticationInitiator, IDisposable
{
    private readonly string _user;
    private readonly string _domain;
    private readonly string _workstation;
    private readonly string _targetSpn;
    private readonly byte[] _ntHash;
    private readonly TimeProvider _clock;
    private readonly FillRandomBytes _fillRandom;
    private byte[]? _negotiateToken;
    private bool _completed;
    private bool _disposed;

    bool IAuthenticationInitiator.HostExchangesCanCreateForOtherHosts => true;

    public string MechanismOid => SpnegoToken.NtlmOid;
    public byte[]? SessionKey => Session?.SessionKey;
    public NtlmSession? Session { get; private set; }

    /// <summary>Offers NTLM message sealing during negotiation.</summary>
    public bool RequestMessageSealing { get; init; }

    public NtlmInitiator(string user, string password = "", string domain = "", string workstation = "", string targetSpn = "", byte[]? ntHash = null)
        : this(user, password, domain, workstation, targetSpn, ntHash, TimeProvider.System, RandomNumberGenerator.Fill)
    {
    }

    internal NtlmInitiator(string user, string password, string domain, string workstation, string targetSpn, byte[]? ntHash, TimeProvider clock, FillRandomBytes fillRandom)
    {
        ArgumentException.ThrowIfNullOrEmpty(user);
        ArgumentNullException.ThrowIfNull(password);
        ArgumentNullException.ThrowIfNull(domain);
        ArgumentNullException.ThrowIfNull(workstation);
        ArgumentNullException.ThrowIfNull(targetSpn);
        if (ntHash is not null && ntHash.Length != 16)
            throw new ArgumentException("An NT password hash must contain 16 bytes.", nameof(ntHash));

        _user = user;
        _domain = domain;
        _workstation = workstation;
        _targetSpn = targetSpn;
        _clock = clock;
        _fillRandom = fillRandom;
        if (ntHash is not null)
        {
            _ntHash = ntHash.ToArray();
        }
        else
        {
            var passwordBytes = Encoding.Unicode.GetBytes(password);
            try
            {
                _ntHash = NtlmCrypto.ComputeNtHash(passwordBytes);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(passwordBytes);
            }
        }
    }

    public NtlmInitiator Clone()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return new NtlmInitiator(_user, "", _domain, _workstation, _targetSpn, _ntHash, _clock, _fillRandom) { RequestMessageSealing = RequestMessageSealing };
    }

    IAuthenticationInitiator IAuthenticationInitiator.CreateForHost(string host) => Clone();

    public ValueTask<byte[]> NegotiateAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_negotiateToken is not null)
            throw new InvalidOperationException("The NTLM exchange has already started.");

        var token = new byte[NtlmMessages.NegotiateHeaderLength + NtlmMessages.Version.Length];
        NtlmMessages.WriteType(token, NtlmMessageType.Negotiate);

        var flags = NtlmMessages.ClientFlags | (RequestMessageSealing ? NtlmFlags.Seal : 0);
        BinaryPrimitives.WriteUInt32LittleEndian(token.AsSpan(12), (uint)flags);
        NtlmMessages.Version.CopyTo(token.AsSpan(NtlmMessages.NegotiateHeaderLength));
        _negotiateToken = token;
        return ValueTask.FromResult(token.ToArray());
    }

    public ValueTask<byte[]> AuthenticateAsync(ReadOnlyMemory<byte> challenge, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_negotiateToken is null || Session is not null)
            throw new InvalidOperationException("The NTLM exchange is not awaiting a challenge.");

        var input = challenge.Span;
        NtlmMessages.CheckType(input, NtlmMessageType.Challenge, 48);

        var offered = (NtlmFlags)BinaryPrimitives.ReadUInt32LittleEndian(_negotiateToken.AsSpan(12));
        var flags = offered & (NtlmFlags)BinaryPrimitives.ReadUInt32LittleEndian(input[20..]);
        const NtlmFlags requiredFlags = NtlmFlags.RequestTarget | NtlmFlags.TargetInfo | NtlmFlags.Unicode | NtlmFlags.Ntlm | NtlmFlags.ExtendedSessionSecurity;
        if ((flags & requiredFlags) != requiredFlags || (flags.HasFlag(NtlmFlags.KeyExchange) && !flags.HasFlag(NtlmFlags.Sign)))
        {
            throw new AuthenticationException("ntlmssp: invalid negotiate flags");
        }

        var challengeHeaderLength = flags.HasFlag(NtlmFlags.Version) ? NtlmMessages.ChallengeHeaderLength : 48;
        if (input.Length < challengeHeaderLength)
            throw new AuthenticationException("ntlmssp: truncated challenge header");

        var targetName = NtlmMessages.ReadField(input, 12, challengeHeaderLength);
        var originalTargetInfo = NtlmMessages.ReadField(input, 40, challengeHeaderLength);
        var avPairs = NtlmMessages.ReadAvPairs(originalTargetInfo);

        // go-smb2 marks the challenge's AV flags in place before calculating the
        // transcript MIC. Keep that transcript behavior on our private copy.
        var challengeBytes = challenge.ToArray();
        var targetInfoOffset = checked((int)BinaryPrimitives.ReadUInt32LittleEndian(input[44..]));
        var challengeTargetInfo = challengeBytes.AsSpan(targetInfoOffset, originalTargetInfo.Length);
        var clientTargetInfo = MakeClientTargetInfo(challengeTargetInfo, avPairs);

        var domainBytes = _domain.Length == 0 ? targetName.ToArray() : Encoding.Unicode.GetBytes(_domain);
        var userBytes = Encoding.Unicode.GetBytes(_user);
        var workstationBytes = Encoding.Unicode.GetBytes(_workstation);
        const int lmResponseLength = 24;

        var ntResponseLength = 16 + 28 + clientTargetInfo.Length + 4;
        var tokenLength = checked(NtlmMessages.AuthenticateHeaderLength + domainBytes.Length + userBytes.Length + workstationBytes.Length + lmResponseLength + ntResponseLength + 16);

        var token = new byte[tokenLength];
        Span<byte> output = token;
        NtlmMessages.WriteType(output, NtlmMessageType.Authenticate);

        var offset = NtlmMessages.AuthenticateHeaderLength;
        NtlmMessages.AppendField(output, 28, ref offset, domainBytes);
        NtlmMessages.AppendField(output, 36, ref offset, userBytes);
        NtlmMessages.AppendField(output, 44, ref offset, workstationBytes);

        // The pinned client writes an all-zero LMv2 response.
        NtlmMessages.WriteField(output, 12, offset, lmResponseLength);
        offset += lmResponseLength;
        NtlmMessages.WriteField(output, 20, offset, ntResponseLength);

        var ntResponse = output.Slice(offset, ntResponseLength);
        var clientChallenge = ntResponse[16..];
        clientChallenge[0] = 1;
        clientChallenge[1] = 1;
        if (avPairs.TryGetValue(NtlmMessages.AvTimestamp, out var timestamp))
        {
            if (originalTargetInfo[timestamp].Length != 8)
                throw new AuthenticationException("ntlmssp: invalid server timestamp");

            originalTargetInfo[timestamp].CopyTo(clientChallenge[8..16]);
        }
        else
        {
            BinaryPrimitives.WriteInt64LittleEndian(clientChallenge[8..], _clock.GetUtcNow().ToFileTime());
        }

        _fillRandom(clientChallenge[16..24]);
        clientTargetInfo.CopyTo(clientChallenge[28..]);

        var responseKey = NtlmCrypto.HmacMd5(_ntHash, Encoding.Unicode.GetBytes(GoUppercase.ToUpper(_user)), domainBytes);
        byte[] sessionBaseKey;

        try
        {
            var proof = NtlmCrypto.HmacMd5(responseKey, input[24..32], clientChallenge);
            proof.CopyTo(ntResponse);
            sessionBaseKey = HMACMD5.HashData(responseKey, proof);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(responseKey);
        }

        var exporter = sessionBaseKey;
        if (flags.HasFlag(NtlmFlags.KeyExchange))
        {
            exporter = new byte[16];
            try
            {
                _fillRandom(exporter);

                var keyOffset = offset + ntResponseLength;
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

        var mic = NtlmCrypto.HmacMd5(exporter, _negotiateToken, challengeBytes, token);
        mic.CopyTo(output[72..]);
        Session = new NtlmSession(_user, flags, exporter, NtlmMessages.ParseTargetInfo(originalTargetInfo, avPairs));
        return ValueTask.FromResult(token);
    }

    public ValueTask CompleteAsync(ReadOnlyMemory<byte> finalToken, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (Session is null || _completed)
            throw new InvalidOperationException("The NTLM exchange is not awaiting completion.");
        if (!finalToken.IsEmpty)
            throw new AuthenticationException("ntlmssp: unexpected final NTLM token");

        _completed = true;
        return ValueTask.CompletedTask;
    }

    public ValueTask<byte[]?> ComputeMicAsync(ReadOnlyMemory<byte> message, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(_disposed, this);

        var session = Session ?? throw new InvalidOperationException("The NTLM exchange has no session.");
        uint sequenceNumber = 0;
        return ValueTask.FromResult<byte[]?>(session.Sign(message.Span, ref sequenceNumber));
    }

    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;
        CryptographicOperations.ZeroMemory(_ntHash);
        Session?.Dispose();
    }

    private byte[] MakeClientTargetInfo(Span<byte> targetInfo, Dictionary<ushort, Range> avPairs)
    {
        var spn = Encoding.Unicode.GetBytes(_targetSpn);
        var hasFlags = avPairs.TryGetValue(NtlmMessages.AvFlags, out var flags);
        var length = checked(targetInfo.Length + (hasFlags ? 0 : 8) + 20 + (spn.Length == 0 ? 0 : 4 + spn.Length));
        if (length > ushort.MaxValue - 48)
            throw new AuthenticationException("ntlmssp: client target info is too large");

        if (hasFlags)
        {
            var avFlags = targetInfo[flags];
            if (avFlags.Length != 4)
                throw new AuthenticationException("ntlmssp: invalid target info flags");

            BinaryPrimitives.WriteUInt32LittleEndian(avFlags, BinaryPrimitives.ReadUInt32LittleEndian(avFlags) | NtlmMessages.AvFlagMicPresent);
        }

        var result = new byte[length];
        targetInfo[..^4].CopyTo(result);

        var offset = targetInfo.Length - 4;
        if (!hasFlags)
            offset += NtlmMessages.WriteAvPair(result.AsSpan(offset), NtlmMessages.AvFlags, [2, 0, 0, 0]);

        Span<byte> emptyChannelBindings = stackalloc byte[16];
        emptyChannelBindings.Clear();
        offset += NtlmMessages.WriteAvPair(result.AsSpan(offset), NtlmMessages.AvChannelBindings, emptyChannelBindings);
        if (spn.Length > 0)
            NtlmMessages.WriteAvPair(result.AsSpan(offset), NtlmMessages.AvTargetName, spn);

        return result;
    }
}
