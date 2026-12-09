namespace Smb.Authentication;

public sealed class SpnegoInitiator : IAuthenticationInitiator
{
    private readonly IAuthenticationInitiator _mechanism;
    private readonly string[] _mechanismList;
    private int _stage;

    public string MechanismOid => SpnegoToken.SpnegoOid;

    /// <summary>Returns a caller-owned copy of the session key. Mutual authentication must complete first.</summary>
    public byte[]? SessionKey
    {
        get
        {
            if (_mechanism is IMutualAuthenticationInitiator && _stage != 3)
                return null;

            // Both built-in mechanisms already export a copy. Custom mechanisms may own their buffer.
            var key = _mechanism.SessionKey;
            return _mechanism is NtlmInitiator or KerberosInitiator ? key : key?.ToArray();
        }
    }

    public SpnegoInitiator(IAuthenticationInitiator mechanism)
    {
        ArgumentNullException.ThrowIfNull(mechanism);
        _mechanism = mechanism;
        _mechanismList = [mechanism.MechanismOid];
    }

    public async ValueTask<byte[]> NegotiateAsync(CancellationToken cancellationToken = default)
    {
        if (_stage != 0)
            throw new InvalidOperationException("The SPNEGO exchange has already started.");

        var initial = await _mechanism.NegotiateAsync(cancellationToken).ConfigureAwait(false);
        var token = SpnegoToken.EncodeInitial(_mechanismList, initial);
        _stage = 1;
        return token;
    }

    public async ValueTask<byte[]> AuthenticateAsync(ReadOnlyMemory<byte> challenge, CancellationToken cancellationToken = default)
    {
        if (_stage != 1)
            throw new InvalidOperationException("The SPNEGO exchange is not awaiting a challenge.");

        var response = SpnegoToken.DecodeResponse(challenge);
        if (response.State == SpnegoState.Reject)
            throw new LogonFailedException();

        var mutual = _mechanism as IMutualAuthenticationInitiator;
        var mechanismMatches = response.Mechanism == _mechanism.MechanismOid || (mutual is not null && response.Mechanism is null);
        if (!mechanismMatches || response.Token is not { Length: > 0 } || response.State == SpnegoState.AcceptCompleted)
            throw new AuthenticationException("spnego: invalid challenge or unsupported mechanism");

        if (mutual is not null && (response.State is not (SpnegoState.RequestMic or SpnegoState.AcceptIncomplete) || response.MechanismListMic is null))
            throw new AuthenticationException("spnego: expected a mechanism list MIC");

        var token = await _mechanism.AuthenticateAsync(response.Token, cancellationToken).ConfigureAwait(false);
        var list = SpnegoToken.EncodeMechanismList(_mechanismList);
        if (mutual is not null)
            await mutual.VerifyMicAsync(list, response.MechanismListMic, cancellationToken).ConfigureAwait(false);

        var mic = await _mechanism.ComputeMicAsync(list, cancellationToken).ConfigureAwait(false);
        if (mutual is not null && mic is not { Length: > 0 })
            throw new AuthenticationException("spnego: missing initiator mechanism list MIC");

        var reply = mutual is null
            ? SpnegoToken.EncodeResponse(SpnegoState.AcceptIncomplete, mechanismToken: token, mechanismListMic: mic)
            : SpnegoToken.EncodeResponse(SpnegoState.AcceptCompleted, mechanismToken: token.Length == 0 ? null : token, mechanismListMic: mic);
        _stage = 2;
        return reply;
    }

    public async ValueTask CompleteAsync(ReadOnlyMemory<byte> finalToken, CancellationToken cancellationToken = default)
    {
        var mutual = _mechanism as IMutualAuthenticationInitiator;
        if (_stage != 2 && !(_stage == 1 && mutual is not null))
            throw new InvalidOperationException("The SPNEGO exchange is not awaiting completion.");

        SpnegoResponse? response = null;
        if (!finalToken.IsEmpty)
        {
            response = SpnegoToken.DecodeResponse(finalToken);
            if (response.State == SpnegoState.Reject)
                throw new LogonFailedException();

            if (response.State is SpnegoState.AcceptIncomplete or SpnegoState.RequestMic || (response.Mechanism is not null && response.Mechanism != _mechanism.MechanismOid))
            {
                throw new AuthenticationException("spnego: invalid completion");
            }

            if (mutual is not null && _stage == 2 && (response.Mechanism is not null || response.Token is not null || response.MechanismListMic is not null))
                throw new AuthenticationException("spnego: unexpected token after mutual authentication");
        }

        if (_stage == 1 && response?.Token is not { Length: > 0 })
            throw new AuthenticationException("spnego: missing mutual authentication token");

        await _mechanism.CompleteAsync(response?.Token, cancellationToken).ConfigureAwait(false);
        if (mutual is not null && response?.MechanismListMic is { } mic)
            await mutual.VerifyMicAsync(SpnegoToken.EncodeMechanismList(_mechanismList), mic, cancellationToken).ConfigureAwait(false);

        _stage = 3;
    }

    public ValueTask<byte[]?> ComputeMicAsync(ReadOnlyMemory<byte> message, CancellationToken cancellationToken = default) => _mechanism.ComputeMicAsync(message, cancellationToken);
}
