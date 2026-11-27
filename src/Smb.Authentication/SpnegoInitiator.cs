namespace Smb.Authentication;

public sealed class SpnegoInitiator : IAuthenticationInitiator
{
    private readonly IAuthenticationInitiator _mechanism;
    private readonly string[] _mechanismList;
    private int _stage;

    public string MechanismOid => SpnegoToken.SpnegoOid;
    public byte[]? SessionKey => _mechanism.SessionKey;

    public SpnegoInitiator(IAuthenticationInitiator mechanism)
    {
        ArgumentNullException.ThrowIfNull(mechanism);
        _mechanism = mechanism;
        _mechanismList = [mechanism.MechanismOid];
    }

    public byte[] Negotiate()
    {
        if (_stage != 0)
            throw new InvalidOperationException("The SPNEGO exchange has already started.");

        var token = SpnegoToken.EncodeInitial(_mechanismList, _mechanism.Negotiate());
        _stage = 1;
        return token;
    }

    public byte[] Authenticate(ReadOnlySpan<byte> challenge)
    {
        if (_stage != 1)
            throw new InvalidOperationException("The SPNEGO exchange is not awaiting a challenge.");

        var response = SpnegoToken.DecodeResponse(challenge.ToArray());
        if (response.State == SpnegoState.Reject)
            throw new LogonFailedException();
        if (response.State == SpnegoState.AcceptCompleted ||
            response.Mechanism != _mechanism.MechanismOid ||
            response.Token is not { Length: > 0 })
        {
            throw new AuthenticationException("spnego: invalid challenge or unsupported mechanism");
        }

        var token = _mechanism.Authenticate(response.Token);
        var mic = _mechanism.ComputeMic(SpnegoToken.EncodeMechanismList(_mechanismList));
        var reply = SpnegoToken.EncodeResponse(SpnegoState.AcceptIncomplete, mechanismToken: token, mechanismListMic: mic);
        _stage = 2;
        return reply;
    }

    public void Complete(ReadOnlySpan<byte> finalToken)
    {
        if (_stage != 2)
            throw new InvalidOperationException("The SPNEGO exchange is not awaiting completion.");

        if (finalToken.IsEmpty)
        {
            _mechanism.Complete(default);
        }
        else
        {
            var response = SpnegoToken.DecodeResponse(finalToken.ToArray());
            if (response.State == SpnegoState.Reject)
                throw new LogonFailedException();
            if (response.State is SpnegoState.AcceptIncomplete or SpnegoState.RequestMic ||
                (response.Mechanism is not null && response.Mechanism != _mechanism.MechanismOid))
            {
                throw new AuthenticationException("spnego: invalid completion");
            }
            _mechanism.Complete(response.Token);
        }
        _stage = 3;
    }

    public byte[]? ComputeMic(ReadOnlySpan<byte> message) => _mechanism.ComputeMic(message);
}
