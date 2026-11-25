namespace Smb.Authentication;

public sealed class SpnegoInitiator : IAuthenticationInitiator
{
    private readonly IAuthenticationInitiator mechanism;
    private readonly string[] mechanismList;
    private int stage;

    public SpnegoInitiator(IAuthenticationInitiator mechanism)
    {
        ArgumentNullException.ThrowIfNull(mechanism);
        this.mechanism = mechanism;
        mechanismList = [mechanism.MechanismOid];
    }

    public string MechanismOid => SpnegoToken.SpnegoOid;
    public byte[]? SessionKey => mechanism.SessionKey;

    public byte[] Negotiate()
    {
        if (stage != 0)
            throw new InvalidOperationException("The SPNEGO exchange has already started.");

        byte[] token = SpnegoToken.EncodeInitial(mechanismList, mechanism.Negotiate());
        stage = 1;
        return token;
    }

    public byte[] Authenticate(ReadOnlySpan<byte> challenge)
    {
        if (stage != 1)
            throw new InvalidOperationException("The SPNEGO exchange is not awaiting a challenge.");

        SpnegoResponse response = SpnegoToken.DecodeResponse(challenge.ToArray());
        if (response.State == SpnegoState.Reject)
            throw new LogonFailedException();
        if (response.State == SpnegoState.AcceptCompleted ||
            response.Mechanism != mechanism.MechanismOid ||
            response.Token is not { Length: > 0 })
        {
            throw new AuthenticationException("spnego: invalid challenge or unsupported mechanism");
        }

        byte[] token = mechanism.Authenticate(response.Token);
        byte[]? mic = mechanism.ComputeMic(SpnegoToken.EncodeMechanismList(mechanismList));
        byte[] reply = SpnegoToken.EncodeResponse(SpnegoState.AcceptIncomplete, mechanismToken: token, mechanismListMic: mic);
        stage = 2;
        return reply;
    }

    public void Complete(ReadOnlySpan<byte> finalToken)
    {
        if (stage != 2)
            throw new InvalidOperationException("The SPNEGO exchange is not awaiting completion.");

        if (finalToken.IsEmpty)
        {
            mechanism.Complete(default);
        }
        else
        {
            SpnegoResponse response = SpnegoToken.DecodeResponse(finalToken.ToArray());
            if (response.State == SpnegoState.Reject)
                throw new LogonFailedException();
            if (response.State is SpnegoState.AcceptIncomplete or SpnegoState.RequestMic ||
                (response.Mechanism is not null && response.Mechanism != mechanism.MechanismOid))
            {
                throw new AuthenticationException("spnego: invalid completion");
            }
            mechanism.Complete(response.Token);
        }
        stage = 3;
    }

    public byte[]? ComputeMic(ReadOnlySpan<byte> message) => mechanism.ComputeMic(message);
}
