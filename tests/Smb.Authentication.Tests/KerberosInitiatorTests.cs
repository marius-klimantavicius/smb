using Smb.Authentication;
using Smb.Kerberos;
using SpnegoState = Smb.Kerberos.SpnegoState;

public static class KerberosInitiatorTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public static async Task SessionKeyRequiresMatchingMutualReply(bool useAcceptorSubkey)
    {
        var context = CreateContext();
        var part = new ApplicationReplyPart(context.Authenticator.Time, context.Authenticator.Microseconds)
        {
            Subkey = useAcceptorSubkey ? KerberosCryptography.GenerateKey(EncryptionType.Aes256CtsHmacSha1) : null,
        };
        var response = CreateReply(context, part);
        using var initiator = CreateInitiator(context);
        var spnego = new SpnegoInitiator(initiator);
        await spnego.NegotiateAsync();
        Assert.Null(spnego.SessionKey);

        var wrongTime = CreateReply(context, part with { ClientMicroseconds = part.ClientMicroseconds + 1 });
        await Assert.ThrowsAsync<AuthenticationException>(() => spnego.CompleteAsync(wrongTime.Encode()).AsTask());

        var wrongKey = CreateReply(CreateContext(), part);
        await Assert.ThrowsAsync<AuthenticationException>(() => spnego.CompleteAsync(wrongKey.Encode()).AsTask());
        await Assert.ThrowsAsync<AuthenticationException>(() => spnego.CompleteAsync((response with { ResponseToken = null }).Encode()).AsTask());
        Assert.Null(spnego.SessionKey);

        await spnego.CompleteAsync(response.Encode());
        Assert.Equal((part.Subkey ?? context.SessionKey).Value[..16], spnego.SessionKey);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public static async Task MechanismListContinuationVerifiesBothDirections(bool tamper)
    {
        var context = CreateContext();
        var subkey = KerberosCryptography.GenerateKey(EncryptionType.Aes256CtsHmacSha1);
        var part = new ApplicationReplyPart(context.Authenticator.Time, context.Authenticator.Microseconds) { Subkey = subkey, SequenceNumber = 17 };
        var mechanismList = Convert.FromHexString("300B06092A864886F712010202");
        var mic = GssMicToken.Create(mechanismList, subkey, KerberosIana.KeyUsage.GSSAPI_ACCEPTOR_SIGN, GssTokenFlags.AcceptorSubkey | GssTokenFlags.SentByAcceptor, sequenceNumber: 17);
        var response = CreateReply(context, part) with { State = SpnegoState.RequestMic, MechanismListMic = mic.Encode() };
        using var initiator = CreateInitiator(context);
        var spnego = new SpnegoInitiator(initiator);
        await spnego.NegotiateAsync();
        if (tamper)
        {
            response.MechanismListMic[^1] ^= 1;
            await Assert.ThrowsAsync<AuthenticationException>(() => spnego.AuthenticateAsync(response.Encode()).AsTask());
            Assert.Null(spnego.SessionKey);
            await Assert.ThrowsAsync<AuthenticationException>(() => spnego.CompleteAsync(default).AsTask());
            return;
        }

        var continuation = await spnego.AuthenticateAsync(response.Encode());
        var reply = SpnegoResponseToken.Decode(continuation);
        Assert.Equal(SpnegoState.AcceptCompleted, reply.State);
        Assert.Null(reply.ResponseToken);

        var clientMic = GssMicToken.Decode(reply.MechanismListMic, expectFromAcceptor: false);
        Assert.Equal((ulong)context.Authenticator.SequenceNumber, clientMic.SequenceNumber);
        Assert.True(clientMic.Verify(mechanismList, subkey, KerberosIana.KeyUsage.GSSAPI_INITIATOR_SIGN));
        await spnego.CompleteAsync(default);
        Assert.Equal(subkey.Value[..16], spnego.SessionKey);
    }

    private static KerberosInitiator CreateInitiator(KerberosClientContext context)
    {
        using var credentials = new KerberosInitiator(new TestKerberosClient(context));
        return credentials.CreateForHost("Files.Example.Com.");
    }

    private static KerberosClientContext CreateContext()
    {
        var principal = new PrincipalName(PrincipalNameType.Principal, "share-reader");
        var authenticator = KerberosAuthenticator.Create("EXAMPLE.COM", principal);
        return new KerberosClientContext([], KerberosCryptography.GenerateKey(EncryptionType.Aes256CtsHmacSha1), authenticator);
    }

    private static SpnegoResponseToken CreateReply(KerberosClientContext context, ApplicationReplyPart part)
    {
        var encrypted = KerberosCryptography.Encrypt(part.Encode(), context.SessionKey, KerberosIana.KeyUsage.AP_REP_ENCPART);
        var reply = new KerberosMechanismToken(new ApplicationReply(KerberosIana.PVNO, encrypted));
        return new SpnegoResponseToken(SpnegoState.AcceptCompleted, Spnego.KerberosOid, reply.Encode());
    }

    private sealed class TestKerberosClient : IKerberosClient
    {
        private readonly KerberosClientContext _context;

        public TestKerberosClient(KerberosClientContext context)
        {
            _context = context;
        }

        public Task<KerberosClientContext> CreateSpnegoTokenAsync(string servicePrincipal, GssContextFlags flags, bool useSubkey, bool wrapSpnego, CancellationToken cancellationToken)
        {
            Assert.Equal("cifs/files.example.com", servicePrincipal);
            Assert.Equal(GssContextFlags.Mutual | GssContextFlags.Integrity | GssContextFlags.Confidentiality, flags);
            Assert.False(useSubkey);
            Assert.False(wrapSpnego);
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(_context);
        }
    }
}
