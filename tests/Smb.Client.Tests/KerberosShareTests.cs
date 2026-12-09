using Smb.Client;
using Smb.Kerberos;

public sealed class KerberosShareTests
{
    [Fact]
    [Trait("Category", "Integration")]
    public static async Task ReadUncFileWithKeytab()
    {
        var path = Environment.GetEnvironmentVariable("SMB_CLIENT_KEYTAB_UNC");
        Assert.SkipWhen(path is null, "Requires a non-empty file on the Kerberos SMB share.");

        var realm = Required("KERBEROS_TEST_REALM");
        var config = new KerberosConfiguration
        {
            Defaults = new KerberosLibraryDefaults { DefaultRealm = realm, UdpPreferenceLimit = 1, NoAddresses = true },
            Realms = [new KerberosRealmConfiguration(realm) { Kdcs = [Required("KERBEROS_TEST_KDC")] }],
        };
        await using var kerberos = KerberosClient.WithKeytab(Required("KERBEROS_TEST_USERNAME"), realm, Keytab.Load(Required("KERBEROS_TEST_CLIENT_KEYTAB")), config);
        var dialer = new Dialer { KerberosClient = kerberos, Negotiator = new Negotiator { RequireMessageSigning = true } };
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        int port = int.Parse(Environment.GetEnvironmentVariable("SMB_CLIENT_PORT") ?? "445");

        await using var file = await dialer.OpenUncAsync(path, port, timeout.Token);
        Assert.Equal(1, await file.ReadAsync(new byte[1], timeout.Token));

        static string Required(string name) => Environment.GetEnvironmentVariable(name) ?? throw new InvalidOperationException($"Missing {name}.");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public static void SessionKeyRequiresMatchingMutualReply(bool useAcceptorSubkey)
    {
        var context = CreateContext();
        var part = new ApplicationReplyPart(context.Authenticator.Time, context.Authenticator.Microseconds)
        {
            Subkey = useAcceptorSubkey ? KerberosCryptography.GenerateKey(EncryptionType.Aes256CtsHmacSha1) : null,
        };
        var response = CreateReply(context, part);
        var (key, continuation) = ClientConnection.VerifyKerberosReply(context, response.Encode(), continuing: false);
        Assert.Equal((part.Subkey ?? context.SessionKey).Value[..16], key);
        Assert.Null(continuation);

        var wrongTime = CreateReply(context, part with { ClientMicroseconds = part.ClientMicroseconds + 1 });
        Assert.Throws<SmbInvalidResponseException>(() => ClientConnection.VerifyKerberosReply(context, wrongTime.Encode(), false));

        var wrongKey = CreateContext();
        Assert.Throws<SmbInvalidResponseException>(() => ClientConnection.VerifyKerberosReply(wrongKey, response.Encode(), false));
        Assert.Throws<SmbInvalidResponseException>(() => ClientConnection.VerifyKerberosReply(context, (response with { ResponseToken = null }).Encode(), false));
    }

    [Fact]
    public static void MechanismListContinuationVerifiesBothDirections()
    {
        var context = CreateContext();
        var subkey = KerberosCryptography.GenerateKey(EncryptionType.Aes256CtsHmacSha1);
        var part = new ApplicationReplyPart(context.Authenticator.Time, context.Authenticator.Microseconds) { Subkey = subkey, SequenceNumber = 17 };
        var mechanismList = Convert.FromHexString("300B06092A864886F712010202");
        var mic = GssMicToken.Create(mechanismList, subkey, KerberosIana.KeyUsage.GSSAPI_ACCEPTOR_SIGN, GssTokenFlags.AcceptorSubkey | GssTokenFlags.SentByAcceptor, sequenceNumber: 17);
        var response = CreateReply(context, part) with { State = SpnegoState.RequestMic, MechanismListMic = mic.Encode() };

        var (key, continuation) = ClientConnection.VerifyKerberosReply(context, response.Encode(), continuing: true);
        Assert.Equal(subkey.Value[..16], key);

        var reply = SpnegoResponseToken.Decode(continuation!);
        var clientMic = GssMicToken.Decode(reply.MechanismListMic, expectFromAcceptor: false);
        Assert.Equal((ulong)context.Authenticator.SequenceNumber, clientMic.SequenceNumber);
        Assert.True(clientMic.Verify(mechanismList, subkey, KerberosIana.KeyUsage.GSSAPI_INITIATOR_SIGN));

        response.MechanismListMic[^1] ^= 1;
        Assert.Throws<SmbInvalidResponseException>(() => ClientConnection.VerifyKerberosReply(context, response.Encode(), true));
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
}
