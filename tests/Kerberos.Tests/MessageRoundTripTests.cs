using Smb.Kerberos;
using static KerberosTestFixtures;

public static class MessageRoundTripTests
{
    [Fact]
    public static void AuthenticatorPreservesDer()
    {
        var bytes = Hex("authenticator");
        var authenticator = KerberosAuthenticator.Decode(bytes);
        Assert.Equal("hftsai/extra", authenticator.Client.ToString());
        Assert.Equal("ATHENA.MIT.EDU", authenticator.Realm);
        Bytes(bytes, authenticator.Encode());
    }

    [Fact]
    public static void TicketPreservesDer()
    {
        var bytes = Hex("ticket");
        var ticketFixture = Ticket.Decode(bytes);
        Bytes(bytes, ticketFixture.Encode());
    }

    [Fact]
    public static void ApplicationRequestPreservesDer()
    {
        var bytes = Hex("ap-req");
        Bytes(bytes, ApplicationRequest.Decode(bytes).Encode());
    }

    [Fact]
    public static void ApplicationReplyPreservesDer()
    {
        var bytes = Hex("ap-rep");
        Bytes(bytes, ApplicationReply.Decode(bytes).Encode());
    }

    [Fact]
    public static void ApplicationReplyPartPreservesDer()
    {
        var bytes = Hex("ap-reply-part");
        Bytes(bytes, ApplicationReplyPart.Decode(bytes).Encode());
    }

    [Fact]
    public static void ErrorPreservesDer()
    {
        var bytes = Hex("krb-error");
        Bytes(bytes, KerberosErrorMessage.Decode(bytes).Encode());
    }

    [Fact]
    public static void SafeMessagePreservesDer()
    {
        var bytes = Hex("krb-safe");
        Bytes(bytes, KerberosSafeMessage.Decode(bytes).Encode());
    }

    [Fact]
    public static void PrivateMessagePreservesDer()
    {
        var bytes = Hex("krb-priv");
        Bytes(bytes, KerberosPrivateMessage.Decode(bytes).Encode());
    }

    [Fact]
    public static void PrivateMessageBodyPreservesDer()
    {
        var bytes = Hex("krb-priv-part");
        Bytes(bytes, ProtectedMessageBody.DecodePrivate(bytes).EncodePrivate());
    }

    [Fact]
    public static void TypedDataPreservesDer()
    {
        var bytes = Hex("typed-data");
        Bytes(bytes, KerberosTypedData.EncodeSequence(KerberosTypedData.DecodeSequence(bytes)));
    }

    [Theory]
    [InlineData("as-request")]
    [InlineData("tgs-request")]
    public static void KdcRequestPreservesDer(string fixture)
    {
        var bytes = Hex(fixture);
        Bytes(bytes, KdcRequest.Decode(bytes).Encode());
    }

    [Theory]
    [InlineData("as-reply")]
    [InlineData("tgs-reply")]
    public static void KdcReplyPreservesDer(string fixture)
    {
        var bytes = Hex(fixture);
        Bytes(bytes, KdcReply.Decode(bytes).Encode());
    }

    [Theory]
    [InlineData("enc-data-signed-kvno")]
    [InlineData("enc-data-large-kvno")]
    public static void EncryptedDataPreservesKeyVersion(string fixture)
    {
        var bytes = Hex(fixture);
        Bytes(bytes, EncryptedData.Decode(bytes).Encode());
    }

    [Fact]
    public static void EncodesPinnedPasswordChangeData()
    {
        Bytes(Hex("kpasswd-change-data"), new PasswordChangeData("newpassword"u8.ToArray(),
            new PrincipalName(PrincipalNameType.Principal, "testuser1"), "TEST.GOKRB5").Encode());
    }

    [Fact]
    public static void EncodesLongApplicationLengths()
    {
        var largeApplicationValue = KerberosAsn.AddApplicationTag(new byte[130], 31);
        Assert.Equal((130, 2), KerberosAsn.ReadLength(largeApplicationValue));
        Assert.Equal(2, KerberosAsn.GetLengthHeaderSize(KerberosAsn.AddApplicationTag(new byte[130], 1)));
    }
}
