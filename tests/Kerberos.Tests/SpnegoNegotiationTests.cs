using System.Formats.Asn1;
using Smb.Kerberos;

public static class SpnegoNegotiationTests
{
    [Fact]
    public static void MatchesSpnegoNegotiationFixtures()
    {
        var bare = KerberosTestFixtures.Hex("spnego-neg-token-init");
        var framed = KerberosTestFixtures.Hex("spnego-initial");
        var (initial, response) = Spnego.DecodeNegotiationToken(bare);
        if (initial is null || response is not null)
            throw new InvalidOperationException("Expected a bare SPNEGO initial token.");

        CheckInitial(initial, bare, includeGssHeader: false);

        var token = SpnegoToken.Decode(framed);
        if (token.Initial is null || token.Response is not null)
            throw new InvalidOperationException("Expected a GSS-framed SPNEGO initial token.");

        CheckInitial(token.Initial, framed, includeGssHeader: true);

        var withFlags = Convert.FromHexString("A01E301CA00D300B06092A864886F712010202A10403020176A2050403010203");
        var flagged = SpnegoInitialToken.Decode(withFlags);
        if (!flagged.Mechanisms.SequenceEqual([Spnego.KerberosOid]) || flagged.UnusedRequestFlagBits != 1 || flagged.RequestFlags is not [0x76] || flagged.MechanismToken is not [1, 2, 3] ||
            !flagged.Encode(includeGssHeader: false).AsSpan().SequenceEqual(withFlags))
        {
            throw new InvalidOperationException("SPNEGO initial token request flags or mechanism bytes changed.");
        }

        foreach (var invalid in new byte[]?[] { null, [], [1] })
        {
            try
            {
                SpnegoToken.Decode(invalid);
            }
            catch (AsnContentException)
            {
                continue;
            }

            throw new InvalidOperationException("SPNEGO accepted an absent or truncated token.");
        }

        CheckApplicationToken(KerberosTestFixtures.Hex("gss-ap-req"), "HTTP/host.test.gokrb5", "TEST.GOKRB5", EncryptionType.Aes256CtsHmacSha1);
        CheckInterfaceDecoding();
    }

    internal static ApplicationRequest CheckApplicationToken(byte[] encoded, string service, string realm, EncryptionType type)
    {
        var reader = new AsnReader(encoded, AsnEncodingRules.DER);
        var header = reader.ReadSequence(new Asn1Tag(TagClass.Application, 0, isConstructed: true));
        var oid = header.ReadObjectIdentifier();
        var tokenId = header.ReadEncodedValue().Span;
        var token = KerberosMechanismToken.Decode(encoded);
        if (oid != Spnego.KerberosOid || token.Oid != oid || tokenId is not [1, 0] || token.Request is not { Version: 5 } request || token.Reply is not null || token.Error is not null ||
            request.Ticket.Realm != realm || request.Ticket.Service.ToString() != service || request.Authenticator.Type != type ||
            !token.Encode().AsSpan().SequenceEqual(encoded))
        {
            throw new InvalidOperationException("Unexpected Kerberos application request or GSS framing.");
        }

        return request;
    }

    private static void CheckInterfaceDecoding()
    {
        var initial = new SpnegoInitialToken([Spnego.KerberosOid], null);
        var response = new SpnegoResponseToken(SpnegoState.AcceptIncomplete, Spnego.KerberosOid);
        IGssContextToken negotiation = new SpnegoToken(response);
        if (negotiation.Decode(KerberosTestFixtures.Hex("spnego-initial")) is not SpnegoToken { Initial: not null, Response: null } || negotiation is not SpnegoToken { Response: not null, Initial: null })
            throw new InvalidOperationException("SPNEGO interface decoding did not return a new initial token.");

        var responseWire = response.Encode();
        var bareInitial = KerberosTestFixtures.Hex("spnego-neg-token-init");
        var framedInitial = KerberosTestFixtures.Hex("spnego-initial");
        CheckDecode<SpnegoToken>(negotiation, responseWire, responseWire);
        CheckDecode<SpnegoInitialToken>(initial, framedInitial, framedInitial);
        if (((IGssContextToken)initial).Decode(bareInitial) is not SpnegoInitialToken decodedInitial || !decodedInitial.Encode(includeGssHeader: false).AsSpan().SequenceEqual(bareInitial))
            throw new InvalidOperationException("SPNEGO interface decoding changed the bare initial token.");

        CheckDecode<SpnegoResponseToken>(response, responseWire, responseWire);

        var kerberos = new KerberosMechanismToken(ApplicationRequest.Decode(KerberosTestFixtures.Hex("ap-req")));
        var reply = new KerberosMechanismToken(ApplicationReply.Decode(KerberosTestFixtures.Hex("ap-rep")));
        var error = new KerberosMechanismToken(KerberosErrorMessage.Decode(KerberosTestFixtures.Hex("krb-error")));
        CheckDecode<KerberosMechanismToken>(kerberos, KerberosTestFixtures.Hex("gss-ap-req"), KerberosTestFixtures.Hex("gss-ap-req"));
        if (CheckDecode<KerberosMechanismToken>(kerberos, reply.Encode(), reply.Encode()).Verify().Status != GssStatus.Failure ||
            CheckDecode<KerberosMechanismToken>(kerberos, error.Encode(), error.Encode()).Verify() is not { Status: GssStatus.Unavailable, ProtocolError: not null })
        {
            throw new InvalidOperationException("Unexpected status for a decoded Kerberos AP-REP or KRB-ERROR.");
        }

        CheckDecodeFailure(initial, responseWire);
        CheckDecodeFailure(response, KerberosTestFixtures.Hex("spnego-initial"));
        CheckDecodeFailure(negotiation, KerberosTestFixtures.Hex("gss-ap-req"));
        CheckDecodeFailure(kerberos, KerberosTestFixtures.Hex("spnego-initial"));
        CheckDecodeFailure(kerberos, new byte[] { 0x60, 0x01 });
    }

    private static T CheckDecode<T>(IGssContextToken decoder, byte[] wire, byte[] expected)
        where T : IGssContextToken
    {
        if (decoder.Decode(wire) is T token && !ReferenceEquals(decoder, token) && token.Encode().AsSpan().SequenceEqual(expected))
            return token;

        throw new InvalidOperationException($"Unexpected interface decode result for {typeof(T).Name}.");
    }

    private static void CheckDecodeFailure(IGssContextToken decoder, byte[] wire)
    {
        try
        {
            decoder.Decode(wire);
        }
        catch (AsnContentException)
        {
            return;
        }

        throw new InvalidOperationException($"{decoder.GetType().Name} accepted invalid context data through the interface.");
    }

    private static void CheckInitial(SpnegoInitialToken initial, byte[] encoded, bool includeGssHeader)
    {
        string[] mechanisms = [Spnego.KerberosOid, "1.3.5.1.5.2", Spnego.MicrosoftKerberosOid, Spnego.IakerbOid];
        if (!initial.Mechanisms.SequenceEqual(mechanisms) || initial.MechanismToken is not { Length: > 0 } || !initial.Encode(includeGssHeader).AsSpan().SequenceEqual(encoded))
            throw new InvalidOperationException("SPNEGO initial token differs from the upstream DER fixture.");
    }
}
