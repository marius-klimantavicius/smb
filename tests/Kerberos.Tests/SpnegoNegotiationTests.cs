using System.Formats.Asn1;
using Smb.Kerberos;

internal static class SpnegoNegotiationTests
{
    internal static void Run(Func<string, byte[]> fixture)
    {
        byte[] bare = fixture("spnego-neg-token-init");
        byte[] framed = fixture("spnego-initial");
        var (initial, response) = Spnego.DecodeNegotiationToken(bare);
        if (initial is null || response is not null)
            throw new InvalidOperationException("Expected a bare SPNEGO initial token.");
        CheckInitial(initial, bare, includeGssHeader: false);

        SpnegoToken token = SpnegoToken.Decode(framed);
        if (token.Initial is null || token.Response is not null)
            throw new InvalidOperationException("Expected a GSS-framed SPNEGO initial token.");
        CheckInitial(token.Initial, framed, includeGssHeader: true);

        byte[] withFlags = Convert.FromHexString("A01E301CA00D300B06092A864886F712010202A10403020176A2050403010203");
        SpnegoInitialToken flagged = SpnegoInitialToken.Decode(withFlags);
        if (!flagged.Mechanisms.SequenceEqual([Spnego.KerberosOid]) || flagged.UnusedRequestFlagBits != 1 ||
            flagged.RequestFlags is not [0x76] || flagged.MechanismToken is not [1, 2, 3] ||
            !flagged.Encode(includeGssHeader: false).AsSpan().SequenceEqual(withFlags))
            throw new InvalidOperationException("SPNEGO initial token request flags or mechanism bytes changed.");

        foreach (byte[]? invalid in new byte[]?[] { null, [], [1] })
        {
            try { SpnegoToken.Decode(invalid); }
            catch (AsnContentException) { continue; }
            throw new InvalidOperationException("SPNEGO accepted an absent or truncated token.");
        }

        CheckApplicationToken(fixture("gss-ap-req"), "HTTP/host.test.gokrb5", "TEST.GOKRB5",
            EncryptionType.Aes256CtsHmacSha1);
    }

    private static void CheckInitial(SpnegoInitialToken initial, byte[] encoded, bool includeGssHeader)
    {
        string[] mechanisms = [Spnego.KerberosOid, "1.3.5.1.5.2", Spnego.MicrosoftKerberosOid, Spnego.IakerbOid];
        if (!initial.Mechanisms.SequenceEqual(mechanisms) || initial.MechanismToken is not { Length: > 0 } ||
            !initial.Encode(includeGssHeader).AsSpan().SequenceEqual(encoded))
            throw new InvalidOperationException("SPNEGO initial token differs from the upstream DER fixture.");
    }

    internal static ApplicationRequest CheckApplicationToken(byte[] encoded, string service, string realm, EncryptionType type)
    {
        var reader = new AsnReader(encoded, AsnEncodingRules.DER);
        AsnReader header = reader.ReadSequence(new Asn1Tag(TagClass.Application, 0, isConstructed: true));
        string oid = header.ReadObjectIdentifier();
        ReadOnlySpan<byte> tokenId = header.ReadEncodedValue().Span;
        var token = KerberosMechanismToken.Decode(encoded);
        if (oid != Spnego.KerberosOid || token.Oid != oid || tokenId is not [1, 0] ||
            token.Request is not { Version: 5 } request || token.Reply is not null || token.Error is not null ||
            request.Ticket.Realm != realm || request.Ticket.Service.ToString() != service || request.Authenticator.Type != type ||
            !token.Encode().AsSpan().SequenceEqual(encoded))
            throw new InvalidOperationException("Unexpected Kerberos application request or GSS framing.");
        return request;
    }
}
