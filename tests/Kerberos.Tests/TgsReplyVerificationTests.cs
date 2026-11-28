using System.Formats.Asn1;
using Smb.Kerberos;
using static Smb.Kerberos.KerberosErrorCode;
using static Smb.Kerberos.KerberosIana.KeyUsage;

public static class TgsReplyVerificationTests
{
    [Fact]
    public static void MatchesPinnedReplyVerificationDecisions()
    {
        const string realm = "FIXTURE.TEST";
        const string otherRealm = "OTHER.TEST";
        const EncryptionType encryptionType = EncryptionType.Aes128CtsHmacSha1;
        var now = new DateTimeOffset(2025, 1, 2, 3, 4, 5, TimeSpan.Zero);
        var clock = new FixedClock(now);
        var configuration = new KerberosConfiguration { Defaults = new KerberosLibraryDefaults { ClockSkew = TimeSpan.FromMinutes(5) } };
        var client = new PrincipalName(PrincipalNameType.Principal, "fixture");
        var otherClient = new PrincipalName(PrincipalNameType.Principal, "Fixture");
        var service = new PrincipalName(PrincipalNameType.ServiceInstance, "HTTP/host.fixture.test");
        var alias = new PrincipalName(PrincipalNameType.ServiceInstance, "HTTP/canonical.fixture.test");
        var addressA = new HostAddress(2, [192, 0, 2, 1]);
        var addressB = new HostAddress(2, [192, 0, 2, 2]);
        var body = new KdcRequestBody(realm, now.AddHours(1), 42, [encryptionType])
        {
            Client = client, Service = service, Addresses = [addressA, addressB],
        };
        var request = new KdcRequest(KdcRequestType.TicketGranting, body);
        var encrypted = new EncryptedData(encryptionType, 0, []);
        var ticket = new Ticket(5, realm, service, encrypted);
        var reply = new KdcReply(KdcRequestType.TicketGranting, realm, client, ticket, encrypted);
        var part = new KdcReplyPart(new EncryptionKey(encryptionType, []), 42, default, now, body.Till, realm, service)
        {
            StartTime = now, Addresses = [addressA, addressB],
        };
        var goResults = File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "tgs-reply-verify.txt"))
            .Select(line => line.Split('\t', 3)).ToDictionary(fields => fields[0]);

        Check("valid");
        CheckDecryption();
        Check("client-name", BadMatch, response: reply with { Client = otherClient });
        Check("client-name-type", response: reply with { Client = client with { Type = PrincipalNameType.ServiceInstance } });
        Check("ticket-realm", BadMatch, response: reply with { Ticket = ticket with { Realm = otherRealm } });
        Check("service-realm", BadMatch, decryptedPart: part with { ServiceRealm = otherRealm });
        Check("nonce", BadMatch, decryptedPart: part with { Nonce = 43 });
        Check("service-alias", response: reply with { Ticket = ticket with { Service = alias } },
            decryptedPart: part with { Service = alias });
        Check("addresses-reordered", decryptedPart: part with { Addresses = [addressB, addressA] });
        Check("address-count", BadAddress, decryptedPart: part with { Addresses = [addressA] });
        Check("address-value", BadAddress, decryptedPart: part with { Addresses = [addressA, new HostAddress(2, [192, 0, 2, 3])] });
        Check("reply-addresses-omitted", decryptedPart: part with { Addresses = [] });
        Check("unsolicited-addresses", BadAddress, sent: request with { Body = body with { Addresses = [] } });

        var past = now.AddMinutes(-10);
        var future = now.AddMinutes(10);
        Check("timestamps-past", ClockSkew, decryptedPart: part with { AuthTime = past, StartTime = past });
        Check("timestamps-future", ClockSkew, decryptedPart: part with { AuthTime = future, StartTime = future });
        Check("fresh-start", decryptedPart: part with { AuthTime = past });
        Check("fresh-auth", decryptedPart: part with { StartTime = past });
        Check("start-omitted", decryptedPart: part with { StartTime = null });
        Check("stale-auth-start-omitted", ClockSkew, decryptedPart: part with { AuthTime = past, StartTime = null });

        var withoutClient = request with { Body = body with { Client = null } };
        CheckGo("request-client-omitted", false);
        reply.VerifyTgsReply(withoutClient, part, configuration, client, clock);
        ExpectError("wrong authenticated client", BadMatch,
            () => reply.VerifyTgsReply(withoutClient, part, configuration, otherClient, clock));
        try
        {
            reply.VerifyTgsReply(withoutClient, part, configuration, clock: clock);
            throw new InvalidOperationException("Verification must require a client principal when the request omits it.");
        }
        catch (ArgumentException error) when (error.ParamName == "client")
        {
        }
        ExpectError("wrong reply type", MessageType, () => (reply with { RequestType = KdcRequestType.Authentication })
            .VerifyTgsReply(request, part, configuration, clock: clock));
        ExpectError("wrong request type", MessageType, () => reply.VerifyTgsReply(
            request with { Type = KdcRequestType.Authentication }, part, configuration, clock: clock));

        var narrowSkew = configuration with { Defaults = new KerberosLibraryDefaults { ClockSkew = TimeSpan.FromSeconds(30) } };
        var atBoundary = part with { AuthTime = past, StartTime = now.AddSeconds(30) };
        reply.VerifyTgsReply(request, atBoundary, narrowSkew, clock: clock);
        ExpectError("configured skew", ClockSkew, () => reply.VerifyTgsReply(request,
            atBoundary with { StartTime = now.AddSeconds(31) }, narrowSkew, clock: clock));

        if (goResults.Count != 0)
            throw new InvalidOperationException("A pinned Go TGS verification case was not tested.");

        void CheckDecryption()
        {
            var sessionKey = new EncryptionKey(encryptionType, new byte[16]);
            var expected = part with
            {
                Key = new EncryptionKey(encryptionType, Enumerable.Repeat((byte)0x42, 16).ToArray()),
                Preauthentication = [new PreauthenticationData(165, [0x33])],
            };

            foreach (var tag in new[] { KerberosIana.ApplicationTag.EncASRepPart, KerberosIana.ApplicationTag.EncTGSRepPart })
            {
                var der = (expected with { ApplicationTag = tag }).Encode();
                var response = EncryptReply(der, TGS_REP_ENCPART_SESSION_KEY);
                var replyDer = response.Encode();
                var first = response.DecryptTgsReplyPart(sessionKey);
                var second = response.DecryptTgsReplyPart(sessionKey);
                response.VerifyTgsReply(request, first, configuration, clock: clock);
                first.Key.Value[0] ^= 1;
                first.Addresses[0].Address[0] ^= 1;
                first.Preauthentication[0].Value[0] ^= 1;
                if (first.ApplicationTag != tag || second.ApplicationTag != tag ||
                    !der.AsSpan().SequenceEqual((second with { ApplicationTag = tag }).Encode()) ||
                    !replyDer.AsSpan().SequenceEqual(response.Encode()) || sessionKey.Value.Any(value => value != 0))
                    throw new InvalidOperationException("TGS reply decryption changed an input or shared result bytes.");
            }

            var validDer = expected.Encode();
            var valid = EncryptReply(validDer, TGS_REP_ENCPART_SESSION_KEY);
            ExpectError("decrypt AS reply", MessageType, () =>
                (valid with { RequestType = KdcRequestType.Authentication }).DecryptTgsReplyPart(sessionKey));
            ExpectError("decrypt with mismatched enctype", BadIntegrity, () =>
                (valid with { EncryptedPart = valid.EncryptedPart with { Type = EncryptionType.Aes256CtsHmacSha1 } })
                    .DecryptTgsReplyPart(sessionKey));
            ExpectError("decrypt with wrong key", BadIntegrity, () => valid.DecryptTgsReplyPart(expected.Key));
            ExpectError("decrypt with short key", BadIntegrity, () => valid.DecryptTgsReplyPart(sessionKey with { Value = [0] }));
            ExpectError("decrypt with authenticator subkey usage", BadIntegrity, () =>
                EncryptReply(validDer, TGS_REP_ENCPART_AUTHENTICATOR_SUB_KEY).DecryptTgsReplyPart(sessionKey));
            valid.EncryptedPart.Cipher[^1] ^= 1;
            ExpectError("decrypt with modified ciphertext", BadIntegrity, () => valid.DecryptTgsReplyPart(sessionKey));
            try
            {
                _ = EncryptReply([0x7A, 0], TGS_REP_ENCPART_SESSION_KEY).DecryptTgsReplyPart(sessionKey);
                throw new InvalidOperationException("Expected malformed authenticated ASN.1 to fail decoding.");
            }
            catch (AsnContentException)
            {
            }
            try
            {
                _ = valid.DecryptTgsReplyPart(null!);
                throw new InvalidOperationException("Expected a null session key to be rejected.");
            }
            catch (ArgumentNullException error) when (error.ParamName == "sessionKey")
            {
            }

            KdcReply EncryptReply(byte[] der, uint usage)
                => reply with { EncryptedPart = KerberosCryptography.Encrypt(der, sessionKey, usage) };
        }

        void Check(string name, KerberosErrorCode? expected = null, KdcRequest? sent = null, KdcReply? response = null,
            KdcReplyPart? decryptedPart = null)
        {
            CheckGo(name, expected is null);
            ExpectError(name, expected, () => (response ?? reply).VerifyTgsReply(
                sent ?? request, decryptedPart ?? part, configuration, clock: clock));
        }

        void CheckGo(string name, bool expected)
        {
            if (!goResults.Remove(name, out var result) || bool.Parse(result[1]) != expected ||
                (expected ? result[2] != "<nil>" : !result[2].StartsWith("[Root cause: KRBMessage_Handling_Error] ", StringComparison.Ordinal)))
                throw new InvalidOperationException($"Unexpected pinned Go TGS verification result for {name}.");
        }
    }

    private static void ExpectError(string name, KerberosErrorCode? expected, Action verify)
    {
        try { verify(); }
        catch (KerberosException error) when (error.Code == expected) { return; }
        if (expected is not null)
            throw new InvalidOperationException($"Expected {expected} for TGS case {name}.");
    }

    private sealed class FixedClock : TimeProvider
    {
        private readonly DateTimeOffset _now;

        public FixedClock(DateTimeOffset now)
        {
            _now = now;
        }

        public override DateTimeOffset GetUtcNow() => _now;
    }
}
