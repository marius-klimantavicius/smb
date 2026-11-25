using Smb.Kerberos;
using static Smb.Kerberos.KerberosErrorCode;

internal static class TgsReplyVerificationTests
{
    internal static void Run()
    {
        const string realm = "FIXTURE.TEST";
        const string otherRealm = "OTHER.TEST";
        const EncryptionType encryptionType = EncryptionType.Aes128CtsHmacSha1;
        DateTimeOffset now = new(2025, 1, 2, 3, 4, 5, TimeSpan.Zero);
        var clock = new FixedClock(now);
        var configuration = new KerberosConfiguration { Defaults = new() { ClockSkew = TimeSpan.FromMinutes(5) } };
        var client = new PrincipalName(PrincipalNameType.Principal, "fixture");
        var otherClient = new PrincipalName(PrincipalNameType.Principal, "Fixture");
        var service = new PrincipalName(PrincipalNameType.ServiceInstance, "HTTP/host.fixture.test");
        var alias = new PrincipalName(PrincipalNameType.ServiceInstance, "HTTP/canonical.fixture.test");
        var addressA = new HostAddress(2, [192, 0, 2, 1]);
        var addressB = new HostAddress(2, [192, 0, 2, 2]);
        var body = new KdcRequestBody(realm, now.AddHours(1), 42, [encryptionType])
        {
            Client = client, Service = service, Addresses = [addressA, addressB]
        };
        var request = new KdcRequest(KdcRequestType.TicketGranting, body);
        var encrypted = new EncryptedData(encryptionType, 0, []);
        var ticket = new Ticket(5, realm, service, encrypted);
        var reply = new KdcReply(KdcRequestType.TicketGranting, realm, client, ticket, encrypted);
        var part = new KdcReplyPart(new(encryptionType, []), 42, default, now, body.Till, realm, service)
        {
            StartTime = now, Addresses = [addressA, addressB]
        };
        var goResults = File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Reference", "tgs-reply-verify.txt"))
            .Select(line => line.Split('\t', 3)).ToDictionary(fields => fields[0]);

        Check("valid");
        Check("client-name", BadMatch, response: reply with { Client = otherClient });
        Check("client-name-type", response: reply with { Client = client with { Type = PrincipalNameType.ServiceInstance } });
        Check("ticket-realm", BadMatch, response: reply with { Ticket = ticket with { Realm = otherRealm } });
        Check("service-realm", BadMatch, decryptedPart: part with { ServiceRealm = otherRealm });
        Check("nonce", BadMatch, decryptedPart: part with { Nonce = 43 });
        Check("service-alias", response: reply with { Ticket = ticket with { Service = alias } },
            decryptedPart: part with { Service = alias });
        Check("addresses-reordered", decryptedPart: part with { Addresses = [addressB, addressA] });
        Check("address-count", BadAddress, decryptedPart: part with { Addresses = [addressA] });
        Check("address-value", BadAddress, decryptedPart: part with { Addresses = [addressA, new(2, [192, 0, 2, 3])] });
        Check("reply-addresses-omitted", decryptedPart: part with { Addresses = [] });
        Check("unsolicited-addresses", BadAddress, sent: request with { Body = body with { Addresses = [] } });

        DateTimeOffset past = now.AddMinutes(-10);
        DateTimeOffset future = now.AddMinutes(10);
        Check("timestamps-past", ClockSkew, decryptedPart: part with { AuthTime = past, StartTime = past });
        Check("timestamps-future", ClockSkew, decryptedPart: part with { AuthTime = future, StartTime = future });
        Check("fresh-start", decryptedPart: part with { AuthTime = past });
        Check("fresh-auth", decryptedPart: part with { StartTime = past });
        Check("start-omitted", decryptedPart: part with { StartTime = null });
        Check("stale-auth-start-omitted", ClockSkew, decryptedPart: part with { AuthTime = past, StartTime = null });

        KdcRequest withoutClient = request with { Body = body with { Client = null } };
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

        KerberosConfiguration narrowSkew = configuration with { Defaults = new() { ClockSkew = TimeSpan.FromSeconds(30) } };
        var atBoundary = part with { AuthTime = past, StartTime = now.AddSeconds(30) };
        reply.VerifyTgsReply(request, atBoundary, narrowSkew, clock: clock);
        ExpectError("configured skew", ClockSkew, () => reply.VerifyTgsReply(request,
            atBoundary with { StartTime = now.AddSeconds(31) }, narrowSkew, clock: clock));

        if (goResults.Count != 0)
            throw new InvalidOperationException("A pinned Go TGS verification case was not tested.");

        void Check(string name, KerberosErrorCode? expected = null, KdcRequest? sent = null, KdcReply? response = null,
            KdcReplyPart? decryptedPart = null)
        {
            CheckGo(name, expected is null);
            ExpectError(name, expected, () => (response ?? reply).VerifyTgsReply(
                sent ?? request, decryptedPart ?? part, configuration, clock: clock));
        }

        void CheckGo(string name, bool expected)
        {
            if (!goResults.Remove(name, out string[]? result) || bool.Parse(result[1]) != expected ||
                (expected ? result[2] != "<nil>" : !result[2].StartsWith("[Root cause: KRBMessage_Handling_Error] ", StringComparison.Ordinal)))
                throw new InvalidOperationException($"Unexpected pinned Go TGS verification result for {name}.");
        }
    }

    private static void ExpectError(string name, KerberosErrorCode? expected, Action verify)
    {
        try { verify(); }
        catch (KerberosException error) when (error.Code == expected) { return; }
        if (expected is not null)
            throw new InvalidOperationException($"Expected {expected} from TGS verification for {name}.");
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
