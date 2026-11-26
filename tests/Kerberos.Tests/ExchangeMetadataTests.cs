using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Smb.Kerberos;

internal static class ExchangeMetadataTests
{
    private const string Realm = "TEST.GOKRB5";
    private const string Service = "HTTP/host.test.gokrb5";

    internal static async Task RunAsync(string endpoint, string reference)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        CancellationToken cancellation = deadline.Token;
        var configuration = KerberosConfiguration.Parse($$"""
            [libdefaults]
                default_realm = {{Realm}}
                dns_lookup_kdc = false
                forwardable = true
                noaddresses = true
                udp_preference_limit = 1
                default_tkt_enctypes = aes256-cts-hmac-sha1-96
                default_tgs_enctypes = aes256-cts-hmac-sha1-96
                ticket_lifetime = 1h
                renew_lifetime = 2h
            [realms]
                {{Realm}} = {
                    kdc = {{endpoint}}
                }
            """);
        var transport = new RecordingTransport(new KdcTransport(configuration));
        var options = new KerberosClientOptions { AutoRenewTickets = false, Transport = transport };
        JsonNode expected = JsonNode.Parse(File.ReadAllText(reference))!;

        await using var client = CreateClient(options);
        KdcRequest request = client.CreateAsRequest();
        request = request with { Body = request.Body with { Nonce = 42 } };
        KdcExchangeResult authentication = await client.AsExchangeAsync(request, cancellationToken: cancellation);
        byte[] asReply = transport.LastReply;
        KdcReplyMetadata asMetadata = RequireMetadata(authentication, 42);
        if ((DateTimeOffset.UtcNow - asMetadata.AuthTime).Duration() > TimeSpan.FromMinutes(1))
            throw new InvalidOperationException("AS authentication time is outside the live fixture window.");
        Compare("as", authentication, asMetadata, asMetadata.AuthTime, request.Body.Till, request.Body.RenewUntil!.Value);
        KerberosTicketTimes session = client.GetSessionTimes(Realm)
            ?? throw new InvalidOperationException("The AS exchange did not cache the issued TGT.");

        // Replaying this genuine AS reply with a different nonce must fail before publishing a result or a session.
        transport.Replay = asReply;
        await using (var fresh = CreateClient(options))
        {
            KdcRequest mismatch = request with { Body = request.Body with { Nonce = 45 } };
            await RejectAsync(() => fresh.AsExchangeAsync(mismatch, cancellationToken: cancellation),
                KerberosErrorCode.BadMatch, "nonce");
            KdcRequest changedTill = request with { Body = request.Body with { Till = request.Body.Till.AddMinutes(1) } };
            await RejectAsync(() => fresh.AsExchangeAsync(changedTill, cancellationToken: cancellation),
                KerberosErrorCode.BadIntegrity, "FAST checksum");
            if (fresh.GetSessionTimes(Realm) is not null)
                throw new InvalidOperationException("A rejected AS reply created a session.");
        }
        transport.Replay = null;

        authentication.Reply.Ticket.EncryptedPart.Cipher[0] ^= 1;
        var service = new PrincipalName(PrincipalNameType.Principal, Service);
        KdcRequest tgs = client.CreateTgsRequest(service, Realm);
        tgs = tgs with { Body = tgs.Body with { Nonce = 43 } };
        // A successful TGS exchange also proves the returned AS ticket edit did not corrupt the cached TGT.
        KdcExchangeResult grant = await client.TgsExchangeAsync(tgs, cancellationToken: cancellation);
        KdcReplyMetadata tgsMetadata = RequireMetadata(grant, 43);
        Compare("tgs", grant, tgsMetadata, asMetadata.AuthTime, asMetadata.EndTime, tgs.Body.RenewUntil!.Value);

        KdcReplyPart grantingPart = client.DecryptAsReply(authentication.Request, KdcReply.Decode(asReply));
        try
        {
            KdcReplyPart standalone = grant.Reply.DecryptTgsReplyPart(grantingPart.Key);
            try
            {
                grant.Reply.VerifyTgsReply(grant.Request, standalone, configuration, client.Principal);
                Compare("tgs", grant, new(standalone), asMetadata.AuthTime, asMetadata.EndTime, tgs.Body.RenewUntil!.Value);
            }
            finally { CryptographicOperations.ZeroMemory(standalone.Key.Value); }
        }
        finally { CryptographicOperations.ZeroMemory(grantingPart.Key.Value); }

        byte[] ticket = grant.Reply.Ticket.Encode();
        grant.Reply.Ticket.EncryptedPart.Cipher[0] ^= 1;
        byte[] flags = tgsMetadata.Flags.ToByteArray();
        flags[0] ^= 1;

        if (client.GetSessionTimes(Realm) != session || !client.TryGetCachedTicket(Service, out KerberosServiceTicket? cached))
            throw new InvalidOperationException("The exchanges did not preserve the expected ticket cache entries.");
        try
        {
            if (!ticket.AsSpan().SequenceEqual(cached!.Ticket.Encode()) ||
                !tgsMetadata.Flags.ToByteArray().AsSpan().SequenceEqual(cached.Flags.ToByteArray()) ||
                tgsMetadata.AuthTime != cached.AuthTime || tgsMetadata.EndTime != cached.EndTime ||
                tgsMetadata.StartTime != (cached.HasStartTime ? cached.StartTime : null) || tgsMetadata.RenewUntil != cached.RenewUntil)
                throw new InvalidOperationException("Caller edits changed the cached service ticket.");
        }
        finally { CryptographicOperations.ZeroMemory(cached!.SessionKey.Value); }

        client.RemoveCachedTicket(Service);
        transport.Replay = transport.LastReply;
        KdcRequest differentTgs = tgs with { Body = tgs.Body with { Nonce = 46 } };
        await RejectAsync(() => client.TgsExchangeAsync(differentTgs, cancellationToken: cancellation),
            KerberosErrorCode.BadMatch, "nonce");
        if (client.GetServiceCacheMetadata().ToJson() != "null" || client.GetSessionTimes(Realm) != session)
            throw new InvalidOperationException("A rejected TGS reply changed the ticket cache.");
        transport.Replay = null;

        await using var addressClient = CreateClient(options with { DisablePaFxFast = true });
        var address = new HostAddress(2, [192, 0, 2, 10]);
        var ipv6 = HostAddress.FromIpAddress(IPAddress.Parse("2001:db8::10"));
        KdcRequest addressed = addressClient.CreateAsRequest();
        addressed = addressed with { Body = addressed.Body with { Nonce = 44, Addresses = [address, ipv6, address] } };
        KdcExchangeResult addressExchange = await addressClient.AsExchangeAsync(addressed, cancellationToken: cancellation);
        KdcReplyMetadata addressMetadata = RequireMetadata(addressExchange, 44);
        Compare("addressed", addressExchange, addressMetadata, addressMetadata.AuthTime,
            addressed.Body.Till, addressed.Body.RenewUntil!.Value);
        addressMetadata.Addresses[0].Address[0] ^= 1;
        if (address.Address[0] != 192 || addressExchange.Request.Body.Addresses[0].Address[0] != 192 ||
            addressMetadata.Addresses[2].Address[0] != 192)
            throw new InvalidOperationException("Editing a reply address changed the request or another reply address.");

        Console.WriteLine("Kerberos AS and TGS metadata matched the pinned Go client on issued MIT replies. Reply rejection and ownership checks passed.");

        KerberosClient CreateClient(KerberosClientOptions settings)
            => KerberosClient.WithPassword("testuser1", Realm, "passwordvalue", configuration, settings);

        void Compare(string scenario, KdcExchangeResult exchange, KdcReplyMetadata part,
            DateTimeOffset auth, DateTimeOffset end, DateTimeOffset renew)
        {
            JsonNode actual = JsonSerializer.SerializeToNode(new
            {
                nonceOffset = (long)part.Nonce - exchange.Request.Body.Nonce,
                serviceRealm = part.ServiceRealm,
                serviceType = (int)part.Service.Type,
                serviceComponents = part.Service.Components,
                flagLength = part.Flags.BitLength,
                flags = Convert.ToHexStringLower(part.Flags.ToByteArray()),
                lastRequests = part.LastRequests.Select(item => new { type = item.Type, time = item.Time.ToUnixTimeSeconds() }),
                keyExpiration = part.KeyExpiration?.ToUnixTimeSeconds(),
                authOffset = Offset(part.AuthTime, auth),
                startOffset = Offset(part.StartTime, auth),
                endOffset = Offset(part.EndTime, end),
                renewOffset = Offset(part.RenewUntil, renew),
                addresses = part.Addresses.Select(address => new { type = address.Type, bytes = Convert.ToHexStringLower(address.Address) }),
                hasPreauthentication = part.HasPreauthentication,
                preauthenticationTypes = part.Preauthentication.Select(item => item.Type)
            })!;
            if (!JsonNode.DeepEquals(expected[scenario], actual))
                throw new InvalidOperationException($"The {scenario} metadata differed from pinned Go. Expected {expected[scenario]} but observed {actual}.");
        }
    }

    private static long? Offset(DateTimeOffset? value, DateTimeOffset baseline)
        => value?.ToUnixTimeSeconds() - baseline.ToUnixTimeSeconds();

    private static KdcReplyMetadata RequireMetadata(KdcExchangeResult result, uint nonce)
    {
        if (result.ReplyMetadata is not { } metadata || metadata.Nonce != nonce ||
            !metadata.Service.Matches(result.Reply.Ticket.Service) || metadata.ServiceRealm != result.Reply.Ticket.Realm ||
            metadata.ApplicationTag is not (25 or 26))
            throw new InvalidOperationException("The exchange did not return the issued reply metadata.");
        return metadata;
    }

    private static async Task RejectAsync(Func<Task<KdcExchangeResult>> exchange, KerberosErrorCode code, string field)
    {
        try { await exchange(); }
        catch (KerberosException error) when (error.Code == code &&
            error.Message.Contains(field, StringComparison.Ordinal)) { return; }
        throw new InvalidOperationException($"An invalid {field} produced an exchange result.");
    }

    private sealed class RecordingTransport(IKdcTransport inner) : IKdcTransport
    {
        internal byte[] LastReply { get; private set; } = [];
        internal byte[]? Replay { get; set; }

        public async ValueTask<byte[]> ExchangeAsync(string realm, ReadOnlyMemory<byte> request, CancellationToken cancellationToken)
            => Replay ?? (LastReply = await inner.ExchangeAsync(realm, request, cancellationToken));
    }
}
