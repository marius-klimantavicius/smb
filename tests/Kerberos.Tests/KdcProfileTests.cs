using System.Security.Cryptography;
using Smb.Kerberos;

internal static class KdcProfileTests
{
    internal static async Task RunAsync(string endpoint, string realm, string username, string password,
        string clientKeytabPath, string serviceKeytabPath, string service)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        Keytab clientKeytab = Keytab.Load(clientKeytabPath);
        Keytab serviceKeytab = Keytab.Load(serviceKeytabPath);
        var acceptor = new KerberosService(serviceKeytab);
        foreach (EncryptionType id in new[]
        {
            EncryptionType.Des3CbcSha1, EncryptionType.Aes128CtsHmacSha1, EncryptionType.Aes256CtsHmacSha1,
            EncryptionType.Aes128CtsHmacSha256, EncryptionType.Aes256CtsHmacSha384, EncryptionType.Rc4Hmac
        })
        {
            EncryptionProfile profile = KerberosCryptography.GetProfile(id);
            var configuration = new KerberosConfiguration
            {
                Defaults = new()
                {
                    DefaultRealm = realm, UdpPreferenceLimit = 1, NoAddresses = true,
                    DefaultInitialTicketEncryptionTypes = [profile.Name], DefaultServiceTicketEncryptionTypes = [profile.Name]
                },
                Realms = [new(realm) { Kdcs = [endpoint] }]
            };

            foreach (bool usingKeytab in new[] { false, true })
            {
                await using var client = usingKeytab
                    ? KerberosClient.WithKeytab(username, realm, clientKeytab, configuration)
                    : KerberosClient.WithPassword(username, realm, password, configuration);
                await client.LoginAsync(deadline.Token);
                KerberosServiceTicket issued = await client.GetServiceTicketAsync(service, deadline.Token);
                if (issued.Ticket.Realm != realm || issued.SessionKey.Type != id)
                    throw new InvalidOperationException($"Login and service lookup did not negotiate {profile.Name}.");

                KdcRequest asRequest = client.CreateAsRequest();
                asRequest = asRequest with { Body = asRequest.Body with { Nonce = 42 } };
                KdcExchangeResult asExchange = await client.AsExchangeAsync(asRequest, cancellationToken: deadline.Token);
                if (asExchange.Request.Body.Nonce != 42 || asExchange.Reply.RequestType != KdcRequestType.Authentication)
                    throw new InvalidOperationException("The supplied AS request did not reach the KDC.");

                var offlineConfiguration = new KerberosConfiguration { Defaults = configuration.Defaults with { DnsLookupKdc = false } };
                var clock = new VerificationClock(DateTimeOffset.UtcNow);
                var offlineOptions = new KerberosClientOptions { AutoRenewTickets = false, TimeProvider = clock };
                using var verifier = usingKeytab
                    ? KerberosClient.WithKeytab(username, realm, clientKeytab, offlineConfiguration, offlineOptions)
                    : KerberosClient.WithPassword(username, realm, password, offlineConfiguration, offlineOptions);
                CheckOfflineAsReply(verifier, clock, asExchange, profile, checkMismatches: id == EncryptionType.Aes128CtsHmacSha1);
                asExchange.Reply.Ticket.EncryptedPart.Cipher[0] ^= 1;

                var (principal, _) = PrincipalName.Parse(service);
                KdcRequest tgsRequest = client.CreateTgsRequest(principal, realm);
                tgsRequest = tgsRequest with { Body = tgsRequest.Body with { Nonce = 43, Client = null } };
                var tgsExchange = await client.TgsExchangeAsync(tgsRequest, cancellationToken: deadline.Token);
                if (tgsExchange.Request.Body.Nonce != 43 || !tgsExchange.Reply.Ticket.Service.Matches(principal))
                    throw new InvalidOperationException("The supplied TGS request did not reach the KDC.");
                var generated = await client.GenerateAndExchangeTgsAsync(principal, realm, cancellationToken: deadline.Token);
                if (!generated.Reply.Ticket.Service.Matches(principal))
                    throw new InvalidOperationException("The generated TGS request returned a different service.");
                if (generated.ReplyMetadata?.Nonce != generated.Request.Body.Nonce)
                    throw new InvalidOperationException("The generated TGS exchange did not return the reply nonce.");

                IGssMechanism initiator = new SpnegoMechanism(client, service);
                await initiator.AcquireCredentialsAsync(deadline.Token);
                GssInitiatorContext context = await initiator.InitSecurityContextAsync(deadline.Token);
                var acceptMechanism = new SpnegoMechanism(acceptor);
                byte[] encoded = context.Token.Encode();
                GssContextResult result = acceptMechanism.AcceptSecurityContext(encoded);
                if (!result.IsAuthenticated || result.Context is not { } acceptance)
                    throw new InvalidOperationException($"SPNEGO verification failed. {result}");
                try
                {
                    if (context.SessionKey.Type != id || acceptance.Username != username || acceptance.Realm != realm ||
                        !CryptographicOperations.FixedTimeEquals(context.SessionKey.Value, acceptance.SessionKey))
                        throw new InvalidOperationException($"Unexpected {profile.Name} Kerberos exchange result.");
                    if (acceptMechanism.AcceptSecurityContext(encoded).Status != GssStatus.DefectiveToken)
                        throw new InvalidOperationException("The standalone mechanism accepted a replayed token.");
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(context.SessionKey.Value);
                    CryptographicOperations.ZeroMemory(acceptance.SessionKey);
                }
                Console.WriteLine($"{profile.Name} {(usingKeytab ? "keytab" : "password")} AS exchange, offline AS decryption and verification, TGS, and service validation passed.");
            }
        }

        var renewalConfiguration = new KerberosConfiguration
        {
            Defaults = new()
            {
                DefaultRealm = realm, UdpPreferenceLimit = 1, NoAddresses = true,
                TicketLifetime = TimeSpan.FromSeconds(6), RenewLifetime = TimeSpan.FromMinutes(1)
            },
            Realms = [new(realm) { Kdcs = [endpoint] }]
        };
        var renewalLog = new List<string>();
        await using var renewingClient = KerberosClient.WithPassword(username, realm, password, renewalConfiguration,
            new() { AutoRenewTickets = false, Logger = renewalLog.Add });
        if (await renewingClient.GetCachedTicketAsync(service, deadline.Token) is not null || renewingClient.GetSessionTimes(realm) is not null)
            throw new InvalidOperationException("A cache miss started ticket acquisition.");
        var cached = await renewingClient.GetServiceTicketAsync(service, deadline.Token);
        string qualifiedService = $"{service}@{realm}";
        try
        {
            await renewingClient.GetServiceTicketAsync(qualifiedService, deadline.Token);
            throw new InvalidOperationException($"The KDC accepted the literal service name {qualifiedService}.");
        }
        catch (KerberosException error) when (error.Code == KerberosErrorCode.ServicePrincipalUnknown)
        {
        }
        if (renewingClient.TryGetCachedTicket(qualifiedService, out _))
            throw new InvalidOperationException("The rejected service name appeared in the cache.");
        Console.WriteLine("Kerberos literal SPN lookup reproduced the pinned KDC rejection.");
        TimeSpan remaining = cached.EndTime - DateTimeOffset.UtcNow;
        if (cached.RenewUntil is null || cached.RenewUntil <= cached.EndTime)
            throw new InvalidOperationException("The test KDC did not issue a renewable service ticket.");
        if (remaining > TimeSpan.Zero)
            await Task.Delay(remaining + TimeSpan.FromMilliseconds(50), deadline.Token);
        if (renewingClient.TryGetCachedTicket(service, out _))
            throw new InvalidOperationException("The synchronous cache lookup accepted an expired ticket.");
        var renewed = await renewingClient.GetCachedTicketAsync(service, deadline.Token);
        if (renewed is not null || !renewalLog.Any(message => message.Contains("KRB_AP_ERR_BAD_INTEGRITY", StringComparison.Ordinal)))
            throw new InvalidOperationException($"Service ticket renewal did not match the pinned Go result. {string.Join(' ', renewalLog)}");
        Console.WriteLine("Kerberos cached service-ticket renewal reproduced the pinned KDC rejection.");
    }

    private static void CheckOfflineAsReply(KerberosClient verifier, VerificationClock clock, KdcExchangeResult exchange,
        EncryptionProfile profile, bool checkMismatches)
    {
        byte[] requestBytes = exchange.Request.Encode();
        byte[] replyBytes = exchange.Reply.Encode();
        KdcRequest request = KdcRequest.Decode(requestBytes);
        KdcRequestBody body = request.Body;
        KdcReply reply = KdcReply.Decode(replyBytes);
        verifier.VerifyAsReply(request, reply);
        KdcReplyPart part = verifier.DecryptAsReply(request, reply);
        try
        {
            if (part.Key.Type != profile.Type || part.Key.Value.Length != profile.KeySize ||
                exchange.ReplyMetadata is not { } metadata || part.ApplicationTag != metadata.ApplicationTag ||
                part.Nonce != body.Nonce || part.ServiceRealm != metadata.ServiceRealm || !part.Service.Matches(metadata.Service) ||
                part.Flags != metadata.Flags || !part.LastRequests.SequenceEqual(metadata.LastRequests) ||
                part.KeyExpiration != metadata.KeyExpiration || part.AuthTime != metadata.AuthTime ||
                part.StartTime != metadata.StartTime || part.EndTime != metadata.EndTime || part.RenewUntil != metadata.RenewUntil ||
                !HostAddress.ListsMatch(part.Addresses, metadata.Addresses) || part.HasPreauthentication != metadata.HasPreauthentication ||
                !PreauthenticationData.EncodeSequence(part.Preauthentication).AsSpan()
                    .SequenceEqual(PreauthenticationData.EncodeSequence(metadata.Preauthentication)))
                throw new InvalidOperationException("The offline AS reply part differs from the issued key and exchange metadata.");
        }
        finally { CryptographicOperations.ZeroMemory(part.Key.Value); }

        if (checkMismatches)
        {
            var otherClient = new PrincipalName(PrincipalNameType.Principal, "different-client");
            var otherService = new PrincipalName(PrincipalNameType.ServiceInstance, "krbtgt/OTHER.TEST");
            const string otherRealm = "OTHER.TEST";
            RejectRequest(request with { Body = body with { Client = otherClient } });
            RejectRequest(request with { Body = body with { Realm = otherRealm } });
            Reject(KerberosErrorCode.MessageType, request, reply with { RequestType = KdcRequestType.TicketGranting });
            Reject(KerberosErrorCode.BadVersion, request, reply with { Version = 4 });
            Reject(KerberosErrorCode.BadVersion, request, reply with { Ticket = reply.Ticket with { Version = 4 } });
            Reject(KerberosErrorCode.BadMatch, request, reply with { Client = otherClient });
            Reject(KerberosErrorCode.BadMatch, request, reply with { ClientRealm = otherRealm });
            Reject(KerberosErrorCode.BadMatch, request, reply with { Ticket = reply.Ticket with { Realm = otherRealm } });
            Reject(KerberosErrorCode.BadMatch, request, reply with { Ticket = reply.Ticket with { Service = otherService } });
            Reject(KerberosErrorCode.BadMatch, request with { Body = body with { Nonce = body.Nonce + 1 } }, reply);
            Reject(KerberosErrorCode.BadAddress, request with { Body = body with { Addresses = [new(2, [192, 0, 2, 1])] } }, reply);
            Reject(KerberosErrorCode.BadIntegrity, request with { Body = body with { Till = body.Till.AddMinutes(1) } }, reply);

            byte[] cipher = reply.EncryptedPart.Cipher.ToArray();
            cipher[^1] ^= 1;
            Reject(KerberosErrorCode.BadIntegrity, request, reply with { EncryptedPart = reply.EncryptedPart with { Cipher = cipher } });

            clock.UtcNow = clock.UtcNow.AddHours(1);
            Reject(KerberosErrorCode.ClockSkew, request, reply);
            clock.UtcNow = clock.UtcNow.AddHours(-2);
            Reject(KerberosErrorCode.ClockSkew, request, reply);
            clock.UtcNow = clock.UtcNow.AddHours(1);
            verifier.VerifyAsReply(request, reply);
        }

        if (verifier.GetSessionTimes(body.Realm) is not null || verifier.GetServiceCacheMetadata().ToJson() != "null" ||
            !requestBytes.AsSpan().SequenceEqual(request.Encode()) || !replyBytes.AsSpan().SequenceEqual(reply.Encode()))
            throw new InvalidOperationException("Offline AS verification modified its inputs or cached a ticket.");

        void Reject(KerberosErrorCode expected, KdcRequest sent, KdcReply response)
        {
            try { verifier.DecryptAsReply(sent, response); }
            catch (KerberosException error) when (error.Code == expected) { return; }
            throw new InvalidOperationException($"Offline AS verification should have rejected the mismatch with {expected}.");
        }

        void RejectRequest(KdcRequest sent)
        {
            try { verifier.DecryptAsReply(sent, reply); }
            catch (ArgumentException error) when (error.ParamName == "request") { return; }
            throw new InvalidOperationException("Offline AS verification accepted a request for a different client or realm.");
        }
    }

    private sealed class VerificationClock(DateTimeOffset now) : TimeProvider
    {
        internal DateTimeOffset UtcNow { get; set; } = now;

        public override DateTimeOffset GetUtcNow() => UtcNow;
    }
}
