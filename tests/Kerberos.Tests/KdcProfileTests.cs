using System.Security.Cryptography;
using Smb.Kerberos;

internal static class KdcProfileTests
{
    internal static async Task RunAsync(string endpoint, string realm, string username, string password,
        string clientKeytabPath, string serviceKeytabPath, string service)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        var clientKeytab = Keytab.Load(clientKeytabPath);
        var serviceKeytab = Keytab.Load(serviceKeytabPath);
        var acceptor = new KerberosService(serviceKeytab);
        foreach (var id in new[]
        {
            EncryptionType.Des3CbcSha1, EncryptionType.Aes128CtsHmacSha1, EncryptionType.Aes256CtsHmacSha1,
            EncryptionType.Aes128CtsHmacSha256, EncryptionType.Aes256CtsHmacSha384, EncryptionType.Rc4Hmac,
        })
        {
            var profile = KerberosCryptography.GetProfile(id);
            var configuration = new KerberosConfiguration
            {
                Defaults = new KerberosLibraryDefaults
                {
                    DefaultRealm = realm, UdpPreferenceLimit = 1, NoAddresses = true,
                    DefaultInitialTicketEncryptionTypes = [profile.Name], DefaultServiceTicketEncryptionTypes = [profile.Name],
                },
                Realms = [new KerberosRealmConfiguration(realm) { Kdcs = [endpoint] }],
            };

            foreach (var usingKeytab in new[] { false, true })
            {
                await using var client = usingKeytab
                    ? KerberosClient.WithKeytab(username, realm, clientKeytab, configuration)
                    : KerberosClient.WithPassword(username, realm, password, configuration);
                await client.LoginAsync(deadline.Token);
                var issued = await client.GetServiceTicketAsync(service, deadline.Token);
                if (issued.Ticket.Realm != realm || issued.SessionKey.Type != id)
                    throw new InvalidOperationException($"Login and service lookup did not negotiate {profile.Name}.");

                var asRequest = client.CreateAsRequest();
                asRequest = asRequest with { Body = asRequest.Body with { Nonce = 42 } };
                var asExchange = await client.AsExchangeAsync(asRequest, cancellationToken: deadline.Token);
                if (asExchange.Request.Body.Nonce != 42 || asExchange.Reply.RequestType != KdcRequestType.Authentication)
                    throw new InvalidOperationException("The supplied AS request did not reach the KDC.");

                var offlineConfiguration = new KerberosConfiguration { Defaults = configuration.Defaults with { DnsLookupKdc = false } };
                var clock = new VerificationClock(DateTimeOffset.UtcNow);
                var offlineOptions = new KerberosClientOptions { AutoRenewTickets = false, TimeProvider = clock };
                await using var verifier = usingKeytab
                    ? KerberosClient.WithKeytab(username, realm, clientKeytab, offlineConfiguration, offlineOptions)
                    : KerberosClient.WithPassword(username, realm, password, offlineConfiguration, offlineOptions);
                CheckOfflineAsReply(verifier, clock, asExchange, profile, checkMismatches: id == EncryptionType.Aes128CtsHmacSha1);
                asExchange.Reply.Ticket.EncryptedPart.Cipher[0] ^= 1;

                var (principal, _) = PrincipalName.Parse(service);
                var tgsRequest = client.CreateTgsRequest(principal, realm);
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
                var context = await initiator.InitSecurityContextAsync(deadline.Token);
                var acceptMechanism = new SpnegoMechanism(acceptor);
                var encoded = context.Token.Encode();
                var result = acceptMechanism.AcceptSecurityContext(encoded);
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

        await VerifyServiceCacheRenewalAsync(endpoint, realm, username, password, service, deadline.Token);
    }

    private static async Task VerifyServiceCacheRenewalAsync(string endpoint, string realm, string username, string password,
        string service, CancellationToken cancellationToken)
    {
        var configuration = new KerberosConfiguration
        {
            Defaults = new KerberosLibraryDefaults
            {
                DefaultRealm = realm, UdpPreferenceLimit = 1, NoAddresses = true,
                TicketLifetime = TimeSpan.FromHours(1), RenewLifetime = TimeSpan.FromMinutes(1),
            },
            Realms = [new KerberosRealmConfiguration(realm) { Kdcs = [endpoint] }],
        };
        var clock = new VerificationClock(DateTimeOffset.UtcNow);
        var transport = new ServiceRenewalTransport(new KdcTransport(configuration));
        await using var client = KerberosClient.WithPassword(username, realm, password, configuration,
            new KerberosClientOptions { AutoRenewTickets = false, TimeProvider = clock, Transport = transport });
        if (await client.GetCachedTicketAsync(service, cancellationToken) is not null ||
            client.GetSessionTimes(realm) is not null || transport.Exchanges != 0)
            throw new InvalidOperationException("A cache miss started ticket acquisition.");

        await client.LoginAsync(cancellationToken);
        // Keep the TGT valid when the ordinary service ticket expires.
        client.Config = configuration with { Defaults = configuration.Defaults with { TicketLifetime = TimeSpan.FromSeconds(6) } };
        var original = await client.GetServiceTicketAsync(service, cancellationToken);
        var initialCache = client.GetServiceCacheMetadata().ToJson();
        var qualifiedService = $"{service}@{realm}";
        try
        {
            await client.GetServiceTicketAsync(qualifiedService, cancellationToken);
            throw new InvalidOperationException($"The KDC accepted the literal service name {qualifiedService}.");
        }
        catch (KerberosException error) when (error.Code == KerberosErrorCode.ServicePrincipalUnknown)
        {
        }
        if (client.GetServiceCacheMetadata().ToJson() != initialCache)
            throw new InvalidOperationException("The rejected service name appeared in the cache.");
        Console.WriteLine("Kerberos literal SPN lookup reproduced the pinned KDC rejection.");

        if (original.RenewUntil is not { } renewUntil || renewUntil <= original.EndTime)
            throw new InvalidOperationException("The test KDC did not issue a renewable service ticket.");
        var exchanges = transport.Exchanges;
        clock.UtcNow = original.EndTime.AddTicks(-1);
        if (!client.TryGetCachedTicket(service, out _) ||
            await client.GetCachedTicketAsync(service, cancellationToken) is not { } cached ||
            !SameTicket(cached, original) || transport.Exchanges != exchanges)
            throw new InvalidOperationException("The valid service ticket was not reused locally.");

        clock.UtcNow = original.EndTime;
        if (client.TryGetCachedTicket(service, out _) || transport.Exchanges != exchanges)
            throw new InvalidOperationException("The synchronous cache lookup accepted an expired ticket.");
        if (await client.GetCachedTicketAsync(service, cancellationToken) is not null ||
            transport.Exchanges != exchanges + 1 || transport.RenewalError != KerberosErrorCode.BadIntegrity ||
            client.GetServiceCacheMetadata().ToJson() != initialCache)
            throw new InvalidOperationException($"Service ticket renewal did not retain the original cache entry after KDC error 31. " +
                $"Observed renewal error: {transport.RenewalError}.");

        var fresh = await client.GetServiceTicketAsync(service, cancellationToken);
        var entries = client.GetServiceCacheMetadata().Entries;
        if (transport.Exchanges != exchanges + 3 || fresh.EndTime <= original.EndTime || SameTicket(fresh, original) ||
            entries.Count != 1 || !entries.TryGetValue(service, out var refreshed) || refreshed.EndTime != fresh.EndTime)
            throw new InvalidOperationException("Service acquisition did not replace the rejected renewal with a new cached ticket.");
        if (await client.GetCachedTicketAsync(service, cancellationToken) is not { } reused ||
            !SameTicket(reused, fresh) || transport.Exchanges != exchanges + 3)
            throw new InvalidOperationException("The replacement service ticket was not reused locally.");

        if (fresh.RenewUntil is not { } freshRenewUntil || freshRenewUntil <= fresh.EndTime)
            throw new InvalidOperationException("The replacement service ticket was not renewable.");
        var replacementCache = client.GetServiceCacheMetadata().ToJson();
        clock.UtcNow = freshRenewUntil;
        if (await client.GetCachedTicketAsync(service, cancellationToken) is not null ||
            transport.Exchanges != exchanges + 3 || client.GetServiceCacheMetadata().ToJson() != replacementCache)
            throw new InvalidOperationException("The cache attempted renewal at the renewal deadline or removed the expired entry.");

        Console.WriteLine("Kerberos cached service-ticket renewal received KDC error 31, retained the expired entry, and reacquired the service ticket.");

        static bool SameTicket(KerberosServiceTicket left, KerberosServiceTicket right)
            => left.Ticket.EncryptedPart.Cipher.AsSpan().SequenceEqual(right.Ticket.EncryptedPart.Cipher) &&
                left.SessionKey.Value.AsSpan().SequenceEqual(right.SessionKey.Value);
    }

    private static void CheckOfflineAsReply(KerberosClient verifier, VerificationClock clock, KdcExchangeResult exchange,
        EncryptionProfile profile, bool checkMismatches)
    {
        var requestBytes = exchange.Request.Encode();
        var replyBytes = exchange.Reply.Encode();
        var request = KdcRequest.Decode(requestBytes);
        var body = request.Body;
        var reply = KdcReply.Decode(replyBytes);
        verifier.VerifyAsReply(request, reply);
        var part = verifier.DecryptAsReply(request, reply);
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
            Reject(KerberosErrorCode.BadAddress, request with { Body = body with { Addresses = [new HostAddress(2, [192, 0, 2, 1])] } }, reply);
            Reject(KerberosErrorCode.BadIntegrity, request with { Body = body with { Till = body.Till.AddMinutes(1) } }, reply);

            var cipher = reply.EncryptedPart.Cipher.ToArray();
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

    private sealed class ServiceRenewalTransport : IKdcTransport
    {
        private readonly KdcTransport _inner;

        internal int Exchanges { get; private set; }
        internal KerberosErrorCode? RenewalError { get; private set; }

        public ServiceRenewalTransport(KdcTransport inner)
        {
            _inner = inner;
        }

        public async ValueTask<byte[]> ExchangeAsync(string realm, ReadOnlyMemory<byte> encoded,
            CancellationToken cancellationToken = default)
        {
            Exchanges++;
            var request = KdcRequest.Decode(encoded);
            var renewal = request.Type == KdcRequestType.TicketGranting &&
                request.Body.Options.IsSet(KerberosIana.FlagIndex.Renew);
            try { return await _inner.ExchangeAsync(realm, encoded, cancellationToken); }
            catch (KerberosException error) when (renewal && error.ProtocolError is not null)
            {
                RenewalError = error.Code;
                throw;
            }
        }
    }

    private sealed class VerificationClock : TimeProvider
    {
        internal DateTimeOffset UtcNow { get; set; }

        public VerificationClock(DateTimeOffset now)
        {
            UtcNow = now;
        }

        public override DateTimeOffset GetUtcNow() => UtcNow;
    }
}
