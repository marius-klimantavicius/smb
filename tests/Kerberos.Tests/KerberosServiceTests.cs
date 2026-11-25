using System.Net;
using System.Security.Cryptography;
using Smb.Kerberos;
using CredentialCache = Smb.Kerberos.CredentialCache;

internal static class KerberosServiceTests
{
    private static readonly TimeSpan Skew = TimeSpan.FromSeconds(1);

    internal static async Task RunAuthenticatorFixtureAsync(CredentialCache cache)
    {
        const string service = "HTTP/host.test.gokrb5";
        const string realm = "TEST.GOKRB5";
        var configuration = new KerberosConfiguration { Defaults = new() { DefaultRealm = realm, DnsLookupKdc = false } };
        var clock = new FixedClock(DateTimeOffset.FromUnixTimeSeconds(1499880399));
        using var client = KerberosClient.FromCredentialCache(cache, configuration,
            new() { TimeProvider = clock, AutoRenewTickets = false });
        if (!client.TryGetCachedTicket(service, out KerberosServiceTicket? ticket) || ticket is null)
            throw new InvalidOperationException("Expected the upstream FILE cache service ticket at the fixture time.");
        try
        {
            if (ticket.SessionKey.Type != EncryptionType.Aes256CtsHmacSha1)
                throw new InvalidOperationException("Expected the upstream AES-256 service session enctype.");
            await CheckPositiveSequenceAsync(useSubkey: false);
            await CheckPositiveSequenceAsync(useSubkey: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ticket.SessionKey.Value);
        }

        async Task CheckPositiveSequenceAsync(bool useSubkey)
        {
            // Zero is a valid draw. Four zero draws have probability below 2^-119.
            for (int attempt = 0; attempt < 4; attempt++)
            {
                KerberosClientContext context = await client.CreateSpnegoTokenAsync(service, useSubkey: useSubkey, wrapSpnego: false);
                try
                {
                    CheckContext(context, ticket, service, useSubkey);
                    if (context.Authenticator.SequenceNumber > 0)
                        return;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(context.SessionKey.Value);
                }
            }
            throw new InvalidOperationException($"No positive SPNEGO sequence was observed with useSubkey={useSubkey}.");
        }
    }

    internal static async Task RunLiveAsync(KerberosClient client, Keytab keytab, string spn, string username, string realm)
    {
        KerberosClientContext ordinary = await client.CreateSpnegoTokenAsync(spn, wrapSpnego: false);
        KerberosClientContext withSubkey = await client.CreateSpnegoTokenAsync(spn, useSubkey: true, wrapSpnego: false);
        string servicePrincipal = PrincipalName.Parse(spn).Name.ToString();
        KerberosServiceTicket ticket = await client.GetCachedTicketAsync(servicePrincipal)
            ?? throw new InvalidOperationException($"Expected an issued service ticket for {spn}.");
        try
        {
            ApplicationRequest request = CheckContext(ordinary, ticket, servicePrincipal, useSubkey: false);
            ApplicationRequest subkeyRequest = CheckContext(withSubkey, ticket, servicePrincipal, useSubkey: true);
            var options = new KerberosServiceOptions
            {
                ClientAddress = IPAddress.Loopback,
                RequireValidPac = false,
                TimeProvider = new FixedClock(ordinary.Authenticator.Time),
                MaxClockSkew = Skew
            };

            var defaultService = new KerberosService(keytab, options);
            CheckIdentity(defaultService.Verify(request), username, realm, ticket.EndTime);
            ExpectError(KerberosErrorCode.Repeat, () => defaultService.Verify(request));
            var explicitService = new KerberosService(keytab, options with
            {
                KeytabPrincipal = servicePrincipal,
                TimeProvider = new FixedClock(withSubkey.Authenticator.Time)
            });
            CheckIdentity(explicitService.Verify(subkeyRequest), username, realm, ticket.EndTime);
            var wrongPrincipal = new KerberosService(keytab, options with { KeytabPrincipal = "foo" });
            ExpectError(KerberosErrorCode.NoKey, () => wrongPrincipal.Verify(request), "Looking for \"foo\" realm");

            CheckAt(request, KerberosErrorCode.ClockSkew, ordinary.Authenticator.Time.Add(Skew).AddSeconds(1));
            CheckAt(request, KerberosErrorCode.TicketExpired, ticket.EndTime.Add(Skew).AddSeconds(1));

            var (start, auth) = ReadTicketStart(request.Ticket, keytab);
            DateTimeOffset premature = (start ?? auth).Subtract(Skew).AddSeconds(-1);
            KerberosErrorCode expected = start.HasValue ? KerberosErrorCode.TicketNotYetValid : KerberosErrorCode.ClockSkew;
            CheckAt(request, expected, premature);

            // Align both clocks to exercise the ticket's lower bound independently of authenticator skew.
            KerberosAuthenticator early = KerberosAuthenticator.Create(ticket.ClientRealm, ticket.Client, new FixedClock(premature));
            ApplicationRequest earlyRequest = ApplicationRequest.Create(request.Ticket, ticket.SessionKey, early);
            CheckAt(earlyRequest, KerberosErrorCode.TicketNotYetValid, premature);
            Console.WriteLine($"Kerberos premature service ticket ({(start.HasValue ? "explicit" : "omitted")} start): {expected}.");

            void CheckAt(ApplicationRequest presented, KerberosErrorCode code, DateTimeOffset now)
            {
                var service = new KerberosService(keytab, options with { TimeProvider = new FixedClock(now) });
                ExpectError(code, () => service.Verify(presented));
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ordinary.SessionKey.Value);
            CryptographicOperations.ZeroMemory(withSubkey.SessionKey.Value);
            CryptographicOperations.ZeroMemory(ticket.SessionKey.Value);
        }
    }

    private static (DateTimeOffset? Start, DateTimeOffset Auth) ReadTicketStart(Ticket ticket, Keytab keytab)
    {
        (EncryptionKey serviceKey, _) = keytab.GetEncryptionKey(ticket.Service, ticket.Realm,
            ticket.EncryptedPart.KeyVersion, ticket.EncryptedPart.Type);
        try
        {
            EncryptedTicketPart part = ticket.Decrypt(serviceKey);
            CryptographicOperations.ZeroMemory(part.Key.Value);
            return (part.StartTime, part.AuthTime);
        }
        finally { CryptographicOperations.ZeroMemory(serviceKey.Value); }
    }

    private static ApplicationRequest CheckContext(KerberosClientContext context, KerberosServiceTicket ticket,
        string service, bool useSubkey)
    {
        ApplicationRequest request = SpnegoNegotiationTests.CheckApplicationToken(context.Token, service,
            ticket.Ticket.Realm, ticket.SessionKey.Type);
        int keySize = KerberosCryptography.GetProfile(ticket.SessionKey.Type).KeySize;
        KerberosAuthenticator authenticator = context.Authenticator;
        bool hasExpectedSubkey = authenticator.Subkey is { } subkey &&
            subkey.Type == ticket.SessionKey.Type && subkey.Value.Length == keySize &&
            subkey.Value.AsSpan().IndexOfAnyExcept((byte)0) >= 0;
        if (authenticator.Checksum?.Type != 32771 || !authenticator.Client.Matches(ticket.Client) ||
            authenticator.Realm != ticket.ClientRealm || authenticator.SequenceNumber is < 0 or > 0x3fffffff ||
            authenticator.Microseconds != authenticator.Time.Ticks % TimeSpan.TicksPerSecond / TimeSpan.TicksPerMicrosecond ||
            (useSubkey ? !hasExpectedSubkey : authenticator.Subkey is not null))
            throw new InvalidOperationException("Unexpected SPNEGO application authenticator metadata.");
        return request;
    }

    private static void CheckIdentity(KerberosAcceptance accepted, string username, string realm, DateTimeOffset endTime)
    {
        try
        {
            if (accepted.Username != username || accepted.Realm != realm || accepted.ValidUntil != endTime ||
                accepted.Credentials is not { Authenticated: true } credentials ||
                credentials.Username != username || credentials.Realm != realm || credentials.ValidUntil != endTime)
                throw new InvalidOperationException("The service returned unexpected authenticated identity metadata.");
        }
        finally { CryptographicOperations.ZeroMemory(accepted.SessionKey); }
    }

    private static void ExpectError(KerberosErrorCode code, Func<KerberosAcceptance> verify, string? message = null)
    {
        try { CryptographicOperations.ZeroMemory(verify().SessionKey); }
        catch (KerberosException exception) when (exception.Code == code &&
            (message is null || exception.Message.Contains(message, StringComparison.Ordinal)))
        {
            return;
        }
        throw new InvalidOperationException($"Expected service verification to reject the request with {code}.");
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
